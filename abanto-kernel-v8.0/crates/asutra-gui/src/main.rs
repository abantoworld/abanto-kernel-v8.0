//! ASUTRA-GUI (`asutra-gui.aui` — Windows 7 Aero Glass Desktop & Ring-3 Compositor, Tier 6)
//!
//! Full multi-instance floating window manager (`MAX_WINDOWS = 128`), Aero Snap
//! (Left / Right / Maximize), draggable desktop icons, translucent Aero Glass taskbar,
//! Abanto Start Menu with PowerControl (`Sleep`, `Restart`, `Off`), and interactive
//! Asutra Terminal, Abanto Explorer (`abanto://` & `usb0://`), and APM Device/App Center.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod apps;
mod osk;
mod render;
mod shader;
mod vfs;
mod wm;

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::capability::{CapabilityKind, CapabilityToken};
use abanto_abi::handoff::{BootHandoffBlock, ProcessRole};
use abanto_abi::input_ring::{AsutraInputRing, InputEventKind};
use abanto_abi::module_lifecycle::{
    POWER_MODE_OFF, POWER_MODE_RESTART, POWER_MODE_SLEEP, URI_APPS, URI_SAMPLES,
    URI_SYSTEM_DRIVERS, URI_USB0_ROOT, URI_USERS_ROOT,
};
use abanto_abi::syscall::{
    sys_console_write, sys_exit, sys_gpu_submit, sys_input_poll, sys_ipc_recv, sys_query_clock,
    sys_yield,
};
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

use crate::apps::{
    dispatch_power_action, handle_aep_window_click, handle_apm_click, handle_chrome_click,
    handle_chrome_key, handle_explorer_click, handle_explorer_scroll, handle_terminal_key,
    handle_terminal_scroll, launch_chrome_window, launch_explorer_at, launch_icon_action,
    refresh_adm_state,
};
use crate::render::{render_desktop_frame, GpuCanvas};
use crate::vfs::{decode_key_event, GuiVfsClient, KeyAction};
use crate::wm::{
    win_mut, win_ref, IconAction, Rect, ResizeEdge, SnapMode, WindowKind, WindowManager,
    MAX_WINDOWS, MIN_WIN_H, MIN_WIN_W, TASKBAR_H,
};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(201);
}

fn find_cap_token(handoff: &BootHandoffBlock, kind: CapabilityKind) -> Option<CapabilityToken> {
    let count = (handoff.capability_count as usize).min(handoff.capabilities.len());
    for i in 0..count {
        let tok = handoff.capabilities[i];
        if tok.is_valid() && tok.kind == kind {
            return Some(tok);
        }
    }
    None
}

static mut WM_STORAGE: Option<WindowManager> = None;

#[no_mangle]
pub extern "C" fn _start(handoff_ptr: *const BootHandoffBlock) -> ! {
    if handoff_ptr.is_null() {
        sys_exit(1);
    }
    let handoff = unsafe { &*handoff_ptr };
    if !handoff.is_compatible() || handoff.role != ProcessRole::AsutraGui {
        sys_exit(2);
    }

    let console_cap = find_cap_token(handoff, CapabilityKind::ConsolePort)
        .map(|c| c.handle)
        .unwrap_or(0);
    let ipc_cap = find_cap_token(handoff, CapabilityKind::IpcEndpoint).map(|c| c.handle);
    let input_cap = find_cap_token(handoff, CapabilityKind::InputEventRing);
    let mod_cap = find_cap_token(handoff, CapabilityKind::ModuleManager).map(|c| c.handle);
    let power_cap = find_cap_token(handoff, CapabilityKind::PowerControl).map(|c| c.handle);
    let net_sock_cap = find_cap_token(handoff, CapabilityKind::NetSocketEndpoint).map(|c| c.handle);
    let fs_cap = find_cap_token(handoff, CapabilityKind::FsVfsEndpoint)
        .map(|c| c.handle)
        .unwrap_or(0);

    let Some(ring_cap) = find_cap_token(handoff, CapabilityKind::GpuCommandRing) else {
        let _ = sys_console_write(console_cap, b"[ASUTRA-GUI] Missing GpuCommandRing capability.\n");
        sys_exit(3);
    };

    if ring_cap.base_vaddr == 0 {
        sys_exit(4);
    }

    let gpu_ring = unsafe { &*(ring_cap.base_vaddr as *const AsutraCommandRing) };
    if gpu_ring.magic != AsutraCommandRing::RING_MAGIC {
        sys_exit(5);
    }

    let input_ring = input_cap
        .filter(|t| t.base_vaddr != 0)
        .map(|t| unsafe { &*(t.base_vaddr as *const AsutraInputRing) });

    let _ = sys_console_write(
        console_cap,
        b"[ASUTRA-GUI] Windows 7 Aero Glass Desktop Engine online (128-window dynamic WM).\n",
    );

    let glass_shader = shader::build_glass_sdf_shader(10);
    let header_shader = shader::build_header_sdf_shader(8);
    let soft_shader = shader::build_soft_glass_shader(10);
    let _ = gpu_ring.try_push(&AsutraGpuCommand::upload_shader(0, &glass_shader));
    let _ = gpu_ring.try_push(&AsutraGpuCommand::upload_shader(1, &header_shader));
    let _ = gpu_ring.try_push(&AsutraGpuCommand::upload_shader(2, &soft_shader));
    let _ = sys_gpu_submit(ring_cap.handle);

    let w = gpu_ring.scanout_width.max(640) as i32;
    let h = gpu_ring.scanout_height.max(480) as i32;

    let wm: &mut WindowManager = unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(WM_STORAGE);
        *slot = Some(WindowManager::new(w, h));
        slot.as_mut().unwrap_unchecked()
    };

    let mut volume = GuiVfsClient::new(fs_cap);
    let _ = volume.refresh_status();
    refresh_adm_state(mod_cap);

    // Open initial APM Center window cleanly on desktop startup
    let _ = wm.spawn_window(WindowKind::ApmCenter, None, None);

    let mut input_cursor: u32 = input_ring
        .map(|iring| iring.tail.value.load(Ordering::Acquire))
        .unwrap_or(0);

    let mut prev_buttons = 0u32;
    let mut frame_idx: u64 = 0;
    let mut ipc_buf = [0u8; 64];
    let canvas = GpuCanvas::new(gpu_ring, ring_cap.handle);

    loop {
        if let Some(ipc) = ipc_cap {
            if sys_ipc_recv(ipc, &mut ipc_buf) > 0 {
                refresh_adm_state(mod_cap);
                let _ = volume.refresh_status();
            }
        }
        if frame_idx % 30 == 0 {
            refresh_adm_state(mod_cap);
            let _ = volume.refresh_status();
        }

        if let Some(icap) = input_cap {
            let _ = sys_input_poll(icap.handle);
        }

        let (cx, cy, buttons) = if let Some(iring) = input_ring {
            (
                iring.cursor_x.load(Ordering::Acquire),
                iring.cursor_y.load(Ordering::Acquire),
                iring.buttons.load(Ordering::Acquire),
            )
        } else {
            (w / 2, h / 2, 0)
        };

        let left_down = (buttons & 1) != 0;
        let left_pressed = left_down && (prev_buttons & 1) == 0;
        let left_released = !left_down && (prev_buttons & 1) != 0;
        prev_buttons = buttons;

        // ---------------------------------------------------------------------
        // 1. Drain keyboard & scroll events non-destructively from AsutraInputRing
        // ---------------------------------------------------------------------
        if let Some(iring) = input_ring {
            while let Some(ev) = iring.try_peek_at(&mut input_cursor) {
                if ev.kind == InputEventKind::KeyPress as u16 {
                    let act = decode_key_event(&ev);
                    if act == KeyAction::Escape && wm.start_menu_open {
                        wm.start_menu_open = false;
                        continue;
                    }
                    if let Some(fw) = wm.focused_window() {
                        match win_ref(fw).kind {
                            WindowKind::Terminal => handle_terminal_key(
                                fw,
                                act,
                                wm,
                                &mut volume,
                                &handoff.hardware,
                                mod_cap,
                                power_cap,
                                net_sock_cap,
                            ),
                            WindowKind::Chrome => handle_chrome_key(fw, act, net_sock_cap),
                            _ => {}
                        }
                    } else if act == KeyAction::Enter {
                        if let Some(ic_idx) = wm.selected_icon {
                            let action = wm.icons[ic_idx].action;
                            launch_icon_action(wm, action, &mut volume, mod_cap, net_sock_cap);
                        }
                    }
                } else if ev.kind == InputEventKind::MouseScroll as u16 && ev.wheel != 0 {
                    if let Some(hit) = wm.hit_test_window(cx, cy).or_else(|| wm.focused_window()) {
                        match win_ref(hit).kind {
                            WindowKind::Terminal => handle_terminal_scroll(hit, ev.wheel),
                            WindowKind::Explorer => handle_explorer_scroll(hit, ev.wheel),
                            _ => {}
                        }
                    }
                }
            }
        }

        // ---------------------------------------------------------------------
        // 2. Mouse Press Handling (Taskbar -> Start Menu -> Windows -> Desktop)
        // ---------------------------------------------------------------------
        if left_pressed {
            if cy >= h - TASKBAR_H {
                handle_taskbar_press(wm, cx, cy, &mut volume, mod_cap, net_sock_cap);
            } else if wm.start_menu_open && wm.start_menu_rect().contains(cx, cy) {
                handle_start_menu_click(wm, cx, cy, &mut volume, mod_cap, power_cap, net_sock_cap);
            } else {
                wm.start_menu_open = false;
                if let Some(slot) = wm.hit_test_window(cx, cy) {
                    if !win_ref(slot).no_focus_steal {
                        wm.selected_icon = None;
                        wm.bring_to_front(slot);
                    }
                    handle_window_press(
                        wm,
                        slot,
                        cx,
                        cy,
                        frame_idx,
                        &mut volume,
                        mod_cap,
                        net_sock_cap,
                        input_cap.map(|t| t.handle),
                    );
                } else {
                    handle_desktop_icon_press(wm, cx, cy);
                }
            }
        }

        // ---------------------------------------------------------------------
        // 3. Active Mouse Dragging (Desktop Icons, Window Title Move + Snap, Resize)
        // ---------------------------------------------------------------------
        if left_down {
            if let Some(ic_idx) = wm.dragging_icon {
                if (cx - wm.icon_press_cx).abs() > 4 || (cy - wm.icon_press_cy).abs() > 4 {
                    wm.icon_moved = true;
                }
                if wm.icon_moved {
                    let wa = wm.work_area();
                    wm.icons[ic_idx].x = (cx - wm.icon_drag_off_x).clamp(4, (wa.w - 88).max(4));
                    wm.icons[ic_idx].y = (cy - wm.icon_drag_off_y).clamp(4, (wa.h - 76).max(4));
                }
            } else if let Some(slot) = wm.dragging_win {
                let wa = wm.work_area();
                let w_mut = win_mut(slot);
                if w_mut.maximized || w_mut.snap != SnapMode::None {
                    let restored = w_mut.saved_rect;
                    w_mut.rect.w = restored.w;
                    w_mut.rect.h = restored.h;
                    w_mut.maximized = false;
                    w_mut.snap = SnapMode::None;
                    wm.win_drag_off_x = (restored.w / 2).min(cx);
                }
                let ww = w_mut.rect.w;
                w_mut.rect.x = (cx - wm.win_drag_off_x).clamp(-(ww / 2), wa.w - 60);
                w_mut.rect.y = (cy - wm.win_drag_off_y).clamp(0, wa.h - 32);

                wm.snap_preview = if cy <= 4 {
                    SnapMode::Top
                } else if cx <= 8 {
                    SnapMode::Left
                } else if cx >= w - 8 {
                    SnapMode::Right
                } else {
                    SnapMode::None
                };
            } else if let Some(slot) = wm.resizing_win {
                let wa = wm.work_area();
                let dx = cx - wm.resize_start_cx;
                let dy = cy - wm.resize_start_cy;
                let orig = wm.resize_orig_rect;
                let w_mut = win_mut(slot);
                if matches!(wm.resize_edge, ResizeEdge::Right | ResizeEdge::Corner) {
                    w_mut.rect.w = (orig.w + dx).clamp(MIN_WIN_W, (wa.w - orig.x).max(MIN_WIN_W));
                }
                if matches!(wm.resize_edge, ResizeEdge::Bottom | ResizeEdge::Corner) {
                    w_mut.rect.h = (orig.h + dy).clamp(MIN_WIN_H, (wa.h - orig.y).max(MIN_WIN_H));
                }
            }
        }

        // ---------------------------------------------------------------------
        // 4. Mouse Release (Double-Click Desktop Icon Launch or Commit Aero Snap)
        // ---------------------------------------------------------------------
        if left_released {
            if let Some(ic_idx) = wm.dragging_icon {
                if !wm.icon_moved {
                    let is_dbl = wm.last_icon_click_idx == Some(ic_idx)
                        && frame_idx.saturating_sub(wm.last_icon_click_frame) <= 45;
                    if is_dbl {
                        wm.last_icon_click_idx = None;
                        let action = wm.icons[ic_idx].action;
                        launch_icon_action(wm, action, &mut volume, mod_cap, net_sock_cap);
                    } else {
                        wm.last_icon_click_idx = Some(ic_idx);
                        wm.last_icon_click_frame = frame_idx;
                    }
                }
                wm.dragging_icon = None;
            }
            if let Some(slot) = wm.dragging_win {
                if wm.snap_preview != SnapMode::None {
                    wm.apply_snap(slot, wm.snap_preview);
                }
                wm.dragging_win = None;
                wm.snap_preview = SnapMode::None;
            }
            wm.resizing_win = None;
            wm.resize_edge = ResizeEdge::None;
        }

        // Tick animations inside running VideoPlayer, Chrome CRB1 Bridge & OSK flash windows
        osk::tick_osk_anim();
        for i in 0..wm.z_count {
            let slot = wm.z_order[i];
            let wm_ref = win_mut(slot);
            if wm_ref.active && !wm_ref.minimized && wm_ref.kind == WindowKind::VideoPlayer && wm_ref.app_playing {
                wm_ref.app_tick = wm_ref.app_tick.wrapping_add(1);
            }
            if wm_ref.active && !wm_ref.minimized && wm_ref.kind == WindowKind::Chrome {
                let ci = wm_ref.chrome_idx;
                if ci >= 0 {
                    let cs = crate::wm::chrome_mut(ci as usize);
                    let at = cs.active_tab;
                    if cs.tabs[at].bridge_mode {
                        cs.bridge_frames = cs.bridge_frames.wrapping_add(1);
                    }
                }
            }
        }

        // ---------------------------------------------------------------------
        // 5. Render Windows 7 Aero Glass Desktop & Flip Scanout
        // ---------------------------------------------------------------------
        let clock_ticks = sys_query_clock();
        render_desktop_frame(&canvas, wm, &volume, cx, cy, left_down, clock_ticks, frame_idx);
        let _ = sys_gpu_submit(ring_cap.handle);

        frame_idx = frame_idx.wrapping_add(1);
        sys_yield();
    }
}

fn handle_taskbar_press(
    wm: &mut WindowManager,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    if wm.taskbar_start_orb_rect().contains(cx, cy) {
        wm.start_menu_open = !wm.start_menu_open;
        return;
    }
    if wm.taskbar_chrome_dock_rect().contains(cx, cy) {
        wm.start_menu_open = false;
        launch_chrome_window(wm, b"https://abanto.local/", volume, mod_cap, net_sock_cap);
        return;
    }
    if wm.taskbar_kb_rect().contains(cx, cy) {
        wm.start_menu_open = false;
        launch_icon_action(wm, IconAction::Keyboard, volume, mod_cap, net_sock_cap);
        return;
    }
    if wm.taskbar_show_desktop_rect().contains(cx, cy) {
        wm.toggle_show_desktop();
        return;
    }

    let focused = wm.focused_window();
    let mut total = 0usize;
    for i in 0..wm.z_count {
        if win_ref(wm.z_order[i]).active {
            total += 1;
        }
    }

    let mut vis_i = 0usize;
    for slot in 0..MAX_WINDOWS {
        let win = win_ref(slot);
        if !win.active {
            continue;
        }
        let br = wm.taskbar_button_rect(vis_i, total);
        vis_i += 1;
        if br.contains(cx, cy) {
            wm.start_menu_open = false;
            if focused == Some(slot) && !win.minimized {
                win_mut(slot).minimized = true;
            } else {
                wm.bring_to_front(slot);
            }
            return;
        }
    }
    wm.start_menu_open = false;
}

fn handle_start_menu_click(
    wm: &mut WindowManager,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let sm = wm.start_menu_rect();
    let left_w = 236;
    let actions: [IconAction; 8] = [
        IconAction::Chrome,
        IconAction::Terminal,
        IconAction::Explorer,
        IconAction::ApmCenter,
        IconAction::Keyboard,
        IconAction::Firefox,
        IconAction::VideoPlayer,
        IconAction::DeviceManager,
    ];
    for (i, &act) in actions.iter().enumerate() {
        let ay = sm.y + 40 + (i as i32) * 42;
        let r = Rect {
            x: sm.x + 14,
            y: ay,
            w: left_w - 12,
            h: 36,
        };
        if r.contains(cx, cy) {
            launch_icon_action(wm, act, volume, mod_cap, net_sock_cap);
            wm.start_menu_open = false;
            return;
        }
    }

    let rx = sm.x + left_w + 16;
    let rw = sm.w - left_w - 24;
    let links: [&[u8]; 5] = [
        URI_USERS_ROOT,
        URI_APPS,
        URI_SAMPLES,
        URI_SYSTEM_DRIVERS,
        URI_USB0_ROOT,
    ];
    for (i, &uri) in links.iter().enumerate() {
        let ly = sm.y + 44 + (i as i32) * 34;
        if ly + 28 > sm.y + sm.h - 104 {
            break;
        }
        let r = Rect { x: rx, y: ly, w: rw, h: 28 };
        if r.contains(cx, cy) {
            launch_explorer_at(wm, uri, volume);
            wm.start_menu_open = false;
            return;
        }
    }

    let py_top = sm.y + sm.h - 94;
    let btn_sleep = Rect { x: rx, y: py_top, w: rw, h: 26 };
    let btn_restart = Rect { x: rx, y: py_top + 30, w: rw, h: 26 };
    let btn_off = Rect { x: rx, y: py_top + 60, w: rw, h: 26 };

    if btn_sleep.contains(cx, cy) {
        wm.start_menu_open = false;
        dispatch_power_action(power_cap, volume, POWER_MODE_SLEEP, wm);
    } else if btn_restart.contains(cx, cy) {
        wm.start_menu_open = false;
        dispatch_power_action(power_cap, volume, POWER_MODE_RESTART, wm);
    } else if btn_off.contains(cx, cy) {
        wm.start_menu_open = false;
        dispatch_power_action(power_cap, volume, POWER_MODE_OFF, wm);
    }
}

fn handle_window_press(
    wm: &mut WindowManager,
    slot: usize,
    cx: i32,
    cy: i32,
    frame_idx: u64,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
    input_cap: Option<u64>,
) {
    let r = win_ref(slot).rect;

    if r.btn_close().contains(cx, cy) {
        wm.close_window(slot);
        return;
    }
    if r.btn_max().contains(cx, cy) {
        wm.toggle_maximize(slot);
        return;
    }
    if r.btn_min().contains(cx, cy) {
        win_mut(slot).minimized = true;
        return;
    }

    if !win_ref(slot).maximized {
        let edge = if r.resize_corner().contains(cx, cy) {
            ResizeEdge::Corner
        } else if r.resize_right().contains(cx, cy) {
            ResizeEdge::Right
        } else if r.resize_bottom().contains(cx, cy) {
            ResizeEdge::Bottom
        } else {
            ResizeEdge::None
        };
        if edge != ResizeEdge::None {
            wm.resizing_win = Some(slot);
            wm.resize_edge = edge;
            wm.resize_orig_rect = r;
            wm.resize_start_cx = cx;
            wm.resize_start_cy = cy;
            return;
        }
    }

    if r.title_bar().contains(cx, cy) {
        let is_dbl = wm.last_title_click_win == Some(slot)
            && frame_idx.saturating_sub(wm.last_title_click_frame) <= 35;
        if is_dbl {
            wm.last_title_click_win = None;
            wm.toggle_maximize(slot);
        } else {
            wm.last_title_click_win = Some(slot);
            wm.last_title_click_frame = frame_idx;
            wm.dragging_win = Some(slot);
            wm.win_drag_off_x = cx - r.x;
            wm.win_drag_off_y = cy - r.y;
        }
        return;
    }

    match win_ref(slot).kind {
        WindowKind::Explorer => handle_explorer_click(slot, cx, cy, frame_idx, wm, volume, mod_cap, net_sock_cap),
        WindowKind::ApmCenter => handle_apm_click(slot, cx, cy, wm, volume, mod_cap, net_sock_cap),
        WindowKind::Chrome => handle_chrome_click(slot, cx, cy, net_sock_cap),
        WindowKind::Keyboard => osk::handle_osk_click(slot, cx, cy, wm, volume, input_cap),
        WindowKind::Firefox | WindowKind::VideoPlayer => handle_aep_window_click(slot, cx, cy, volume),
        _ => {}
    }
}

fn handle_desktop_icon_press(wm: &mut WindowManager, cx: i32, cy: i32) {
    for (i, icon) in wm.icons.iter().enumerate() {
        if icon.rect().contains(cx, cy) {
            wm.selected_icon = Some(i);
            wm.dragging_icon = Some(i);
            wm.icon_drag_off_x = cx - icon.x;
            wm.icon_drag_off_y = cy - icon.y;
            wm.icon_press_cx = cx;
            wm.icon_press_cy = cy;
            wm.icon_moved = false;
            return;
        }
    }
    wm.selected_icon = None;
}
