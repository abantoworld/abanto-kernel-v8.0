//! Mouse, Keyboard, Taskbar, Start Menu & Window Input Pipeline (`#![no_std]`)

use abanto_abi::handoff::HardwareInventoryHeader;
use abanto_abi::input_ring::{
    AsutraInputEvent, AsutraInputRing, InputEventKind, ASUTRA_INPUT_RING_CAPACITY,
    INPUT_FLAG_ABSOLUTE,
};
use abanto_abi::module_lifecycle::{
    POWER_MODE_OFF, POWER_MODE_RESTART, POWER_MODE_SLEEP, URI_APPS, URI_SAMPLES,
    URI_SYSTEM_DRIVERS, URI_USB0_ROOT, URI_USERS_ROOT,
};
use core::sync::atomic::Ordering;

use crate::core::GuiVfsClient;
use crate::layout::{Rect, MIN_WIN_H, MIN_WIN_W, TASKBAR_H, TITLE_H};
use crate::widgets::{
    dispatch_power_action, handle_aep_window_click, handle_apm_click, handle_chrome_click,
    handle_chrome_key, handle_explorer_click, handle_explorer_scroll, handle_osk_click,
    handle_terminal_key, handle_terminal_scroll, launch_chrome_window, launch_explorer_at,
    launch_icon_action, refresh_adm_state,
};
use crate::window::{
    win_mut, win_ref, IconAction, InteractionState, ResizeEdge, SnapMode, WindowKind,
    WindowManager, MAX_WINDOWS,
};

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum KeyAction {
    None,
    Char(u8),
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
}

/// Decodes `AsutraInputEvent` (`KeyPress`) from either PS/2, COM1, or USB xHCI HID.
pub fn decode_key_event(ev: &AsutraInputEvent) -> KeyAction {
    if ev.kind != InputEventKind::KeyPress as u16 {
        return KeyAction::None;
    }

    match ev.hid_usage {
        0x52 => return KeyAction::Up,
        0x51 => return KeyAction::Down,
        0x50 => return KeyAction::Left,
        0x4F => return KeyAction::Right,
        0x4B => return KeyAction::PageUp,
        0x4E => return KeyAction::PageDown,
        _ => {}
    }

    match ev.ascii {
        b'\n' | b'\r' => return KeyAction::Enter,
        0x08 | 0x7F => return KeyAction::Backspace,
        b'\t' => return KeyAction::Tab,
        0x1B => return KeyAction::Escape,
        b if (0x20..=0x7E).contains(&b) => return KeyAction::Char(b),
        _ => {}
    }

    let shift = (ev.modifiers & 0x22) != 0;
    let ch = match ev.hid_usage {
        0x2D => if shift { b'_' } else { b'-' },
        0x2E => if shift { b'+' } else { b'=' },
        0x2F => if shift { b'{' } else { b'[' },
        0x30 => if shift { b'}' } else { b']' },
        0x31 => if shift { b'|' } else { b'\\' },
        0x33 => if shift { b':' } else { b';' },
        0x34 => if shift { b'"' } else { b'\'' },
        0x35 => if shift { b'~' } else { b'`' },
        0x36 => if shift { b'<' } else { b',' },
        0x37 => if shift { b'>' } else { b'.' },
        0x38 => if shift { b'?' } else { b'/' },
        0x28 => return KeyAction::Enter,
        0x29 => return KeyAction::Escape,
        0x2A => return KeyAction::Backspace,
        0x2B => return KeyAction::Tab,
        _ => 0,
    };
    if ch != 0 {
        KeyAction::Char(ch)
    } else {
        KeyAction::None
    }
}

pub const MAX_COALESCED_EVENTS: usize = 64;

/// Coalesced per-tick input snapshot: consecutive `MouseMove` micro-events collapse into
/// a single final `(cursor_x, cursor_y)` while keys, scrolls, and button edges stay intact.
pub struct CoalescedInputBatch {
    pub cursor_x: i32,
    pub cursor_y: i32,
    pub buttons: u32,
    pub saw_move: bool,
    pub saw_left_press: bool,
    pub saw_left_release: bool,
    pub saw_right_press: bool,
    pub saw_middle_press: bool,
    pub events: [AsutraInputEvent; MAX_COALESCED_EVENTS],
    pub event_count: usize,
}

pub fn drain_and_coalesce_input(
    input_ring: Option<&AsutraInputRing>,
    input_cursor: &mut u32,
    prev_buttons: u32,
    screen_w: i32,
    screen_h: i32,
) -> CoalescedInputBatch {
    let (mut cur_x, mut cur_y, live_btn) = sample_pointer_state(input_ring, screen_w, screen_h);
    let mut last_btn = prev_buttons;
    let mut cur_buttons = live_btn;
    let mut saw_move = false;
    let mut saw_left_press = false;
    let mut saw_left_release = false;
    let mut saw_right_press = false;
    let mut saw_middle_press = false;
    let mut events = [AsutraInputEvent::EMPTY; MAX_COALESCED_EVENTS];
    let mut event_count = 0usize;

    if let Some(iring) = input_ring {
        for _ in 0..ASUTRA_INPUT_RING_CAPACITY {
            let Some(ev) = iring.try_peek_at(input_cursor) else {
                break;
            };
            if ev.kind == InputEventKind::MouseMove as u16 {
                if ev._pad == INPUT_FLAG_ABSOLUTE {
                    cur_x = (ev.dx as i32).clamp(0, (screen_w - 1).max(0));
                    cur_y = (ev.dy as i32).clamp(0, (screen_h - 1).max(0));
                }
                cur_buttons = ev.buttons as u32;
                saw_move = true;
            } else if ev.kind == InputEventKind::MouseButton as u16 {
                let eb = ev.buttons as u32;
                if (eb & 1) != 0 && (last_btn & 1) == 0 {
                    saw_left_press = true;
                }
                if (eb & 1) == 0 && (last_btn & 1) != 0 {
                    saw_left_release = true;
                }
                if (eb & 2) != 0 && (last_btn & 2) == 0 {
                    saw_right_press = true;
                }
                if (eb & 4) != 0 && (last_btn & 4) == 0 {
                    saw_middle_press = true;
                }
                if ev._pad == INPUT_FLAG_ABSOLUTE {
                    cur_x = (ev.dx as i32).clamp(0, (screen_w - 1).max(0));
                    cur_y = (ev.dy as i32).clamp(0, (screen_h - 1).max(0));
                }
                last_btn = eb;
                cur_buttons = eb;
            } else if ev.kind == InputEventKind::KeyPress as u16
                || ev.kind == InputEventKind::MouseScroll as u16
            {
                if event_count < MAX_COALESCED_EVENTS {
                    events[event_count] = ev;
                    event_count += 1;
                }
            }
        }
    }

    // Fallback edge detection if live atomic buttons updated without a MouseButton ring entry
    if (cur_buttons & 1) != 0 && (prev_buttons & 1) == 0 {
        saw_left_press = true;
    }
    if (cur_buttons & 1) == 0 && (prev_buttons & 1) != 0 {
        saw_left_release = true;
    }
    if (cur_buttons & 2) != 0 && (prev_buttons & 2) == 0 {
        saw_right_press = true;
    }
    if (cur_buttons & 4) != 0 && (prev_buttons & 4) == 0 {
        saw_middle_press = true;
    }

    CoalescedInputBatch {
        cursor_x: cur_x,
        cursor_y: cur_y,
        buttons: cur_buttons,
        saw_move,
        saw_left_press,
        saw_left_release,
        saw_right_press,
        saw_middle_press,
        events,
        event_count,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn process_input_frame(
    wm: &mut WindowManager,
    coalesced_events: &[AsutraInputEvent],
    cx: i32,
    cy: i32,
    left_down: bool,
    left_pressed: bool,
    left_released: bool,
    right_pressed: bool,
    middle_pressed: bool,
    clock_ticks: u64,
    volume: &mut GuiVfsClient,
    hw: &HardwareInventoryHeader,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    net_sock_cap: Option<u64>,
    input_cap: Option<u64>,
) -> bool {
    let w = wm.screen_w;
    let h = wm.screen_h;
    let mut ui_changed = left_pressed || left_released || right_pressed || middle_pressed;

    for ev in coalesced_events {
        if ev.kind == InputEventKind::KeyPress as u16 {
            ui_changed = true;
            let act = decode_key_event(ev);
            if act == KeyAction::Escape && (wm.context_menu_open || wm.start_menu_open) {
                wm.context_menu_open = false;
                wm.start_menu_open = false;
                continue;
            }
            if let Some(fw) = wm.focused_window() {
                match win_ref(fw).kind {
                    WindowKind::Terminal => handle_terminal_key(
                        fw,
                        act,
                        wm,
                        volume,
                        hw,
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
                    launch_icon_action(wm, action, volume, mod_cap, net_sock_cap);
                }
            }
        } else if ev.kind == InputEventKind::MouseScroll as u16 && ev.wheel != 0 {
            ui_changed = true;
            if let Some(hit) = wm.hit_test_window(cx, cy).or_else(|| wm.focused_window()) {
                match win_ref(hit).kind {
                    WindowKind::Terminal => handle_terminal_scroll(hit, ev.wheel),
                    WindowKind::Explorer => handle_explorer_scroll(hit, ev.wheel),
                    _ => {}
                }
            }
        }
    }

    if right_pressed {
        wm.start_menu_open = false;
        if cy < h - TASKBAR_H {
            wm.context_menu_open = true;
            wm.context_menu_x = cx;
            wm.context_menu_y = cy;
        } else {
            wm.context_menu_open = false;
        }
    }

    if middle_pressed {
        wm.context_menu_open = false;
        if let Some(slot) = wm.hit_test_window(cx, cy) {
            if win_ref(slot).rect.title_bar().contains(cx, cy) {
                win_mut(slot).minimized = true;
            }
        }
    }

    if left_pressed {
        if wm.context_menu_open && wm.context_menu_rect().contains(cx, cy) {
            handle_context_menu_click(wm, cx, cy, volume, mod_cap, net_sock_cap);
            wm.context_menu_open = false;
        } else {
            wm.context_menu_open = false;
            if cy >= h - TASKBAR_H {
                handle_taskbar_press(wm, cx, cy, volume, mod_cap, net_sock_cap);
            } else if wm.start_menu_open && wm.start_menu_rect().contains(cx, cy) {
                handle_start_menu_click(wm, cx, cy, volume, mod_cap, power_cap, net_sock_cap);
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
                        clock_ticks,
                        volume,
                        mod_cap,
                        net_sock_cap,
                        input_cap,
                    );
                } else {
                    handle_desktop_icon_press(wm, cx, cy);
                }
            }
        }
    }

    if left_down {
        if let Some(ic_idx) = wm.dragging_icon {
            if !wm.icon_moved
                && ((cx - wm.icon_press_cx).abs() > 4 || (cy - wm.icon_press_cy).abs() > 4)
            {
                wm.icon_moved = true;
                let ghost = Rect {
                    x: (cx - 12).clamp(0, (wm.screen_w - 116).max(0)),
                    y: (cy - 12).clamp(0, (wm.screen_h - TASKBAR_H - 36).max(0)),
                    w: 116,
                    h: 32,
                };
                let label = wm.icons[ic_idx].label_bytes();
                let mut label_copy = [0u8; 16];
                let ln = label.len().min(16);
                label_copy[..ln].copy_from_slice(&label[..ln]);
                wm.drag_payload.begin(0xD000 + ic_idx as u32, 1, ghost, &label_copy[..ln]);
                wm.damage.mark_dirty(ghost);
                wm.interaction_state = InteractionState::PayloadDragging;
            }
            if wm.icon_moved {
                let wa = wm.work_area();
                let old_ghost = wm.drag_payload.ghost_rect;
                let gx = (cx + 10).clamp(4, (wa.w - old_ghost.w - 4).max(4));
                let gy = (cy + 8).clamp(4, (wa.h - old_ghost.h - 4).max(4));
                let target_id = wm.hit_test_window(cx, cy).map(|s| win_ref(s).id).unwrap_or(0);
                wm.drag_payload.update_ghost(gx, gy, target_id);
                wm.damage.mark_pair_dirty(old_ghost, wm.drag_payload.ghost_rect);
                wm.interaction_state = InteractionState::PayloadDragging;
            }
        } else if let Some(slot) = wm.dragging_win {
            wm.interaction_state = InteractionState::WindowDragging;
            let wa = wm.work_area();
            let old_rect = win_ref(slot).rect;
            let w_mut = win_mut(slot);
            if w_mut.maximized || w_mut.snap != SnapMode::None {
                let restored = w_mut.saved_rect;
                w_mut.rect.w = restored.w;
                w_mut.rect.h = restored.h;
                w_mut.maximized = false;
                w_mut.snap = SnapMode::None;
                wm.drag_locked_w = restored.w;
                wm.drag_locked_h = restored.h;
                wm.win_drag_off_x = (restored.w / 2).clamp(0, (restored.w - 1).max(0));
            } else if wm.drag_locked_w > 0 && wm.drag_locked_h > 0 {
                // Freeze window dimensions as an immutable rigid bitmap until PointerUp
                w_mut.rect.w = wm.drag_locked_w;
                w_mut.rect.h = wm.drag_locked_h;
            }
            let ww = w_mut.rect.w;
            let min_x = -(ww - 48).max(0);
            let max_x = (wa.w - 48).max(min_x);
            let new_x = (cx - wm.win_drag_off_x).clamp(min_x, max_x);
            let new_y = (cy - wm.win_drag_off_y).clamp(0, (wa.h - 32).max(0));
            // 1px movement dead-zone: skip dirtying & re-composition when position unchanged
            if new_x != old_rect.x
                || new_y != old_rect.y
                || w_mut.rect.w != old_rect.w
                || w_mut.rect.h != old_rect.h
            {
                w_mut.rect.x = new_x;
                w_mut.rect.y = new_y;
                let new_rect = w_mut.rect;
                let u = old_rect.union(new_rect);
                wm.drag_union_dirty = Some(match wm.drag_union_dirty {
                    Some(prev) => prev.union(u),
                    None => u,
                });
                wm.damage.mark_dirty(u);
                ui_changed = true;
            }

            let next_snap = if cy <= 4 {
                SnapMode::Top
            } else if cx <= 8 {
                SnapMode::Left
            } else if cx >= w - 8 {
                SnapMode::Right
            } else {
                SnapMode::None
            };
            if next_snap != wm.snap_preview {
                wm.snap_preview = next_snap;
                wm.damage.mark_full();
                ui_changed = true;
            }
        } else if let Some(slot) = wm.resizing_win {
            wm.interaction_state = InteractionState::WindowDragging;
            let wa = wm.work_area();
            let old_rect = win_ref(slot).rect;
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
            let new_rect = w_mut.rect;
            wm.damage.mark_pair_dirty(old_rect, new_rect);
        }
    }

    if left_released {
        if let Some(ic_idx) = wm.dragging_icon {
            if !wm.icon_moved {
                let is_dbl = wm.last_icon_click_idx == Some(ic_idx)
                    && clock_ticks.saturating_sub(wm.last_icon_click_frame) <= 45
                    && (cx - wm.last_icon_click_x).abs() <= 6
                    && (cy - wm.last_icon_click_y).abs() <= 6;
                if is_dbl {
                    wm.last_icon_click_idx = None;
                    let action = wm.icons[ic_idx].action;
                    launch_icon_action(wm, action, volume, mod_cap, net_sock_cap);
                } else {
                    wm.last_icon_click_idx = Some(ic_idx);
                    wm.last_icon_click_frame = clock_ticks;
                    wm.last_icon_click_x = cx;
                    wm.last_icon_click_y = cy;
                }
            } else {
                let ghost_rect = wm.drag_payload.ghost_rect;
                if wm.drag_payload.target_app_id != 0 {
                    if let Some(target_slot) = wm.hit_test_window(cx, cy) {
                        let tw = win_mut(target_slot);
                        tw.set_status(b"Drop payload received (128B zero-heap DragPayload)");
                        wm.damage.mark_dirty(tw.rect);
                    }
                    wm.damage.mark_dirty(ghost_rect);
                } else {
                    let wa = wm.work_area();
                    let old_icon = wm.icons[ic_idx].rect();
                    wm.icons[ic_idx].x = (cx - wm.icon_drag_off_x).clamp(4, (wa.w - 88).max(4));
                    wm.icons[ic_idx].y = (cy - wm.icon_drag_off_y).clamp(4, (wa.h - 76).max(4));
                    let new_icon = wm.icons[ic_idx].rect();
                    wm.damage.mark_pair_dirty(old_icon, new_icon);
                    wm.damage.mark_dirty(ghost_rect);
                }
                wm.drag_payload.clear();
            }
            wm.dragging_icon = None;
        }
        if let Some(slot) = wm.dragging_win {
            if wm.snap_preview != SnapMode::None {
                wm.apply_snap(slot, wm.snap_preview);
                wm.damage.mark_full();
            }
            wm.dragging_win = None;
            wm.drag_locked_w = 0;
            wm.drag_locked_h = 0;
            wm.drag_union_dirty = None;
            wm.snap_preview = SnapMode::None;
        }
        wm.resizing_win = None;
        wm.resize_edge = ResizeEdge::None;
        wm.interaction_state = if compute_hover_target(wm, cx, cy) != 0 {
            InteractionState::Hover
        } else {
            InteractionState::Idle
        };
    } else if !left_down && wm.dragging_win.is_none() && wm.resizing_win.is_none() && wm.drag_payload.active == 0 {
        wm.interaction_state = if compute_hover_target(wm, cx, cy) != 0 {
            InteractionState::Hover
        } else {
            InteractionState::Idle
        };
    }

    ui_changed
}

pub fn sample_pointer_state(
    input_ring: Option<&AsutraInputRing>,
    fallback_w: i32,
    fallback_h: i32,
) -> (i32, i32, u32) {
    if let Some(iring) = input_ring {
        (
            iring.cursor_x.load(Ordering::Acquire),
            iring.cursor_y.load(Ordering::Acquire),
            iring.buttons.load(Ordering::Acquire),
        )
    } else {
        (fallback_w / 2, fallback_h / 2, 0)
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

#[allow(clippy::too_many_arguments)]
fn handle_window_press(
    wm: &mut WindowManager,
    slot: usize,
    cx: i32,
    cy: i32,
    clock_ticks: u64,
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
            wm.interaction_state = InteractionState::WindowDragging;
            return;
        }
    }

    if r.title_bar().contains(cx, cy) {
        let is_dbl = wm.last_title_click_win == Some(slot)
            && clock_ticks.saturating_sub(wm.last_title_click_frame) <= 45
            && (cx - wm.last_title_click_x).abs() <= 6
            && (cy - wm.last_title_click_y).abs() <= 6;
        if is_dbl {
            wm.last_title_click_win = None;
            wm.toggle_maximize(slot);
        } else {
            wm.last_title_click_win = Some(slot);
            wm.last_title_click_frame = clock_ticks;
            wm.last_title_click_x = cx;
            wm.last_title_click_y = cy;
            wm.dragging_win = Some(slot);
            wm.win_drag_off_x = cx - r.x;
            wm.win_drag_off_y = cy - r.y;
            wm.drag_locked_w = r.w;
            wm.drag_locked_h = r.h;
            wm.drag_union_dirty = None;
            wm.interaction_state = InteractionState::WindowDragging;
        }
        return;
    }

    match win_ref(slot).kind {
        WindowKind::Explorer => {
            handle_explorer_click(slot, cx, cy, clock_ticks, wm, volume, mod_cap, net_sock_cap)
        }
        WindowKind::ApmCenter => handle_apm_click(slot, cx, cy, wm, volume, mod_cap, net_sock_cap),
        WindowKind::Chrome => handle_chrome_click(slot, cx, cy, net_sock_cap),
        WindowKind::Keyboard => handle_osk_click(slot, cx, cy, wm, volume, input_cap),
        WindowKind::Firefox | WindowKind::VideoPlayer => {
            handle_aep_window_click(slot, cx, cy, volume)
        }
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

fn handle_context_menu_click(
    wm: &mut WindowManager,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let cm = wm.context_menu_rect();
    let rel_y = cy - (cm.y + 8);
    if cx < cm.x || cx >= cm.x + cm.w || rel_y < 0 {
        return;
    }
    match rel_y / 24 {
        0 => {
            let _ = wm.spawn_window(WindowKind::Terminal, None, None);
        }
        1 => {
            launch_explorer_at(wm, URI_USERS_ROOT, volume);
        }
        2 => {
            launch_icon_action(wm, IconAction::ApmCenter, volume, mod_cap, net_sock_cap);
        }
        3 => {
            let _ = volume.refresh_status();
            refresh_adm_state(mod_cap);
        }
        4 => {
            wm.start_menu_open = !wm.start_menu_open;
        }
        _ => {}
    }
}

/// Computes dynamic cursor shape ID for `AsutraGpuCommand::draw_cursor_shaped`:
/// 0=Arrow, 1=Hand, 2=IBeam, 3=ResizeDiag, 4=ResizeEW, 5=ResizeNS.
pub fn compute_cursor_shape(wm: &WindowManager, cx: i32, cy: i32) -> u32 {
    if wm.resizing_win.is_some() {
        return match wm.resize_edge {
            ResizeEdge::Corner => 3,
            ResizeEdge::Right => 4,
            ResizeEdge::Bottom => 5,
            ResizeEdge::None => 0,
        };
    }
    if wm.dragging_win.is_some() || wm.dragging_icon.is_some() {
        return 0;
    }
    if wm.context_menu_open && wm.context_menu_rect().contains(cx, cy) {
        return 1;
    }
    if cy >= wm.screen_h - TASKBAR_H {
        if wm.taskbar_start_orb_rect().contains(cx, cy)
            || wm.taskbar_chrome_dock_rect().contains(cx, cy)
            || wm.taskbar_kb_rect().contains(cx, cy)
            || wm.taskbar_show_desktop_rect().contains(cx, cy)
        {
            return 1;
        }
        let mut total = 0usize;
        for i in 0..wm.z_count {
            if win_ref(wm.z_order[i]).active {
                total += 1;
            }
        }
        let mut vis_i = 0usize;
        for slot in 0..MAX_WINDOWS {
            if !win_ref(slot).active {
                continue;
            }
            if wm.taskbar_button_rect(vis_i, total).contains(cx, cy) {
                return 1;
            }
            vis_i += 1;
        }
        return 0;
    }
    if wm.start_menu_open && wm.start_menu_rect().contains(cx, cy) {
        return 1;
    }
    if let Some(slot) = wm.hit_test_window(cx, cy) {
        let w = win_ref(slot);
        let r = w.rect;
        if r.btn_close().contains(cx, cy)
            || r.btn_max().contains(cx, cy)
            || r.btn_min().contains(cx, cy)
        {
            return 1;
        }
        if !w.maximized {
            if r.resize_corner().contains(cx, cy) {
                return 3;
            }
            if r.resize_right().contains(cx, cy) {
                return 4;
            }
            if r.resize_bottom().contains(cx, cy) {
                return 5;
            }
        }
        if cy >= r.y + TITLE_H
            && wm.focused_window() == Some(slot)
            && matches!(w.kind, WindowKind::Terminal | WindowKind::Chrome)
        {
            return 2;
        }
        return 0;
    }
    for icon in wm.icons.iter() {
        if icon.rect().contains(cx, cy) {
            return 1;
        }
    }
    0
}

/// Returns a compact unique ID for the hovered icon, window button, or context menu row (`0` if none).
pub fn compute_hover_target(wm: &WindowManager, cx: i32, cy: i32) -> u32 {
    if wm.context_menu_open {
        let cm = wm.context_menu_rect();
        if cm.contains(cx, cy) {
            let rel_y = cy - (cm.y + 8);
            if rel_y >= 0 {
                let row = rel_y / 24;
                if row < 5 {
                    return 0x1000 | (row as u32);
                }
            }
            return 0x10FF;
        }
    }
    if let Some(slot) = wm.hit_test_window(cx, cy) {
        let r = win_ref(slot).rect;
        if r.btn_min().contains(cx, cy) {
            return 0x2000 | ((slot as u32) << 4) | 1;
        }
        if r.btn_max().contains(cx, cy) {
            return 0x2000 | ((slot as u32) << 4) | 2;
        }
        if r.btn_close().contains(cx, cy) {
            return 0x2000 | ((slot as u32) << 4) | 3;
        }
        return 0;
    }
    for (i, icon) in wm.icons.iter().enumerate() {
        if icon.rect().contains(cx, cy) {
            return 0x3000 | (i as u32);
        }
    }
    0
}

