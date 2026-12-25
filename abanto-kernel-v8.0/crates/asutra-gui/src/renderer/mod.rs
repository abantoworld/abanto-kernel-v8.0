//! Desktop, Aero Glass Window Chrome, Taskbar & Start Menu Renderer (`#![no_std]`)

pub mod apps_view;
pub mod chrome_view;

use abanto_abi::asutra_ring::AsutraGpuCommand;

use crate::compositor::{GpuCanvas, WINDOW_SURFACE_CACHE};
use crate::core::{GuiVfsClient, LineFmt};
use crate::layout::{Rect, TASKBAR_H, TITLE_H};
use crate::window::{win_ref, IconAction, SnapMode, Window, WindowKind, WindowManager, MAX_WINDOWS};

use apps_view::{
    render_apm_body, render_explorer_body, render_external_aep_body, render_firefox_body,
    render_terminal_body, render_video_body,
};
use chrome_view::{draw_chrome_logo, render_chrome_body, render_osk_body};

fn draw_wallpaper_full(canvas: &GpuCanvas, w: i32, h: i32) {
    canvas.push(AsutraGpuCommand::clear_scanout(0xFF09_1D3A));
    canvas.panel(0, 0, w, h / 2, 0xFF0D_2E5C, 0xFF09_1D3A, 2, 0, 255);
    canvas.panel(w / 5, h / 8, (w * 3) / 5, (h * 3) / 5, 0xFF15_4C8A, 0xFF0B_264C, 2, 40, 120);
    canvas.panel(0, h - 180, w, 140, 0xFF07_162D, 0xFF10_3969, 2, 0, 160);
    canvas.text(w - 236, 16, 0xFF60_A5FA, 1, b"ABANTO-KERNEL v8.1 AERO GLASS");
}

fn draw_wallpaper_clipped(clip_c: &GpuCanvas, w: i32, h: i32, clip_r: Rect) {
    // Opaque flat fill of exact union_rect only (never sends full-screen ClearScanout)
    clip_c.panel_gradient_clipped(0, 0, w, h, 0xFF09_1D3A, 0xFF09_1D3A, 255);
    clip_c.panel_gradient_clipped(0, 0, w, h / 2, 0xFF0D_2E5C, 0xFF09_1D3A, 255);
    clip_c.panel_gradient_clipped(
        w / 5,
        h / 8,
        (w * 3) / 5,
        (h * 3) / 5,
        0xFF15_4C8A,
        0xFF0B_264C,
        120,
    );
    clip_c.panel_gradient_clipped(0, h - 180, w, 140, 0xFF07_162D, 0xFF10_3969, 160);
    let tag_r = Rect {
        x: w - 236,
        y: 16,
        w: 236,
        h: 12,
    };
    if tag_r.intersects(clip_r) {
        clip_c.text(w - 236, 16, 0xFF60_A5FA, 1, b"ABANTO-KERNEL v8.1 AERO GLASS");
    }
}

pub fn render_desktop_frame(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    volume: &GuiVfsClient,
    cx: i32,
    cy: i32,
    left_down: bool,
    cursor_shape: u32,
    clock_ticks: u64,
    frame_idx: u64,
) {
    let w = wm.screen_w;
    let h = wm.screen_h;
    let drag_union = if wm.dragging_win.is_some()
        && !wm.damage.is_full_dirty()
        && wm.drag_payload.active == 0
    {
        wm.drag_union_dirty
    } else {
        None
    };

    let clipped_canvas;
    let dc: &GpuCanvas = if let Some(union_r) = drag_union {
        clipped_canvas = canvas.with_clip(union_r);
        draw_wallpaper_clipped(&clipped_canvas, w, h, union_r);
        &clipped_canvas
    } else {
        draw_wallpaper_full(canvas, w, h);
        canvas
    };

    let top_hit = if wm.context_menu_open || wm.start_menu_open {
        None
    } else {
        wm.hit_test_window(cx, cy)
    };

    for (i, icon) in wm.icons.iter().enumerate() {
        let ir = icon.rect();
        if let Some(union_r) = drag_union {
            if !ir.intersects(union_r) {
                continue;
            }
        }
        let is_sel = wm.selected_icon == Some(i);
        let is_hover = !is_sel
            && !wm.context_menu_open
            && !wm.start_menu_open
            && top_hit.is_none()
            && ir.contains(cx, cy);
        if is_sel {
            dc.panel(ir.x, ir.y, ir.w, ir.h, 0xFF25_63EB, 0xFF93_C5FD, 0, 8, 150);
        } else if is_hover {
            dc.panel(ir.x, ir.y, ir.w, ir.h, 0xFF17_335C, 0xFF60_A5FA, 2, 8, 110);
        } else {
            dc.panel(ir.x, ir.y, ir.w, ir.h, 0xFF0B_1E3B, 0xFF1E_3A5F, 2, 8, 60);
        }
        if icon.action == IconAction::Chrome {
            dc.panel(ir.x + 18, ir.y + 8, 48, 36, 0xFF0F_172A, 0xFF93_C5FD, 0, 8, 235);
            draw_chrome_logo(dc, ir.x + 30, ir.y + 14, 24);
        } else {
            dc.panel(ir.x + 18, ir.y + 8, 48, 36, icon.fill, icon.accent, 0, 8, 235);
            dc.panel(ir.x + 20, ir.y + 10, 44, 10, 0xFFE0_F2FE, icon.fill, 2, 4, 85);
            let bw = (icon.badge_bytes().len() as i32) * 8;
            dc.text(ir.x + 42 - bw / 2, ir.y + 22, 0xFFF8_FAFC, 1, icon.badge_bytes());
        }
        let lw = (icon.label_bytes().len() as i32) * 8;
        dc.text(ir.x + 42 - lw / 2, ir.y + 52, 0xFFF1_F5F9, 1, icon.label_bytes());
    }

    let focused = wm.focused_window();
    for i in 0..wm.z_count {
        let slot = wm.z_order[i];
        let win = win_ref(slot);
        if !win.active || win.minimized {
            continue;
        }
        let r = win.rect;
        if let Some(union_r) = drag_union {
            if !r.intersects(union_r) {
                continue;
            }
        }
        let is_focus = focused == Some(slot);
        let hover_btns = top_hit == Some(slot);
        let is_dragging = wm.dragging_win == Some(slot);
        let eff_w = if is_dragging && wm.drag_locked_w > 0 {
            wm.drag_locked_w
        } else {
            r.w
        };
        let eff_h = if is_dragging && wm.drag_locked_h > 0 {
            wm.drag_locked_h
        } else {
            r.h
        };
        let mut blitted_cached = false;
        if is_dragging || drag_union.is_some() {
            let cache = unsafe { &mut *::core::ptr::addr_of_mut!(WINDOW_SURFACE_CACHE) };
            if let Some(cached) = cache.find(win.id) {
                if cached.surface_w == eff_w && cached.surface_h == eff_h && cached.is_focus == is_focus {
                    dc.blit_window_surface(cached, r.x, r.y);
                    blitted_cached = true;
                }
            }
        }
        if !blitted_cached {
            let cache = unsafe { &mut *::core::ptr::addr_of_mut!(WINDOW_SURFACE_CACHE) };
            let surf = cache.alloc_slot(win.id, eff_w, eff_h, is_focus);
            let mut local_win = *win;
            local_win.rect = Rect {
                x: 0,
                y: 0,
                w: eff_w,
                h: eff_h,
            };
            {
                let rec = dc.with_recorder(surf);
                render_window(
                    &rec,
                    &local_win,
                    volume,
                    is_focus,
                    hover_btns,
                    cx - r.x,
                    cy - r.y,
                    frame_idx,
                );
            }
            dc.blit_window_surface(surf, r.x, r.y);
        }
    }

    if wm.snap_preview != SnapMode::None {
        let wa = wm.work_area();
        let preview = match wm.snap_preview {
            SnapMode::Top => wa,
            SnapMode::Left => Rect { x: 0, y: 0, w: wa.w / 2, h: wa.h },
            SnapMode::Right => Rect { x: wa.w / 2, y: 0, w: wa.w - wa.w / 2, h: wa.h },
            SnapMode::None => Rect::ZERO,
        };
        dc.panel(
            preview.x + 4,
            preview.y + 4,
            preview.w - 8,
            preview.h - 8,
            0xFF38_BDF8,
            0xFFBA_E6FD,
            0,
            10,
            85,
        );
    }

    let tb_rect = Rect {
        x: 0,
        y: h - TASKBAR_H,
        w,
        h: TASKBAR_H,
    };
    if drag_union.map(|u| tb_rect.intersects(u)).unwrap_or(true) {
        render_taskbar(dc, wm, volume, focused, clock_ticks);
    }

    if wm.start_menu_open
        && drag_union
            .map(|u| wm.start_menu_rect().intersects(u))
            .unwrap_or(true)
    {
        render_start_menu(dc, wm);
    }

    if wm.context_menu_open
        && drag_union
            .map(|u| wm.context_menu_rect().intersects(u))
            .unwrap_or(true)
    {
        render_context_menu(dc, wm, cx, cy);
    }

    if wm.drag_payload.active != 0 {
        let gr = wm.drag_payload.ghost_rect;
        let has_target = wm.drag_payload.target_app_id != 0;
        let fill = if has_target { 0xFF0E_7490 } else { 0xFF1E_3A5F };
        let border = if has_target { 0xFF67_E8F9 } else { 0xFF93_C5FD };
        dc.panel(gr.x, gr.y, gr.w, gr.h, fill, border, 0, 6, 196);
        dc.text_fit(gr.x + 8, gr.y + 11, gr.w - 16, 0xFFF8_FAFC, 1, wm.drag_payload.label_bytes());
    }

    canvas.push(AsutraGpuCommand::draw_cursor_shaped(
        cx,
        cy,
        if left_down { 0xFF38_BDF8 } else { 0xFFF8_FAFC },
        0xFF0F_172A,
        cursor_shape,
    ));
    canvas.push(AsutraGpuCommand::present_flip(frame_idx + 1));
}

fn render_window(
    canvas: &GpuCanvas,
    win: &Window,
    volume: &GuiVfsClient,
    is_focus: bool,
    hover_btns: bool,
    cx: i32,
    cy: i32,
    frame_idx: u64,
) {
    let r = win.rect;
    let frame_top = if is_focus { 0xFF1A_3B6E } else { 0xFF16_253D };
    let frame_bot = if is_focus { 0xFF0E_213E } else { 0xFF0F_1929 };
    let border = if is_focus { 0xFF7D_D3FC } else { 0xFF47_5569 };

    canvas.panel(
        r.x,
        r.y,
        r.w,
        r.h,
        frame_top,
        if is_focus { border } else { frame_bot },
        0,
        if win.maximized { 0 } else { 10 },
        if is_focus { 232 } else { 212 },
    );

    canvas.panel(
        r.x + 2,
        r.y + 2,
        r.w - 4,
        13,
        0xFFBA_E6FD,
        frame_top,
        2,
        if win.maximized { 0 } else { 6 },
        if is_focus { 92 } else { 42 },
    );

    canvas.text_fit(
        r.x + 12,
        r.y + 11,
        r.w - 114,
        if is_focus { 0xFFF8_FAFC } else { 0xFFCB_D5E1 },
        1,
        win.title_bytes(),
    );

    let bmin = r.btn_min();
    let min_hover = hover_btns && bmin.contains(cx, cy);
    canvas.panel(
        bmin.x,
        bmin.y,
        bmin.w,
        bmin.h,
        if min_hover { 0xFF25_63EB } else { 0xFF1E_3A5F },
        if min_hover { 0xFFBA_E6FD } else { 0xFF93_C5FD },
        0,
        4,
        if min_hover { 250 } else { 230 },
    );
    canvas.text(bmin.x + 8, bmin.y + 6, 0xFFF8_FAFC, 1, b"_");

    let bmax = r.btn_max();
    let max_hover = hover_btns && bmax.contains(cx, cy);
    canvas.panel(
        bmax.x,
        bmax.y,
        bmax.w,
        bmax.h,
        if max_hover { 0xFF25_63EB } else { 0xFF1E_3A5F },
        if max_hover { 0xFFBA_E6FD } else { 0xFF93_C5FD },
        0,
        4,
        if max_hover { 250 } else { 230 },
    );
    canvas.text(
        bmax.x + 8,
        bmax.y + 6,
        0xFFF8_FAFC,
        1,
        if win.maximized { b"=" } else { b"+" },
    );

    let bcls = r.btn_close();
    let cls_hover = hover_btns && bcls.contains(cx, cy);
    canvas.panel(
        bcls.x,
        bcls.y,
        bcls.w,
        bcls.h,
        if cls_hover { 0xFFEF_4444 } else { 0xFFDC_2626 },
        if cls_hover { 0xFFFE_E2E2 } else { 0xFFFCA5A5 },
        0,
        4,
        if cls_hover { 255 } else { 240 },
    );
    canvas.text(bcls.x + 10, bcls.y + 6, 0xFFFE_F2F2, 1, b"X");

    let body = Rect {
        x: r.x + 6,
        y: r.y + TITLE_H,
        w: r.w - 12,
        h: (r.h - TITLE_H - 6).max(40),
    };
    canvas.panel(body.x, body.y, body.w, body.h, 0xFF0A_1324, 0xFF33_4155, 0, 6, 242);

    match win.kind {
        WindowKind::Terminal => render_terminal_body(canvas, win, body, is_focus, frame_idx),
        WindowKind::Explorer => render_explorer_body(canvas, win, body),
        WindowKind::ApmCenter => render_apm_body(canvas, win, body),
        WindowKind::Firefox => render_firefox_body(canvas, win, volume, body),
        WindowKind::Chrome => render_chrome_body(canvas, win, body, is_focus, frame_idx),
        WindowKind::Keyboard => render_osk_body(canvas, win, body, cx, cy),
        WindowKind::VideoPlayer => render_video_body(canvas, win, body),
        WindowKind::ExternalAep => render_external_aep_body(canvas, win, body),
    }

    canvas.text(r.x + r.w - 14, r.y + r.h - 14, 0xFF64_748B, 1, b"/");
}

fn render_taskbar(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    volume: &GuiVfsClient,
    focused: Option<usize>,
    clock_ticks: u64,
) {
    let w = wm.screen_w;
    let h = wm.screen_h;
    let ty = h - TASKBAR_H;

    canvas.panel(0, ty, w, TASKBAR_H, 0xFF0C_223E, 0xFF60_A5FA, 0, 0, 234);
    canvas.panel(0, ty + 1, w, 12, 0xFF7D_D3FC, 0xFF0C_223E, 2, 0, 65);

    let orb = wm.taskbar_start_orb_rect();
    canvas.panel(
        orb.x,
        orb.y,
        orb.w,
        orb.h,
        if wm.start_menu_open { 0xFF02_84C7 } else { 0xFF03_69A1 },
        0xFF7D_D3FC,
        0,
        14,
        248,
    );
    canvas.panel(orb.x + 4, orb.y + 2, orb.w - 8, 11, 0xFFE0_F2FE, 0xFF02_84C7, 2, 8, 110);
    canvas.text(orb.x + 12, orb.y + 13, 0xFFF8_FAFC, 1, b"(*) Start");

    let dock = wm.taskbar_chrome_dock_rect();
    canvas.panel(dock.x, dock.y, dock.w, dock.h, 0xFF0F_2444, 0xFF7D_D3FC, 0, 8, 240);
    draw_chrome_logo(canvas, dock.x + 7, dock.y + 6, 22);

    let mut active_win_total = 0usize;
    for i in 0..wm.z_count {
        if win_ref(wm.z_order[i]).active {
            active_win_total += 1;
        }
    }

    let mut vis_i = 0usize;
    for slot in 0..MAX_WINDOWS {
        let win = win_ref(slot);
        if !win.active {
            continue;
        }
        let br = wm.taskbar_button_rect(vis_i, active_win_total);
        vis_i += 1;
        if br.x + br.w > w - 238 {
            break;
        }
        let is_top = focused == Some(slot);
        let (fill, border, tc) = if is_top {
            (0xFF1D_4ED8, 0xFF93_C5FD, 0xFFFF_FFFF)
        } else if win.minimized {
            (0xFF0A_1628, 0xFF33_4155, 0xFF94_A3B8)
        } else {
            (0xFF13_294B, 0xFF60_A5FA, 0xFFE2_E8F0)
        };
        canvas.panel(br.x, br.y, br.w, br.h, fill, border, 0, 5, 228);
        if is_top {
            canvas.panel(br.x + 2, br.y + 2, br.w - 4, 8, 0xFFBA_E6FD, fill, 2, 3, 75);
        }
        canvas.text_fit(br.x + 8, br.y + 13, br.w - 14, tc, 1, win.title_bytes());
    }

    let tray_x = w - 234;
    canvas.panel(tray_x, ty + 4, 214, TASKBAR_H - 8, 0xFF08_162A, 0xFF33_4155, 0, 5, 215);

    let kb_r = wm.taskbar_kb_rect();
    let kb_open = wm.find_keyboard_window().is_some();
    canvas.panel(
        kb_r.x,
        kb_r.y,
        kb_r.w,
        kb_r.h,
        if kb_open { 0xFF02_84C7 } else { 0xFF13_294B },
        if kb_open { 0xFF7D_D3FC } else { 0xFF47_5569 },
        0,
        4,
        245,
    );
    canvas.text(kb_r.x + 8, kb_r.y + 11, 0xFFF8_FAFC, 1, b"KB");

    let vfs_col = if volume.disk_backed { 0xFF34_D399 } else { 0xFFFB_BF24 };
    canvas.text(tray_x + 44, ty + 16, vfs_col, 1, if volume.disk_backed { b"AFS" } else { b"CAT" });

    let secs = (clock_ticks / 120) + 12 * 3600;
    let hh = (secs / 3600) % 24;
    let mm = (secs / 60) % 60;
    let ss = secs % 60;
    let mut cf = LineFmt::new();
    cf.push_u64_2d(hh);
    cf.push_str(":");
    cf.push_u64_2d(mm);
    cf.push_str(":");
    cf.push_u64_2d(ss);
    canvas.text(tray_x + 78, ty + 16, 0xFFF8_FAFC, 1, cf.as_bytes());

    let mut wf = LineFmt::new();
    wf.push_str("W:");
    wf.push_u64(active_win_total as u64);
    canvas.text(tray_x + 158, ty + 16, 0xFF7D_D3FC, 1, wf.as_bytes());

    let sd = wm.taskbar_show_desktop_rect();
    canvas.panel(
        sd.x,
        sd.y + 1,
        sd.w,
        sd.h - 2,
        if wm.show_desktop_active { 0xFF1D_4ED8 } else { 0xFF16_3359 },
        0xFF93_C5FD,
        0,
        2,
        225,
    );
}

fn render_start_menu(canvas: &GpuCanvas, wm: &WindowManager) {
    let sm = wm.start_menu_rect();
    canvas.panel(sm.x, sm.y, sm.w, sm.h, 0xFF0E_2442, 0xFF7D_D3FC, 0, 10, 242);

    let left_w = 236;
    canvas.panel(sm.x + 8, sm.y + 8, left_w, sm.h - 16, 0xFF0F_1B2E, 0xFF33_4155, 0, 6, 248);
    canvas.text(sm.x + 18, sm.y + 18, 0xFF7D_D3FC, 1, b"ABANTO APPLICATIONS");

    let apps: [(&[u8], &[u8], u32, bool); 8] = [
        (b"CH", b"Google Chrome", 0xFF38_BDF8, true),
        (b">_", b"Asutra Terminal", 0xFF38_BDF8, false),
        (b"FS", b"Abanto Explorer", 0xFF60_A5FA, false),
        (b"AP", b"APM App Center", 0xFF34_D399, false),
        (b"KB", b"On-Screen Keyboard", 0xFF38_BDF8, false),
        (b"FF", b"Firefox Browser", 0xFFFB_923C, false),
        (b"VD", b"4K Video Player", 0xFFA7_8BFA, false),
        (b"DV", b"Device Manager", 0xFF2D_D4BF, false),
    ];
    for (i, &(badge, name, col, is_chrome)) in apps.iter().enumerate() {
        let ay = sm.y + 40 + (i as i32) * 42;
        if ay + 36 > sm.y + sm.h - 32 {
            break;
        }
        canvas.panel(sm.x + 14, ay, left_w - 12, 36, 0xFF16_2844, 0xFF33_4155, 0, 5, 230);
        if is_chrome {
            canvas.panel(sm.x + 20, ay + 6, 28, 24, 0xFF0B_1526, 0xFF93_C5FD, 0, 4, 245);
            draw_chrome_logo(canvas, sm.x + 25, ay + 9, 18);
        } else {
            canvas.panel(sm.x + 20, ay + 6, 28, 24, 0xFF0B_1526, col, 0, 4, 245);
            canvas.text(sm.x + 26, ay + 14, col, 1, badge);
        }
        canvas.text(sm.x + 56, ay + 14, 0xFFF8_FAFC, 1, name);
    }

    let rx = sm.x + left_w + 16;
    let rw = sm.w - left_w - 24;
    canvas.text(rx + 6, sm.y + 18, 0xFFE0_F2FE, 1, b"ABANTO v8.1 USER");

    let links: [&[u8]; 5] = [
        b"abanto://users/",
        b"abanto://apps/",
        b"abanto://samples/",
        b"abanto://system/drivers",
        b"usb0://",
    ];
    for (i, &lnk) in links.iter().enumerate() {
        let ly = sm.y + 44 + (i as i32) * 34;
        if ly + 28 > sm.y + sm.h - 104 {
            break;
        }
        canvas.panel(rx, ly, rw, 28, 0xFF14_2E54, 0xFF47_5569, 0, 5, 220);
        canvas.text_fit(rx + 8, ly + 10, rw - 16, 0xFFBA_E6FD, 1, lnk);
    }

    let py_top = sm.y + sm.h - 94;
    canvas.panel(rx, py_top, rw, 26, 0xFF31_2E81, 0xFF81_8CF8, 0, 5, 245);
    canvas.text(rx + 14, py_top + 9, 0xFFE0_E7FF, 1, b"Sleep");

    let py_mid = py_top + 30;
    canvas.panel(rx, py_mid, rw, 26, 0xFF92_400E, 0xFFFB_BF24, 0, 5, 245);
    canvas.text(rx + 14, py_mid + 9, 0xFFFE_F3C7, 1, b"Restart");

    let py_bot = py_mid + 30;
    canvas.panel(rx, py_bot, rw, 26, 0xFF7F_1D1D, 0xFFF8_7171, 0, 5, 245);
    canvas.text(rx + 14, py_bot + 9, 0xFFFE_F2F2, 1, b"Shut Down (Off)");
}

fn render_context_menu(canvas: &GpuCanvas, wm: &WindowManager, cx: i32, cy: i32) {
    let cm = wm.context_menu_rect();
    canvas.panel(cm.x, cm.y, cm.w, cm.h, 0xFF0E_2442, 0xFF7D_D3FC, 0, 8, 246);
    const ITEMS: [&[u8]; 5] = [
        b"New Terminal",
        b"Open Explorer",
        b"APM Manager",
        b"Refresh",
        b"Start Menu",
    ];
    for (i, &label) in ITEMS.iter().enumerate() {
        let ry = cm.y + 8 + (i as i32) * 24;
        let row_rect = Rect {
            x: cm.x + 6,
            y: ry,
            w: cm.w - 12,
            h: 22,
        };
        let is_hover = row_rect.contains(cx, cy);
        if is_hover {
            canvas.panel(row_rect.x, row_rect.y, row_rect.w, row_rect.h, 0xFF1D_4ED8, 0xFF93_C5FD, 0, 4, 235);
        }
        canvas.text(
            row_rect.x + 10,
            row_rect.y + 7,
            if is_hover { 0xFFFF_FFFF } else { 0xFFE2_E8F0 },
            1,
            label,
        );
    }
}

