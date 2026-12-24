//! Batched Windows 7 Aero Glass Compositor Renderer (`#![no_std]`)
//!
//! Uses `GpuCanvas` to auto-flush the 256-slot `AsutraCommandRing` via `sys_gpu_submit`
//! mid-frame whenever full, enabling 1000+ panels and text runs per frame with zero
//! dropped draws and zero flicker (`PresentFlip` only happens once at frame end).

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::module_lifecycle::PKG_KIND_AEP;
use abanto_abi::syscall::sys_gpu_submit;

use crate::apps::{
    active_list_ref, catalog_list_ref, filter_matches, format_active_row, format_catalog_row,
};
use crate::vfs::{GuiVfsClient, LineFmt};
use crate::wm::{
    chrome_ref, exp_ref, term_ref, win_ref, IconAction, Rect, SnapMode, Window, WindowKind,
    WindowManager, CHROME_MAX_BOOKMARKS, CHROME_MAX_TABS, TASKBAR_H, TITLE_H,
};

pub struct GpuCanvas<'a> {
    pub ring: &'a AsutraCommandRing,
    pub ring_handle: u64,
}

impl<'a> GpuCanvas<'a> {
    pub fn new(ring: &'a AsutraCommandRing, ring_handle: u64) -> Self {
        Self { ring, ring_handle }
    }

    #[inline]
    pub fn push(&self, cmd: AsutraGpuCommand) {
        if self.ring.try_push(&cmd).is_err() {
            let _ = sys_gpu_submit(self.ring_handle);
            let _ = self.ring.try_push(&cmd);
        }
    }

    #[inline]
    pub fn panel(
        &self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        primary: u32,
        secondary: u32,
        shader: u8,
        radius: u8,
        alpha: u8,
    ) {
        if w <= 0 || h <= 0 {
            return;
        }
        self.push(AsutraGpuCommand::draw_spatial_panel(
            x,
            y,
            w as u32,
            h as u32,
            primary,
            secondary,
            shader.into(),
            radius.into(),
            alpha,
        ));
    }

    #[inline]
    pub fn text(&self, x: i32, y: i32, color: u32, scale: u8, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let max_b = bytes.len().min(92);
        self.push(AsutraGpuCommand::draw_text(x, y, color, scale.into(), &bytes[..max_b]));
    }

    pub fn text_fit(&self, x: i32, y: i32, max_px_w: i32, color: u32, scale: u8, bytes: &[u8]) {
        let char_w = 8 * (scale.max(1) as i32);
        let max_chars = ((max_px_w / char_w).max(0) as usize).min(92);
        if max_chars == 0 || bytes.is_empty() {
            return;
        }
        let n = bytes.len().min(max_chars);
        self.push(AsutraGpuCommand::draw_text(x, y, color, scale.into(), &bytes[..n]));
    }
}

pub fn render_desktop_frame(
    canvas: &GpuCanvas,
    wm: &WindowManager,
    volume: &GuiVfsClient,
    cx: i32,
    cy: i32,
    left_down: bool,
    clock_ticks: u64,
    frame_idx: u64,
) {
    let w = wm.screen_w;
    let h = wm.screen_h;

    // 1. Windows 7 Aero Sapphire Wallpaper Backdrop
    canvas.push(AsutraGpuCommand::clear_scanout(0xFF09_1D3A));
    canvas.panel(0, 0, w, h / 2, 0xFF0D_2E5C, 0xFF09_1D3A, 2, 0, 255);
    canvas.panel(w / 5, h / 8, (w * 3) / 5, (h * 3) / 5, 0xFF15_4C8A, 0xFF0B_264C, 2, 40, 120);
    canvas.panel(0, h - 180, w, 140, 0xFF07_162D, 0xFF10_3969, 2, 0, 160);

    // Subtle top-right watermark branding on desktop
    canvas.text(w - 236, 16, 0xFF60_A5FA, 1, b"ABANTO-KERNEL v8.0 AERO GLASS");

    // 2. Draggable Desktop Icons
    for (i, icon) in wm.icons.iter().enumerate() {
        let is_sel = wm.selected_icon == Some(i);
        let ir = icon.rect();
        if is_sel {
            canvas.panel(ir.x, ir.y, ir.w, ir.h, 0xFF25_63EB, 0xFF93_C5FD, 0, 8, 150);
        } else {
            canvas.panel(ir.x, ir.y, ir.w, ir.h, 0xFF0B_1E3B, 0xFF1E_3A5F, 2, 8, 60);
        }
        // Glass icon tile (custom colorful 4-segment emblem for Chrome)
        if icon.action == IconAction::Chrome {
            canvas.panel(ir.x + 18, ir.y + 8, 48, 36, 0xFF0F_172A, 0xFF93_C5FD, 0, 8, 235);
            draw_chrome_logo(canvas, ir.x + 30, ir.y + 14, 24);
        } else {
            canvas.panel(ir.x + 18, ir.y + 8, 48, 36, icon.fill, icon.accent, 0, 8, 235);
            // Inner Aero shine strip on icon
            canvas.panel(ir.x + 20, ir.y + 10, 44, 10, 0xFFE0_F2FE, icon.fill, 2, 4, 85);
            let bw = (icon.badge_bytes().len() as i32) * 8;
            canvas.text(ir.x + 42 - bw / 2, ir.y + 22, 0xFFF8_FAFC, 1, icon.badge_bytes());
        }
        let lw = (icon.label_bytes().len() as i32) * 8;
        canvas.text(ir.x + 42 - lw / 2, ir.y + 52, 0xFFF1_F5F9, 1, icon.label_bytes());
    }

    // 3. Open Windows (bottom-to-top Z-order)
    let focused = wm.focused_window();
    for i in 0..wm.z_count {
        let slot = wm.z_order[i];
        let win = win_ref(slot);
        if !win.active || win.minimized {
            continue;
        }
        let is_focus = focused == Some(slot);
        render_window(canvas, win, volume, is_focus, cx, cy, frame_idx);
    }

    // 4. Windows 7 Aero Snap Ghost Preview Overlay
    if wm.snap_preview != SnapMode::None {
        let wa = wm.work_area();
        let preview = match wm.snap_preview {
            SnapMode::Top => wa,
            SnapMode::Left => Rect { x: 0, y: 0, w: wa.w / 2, h: wa.h },
            SnapMode::Right => Rect { x: wa.w / 2, y: 0, w: wa.w - wa.w / 2, h: wa.h },
            SnapMode::None => Rect::ZERO,
        };
        canvas.panel(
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

    // 5. Windows 7 Aero Glass Taskbar
    render_taskbar(canvas, wm, volume, focused, clock_ticks);

    // 6. Abanto Start Menu Popup (always above windows and taskbar)
    if wm.start_menu_open {
        render_start_menu(canvas, wm);
    }

    // 7. Hardware Cursor + Single Frame PresentFlip
    canvas.push(AsutraGpuCommand::draw_cursor(
        cx,
        cy,
        if left_down { 0xFF38_BDF8 } else { 0xFFF8_FAFC },
        0xFF0F_172A,
    ));
    canvas.push(AsutraGpuCommand::present_flip(frame_idx + 1));
}

fn render_window(
    canvas: &GpuCanvas,
    win: &Window,
    volume: &GuiVfsClient,
    is_focus: bool,
    cx: i32,
    cy: i32,
    frame_idx: u64,
) {
    let r = win.rect;
    let frame_top = if is_focus { 0xFF1A_3B6E } else { 0xFF16_253D };
    let frame_bot = if is_focus { 0xFF0E_213E } else { 0xFF0F_1929 };
    let border = if is_focus { 0xFF7D_D3FC } else { 0xFF47_5569 };

    // Outer Aero Glass Window Frame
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

    // Top Aero Glass Reflection Band on Title Bar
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

    // Title Text
    canvas.text_fit(
        r.x + 12,
        r.y + 11,
        r.w - 114,
        if is_focus { 0xFFF8_FAFC } else { 0xFFCB_D5E1 },
        1,
        win.title_bytes(),
    );

    // Win7 Caption Buttons: [_] [+] [X]
    let bmin = r.btn_min();
    canvas.panel(bmin.x, bmin.y, bmin.w, bmin.h, 0xFF1E_3A5F, 0xFF93_C5FD, 0, 4, 230);
    canvas.text(bmin.x + 8, bmin.y + 6, 0xFFF8_FAFC, 1, b"_");

    let bmax = r.btn_max();
    canvas.panel(bmax.x, bmax.y, bmax.w, bmax.h, 0xFF1E_3A5F, 0xFF93_C5FD, 0, 4, 230);
    canvas.text(
        bmax.x + 8,
        bmax.y + 6,
        0xFFF8_FAFC,
        1,
        if win.maximized { b"=" } else { b"+" },
    );

    let bcls = r.btn_close();
    canvas.panel(bcls.x, bcls.y, bcls.w, bcls.h, 0xFFDC_2626, 0xFFFCA5A5, 0, 4, 240);
    canvas.text(bcls.x + 10, bcls.y + 6, 0xFFFE_F2F2, 1, b"X");

    // Inner Client Canvas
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
        WindowKind::Keyboard => crate::osk::render_osk_body(canvas, win, body, cx, cy),
        WindowKind::VideoPlayer => render_video_body(canvas, win, body),
        WindowKind::ExternalAep => render_external_aep_body(canvas, win, body),
    }

    // Bottom-right subtle resize grip mark
    canvas.text(r.x + r.w - 14, r.y + r.h - 14, 0xFF64_748B, 1, b"/");
}

fn render_terminal_body(
    canvas: &GpuCanvas,
    win: &Window,
    body: Rect,
    is_focus: bool,
    frame_idx: u64,
) {
    canvas.panel(body.x + 2, body.y + 2, body.w - 4, body.h - 4, 0xFF06_0B14, 0xFF1E_293B, 0, 4, 250);
    if win.term_idx < 0 {
        return;
    }
    let term = term_ref(win.term_idx as usize);
    let max_cols = ((body.w - 20) / 8).max(16) as usize;
    let max_rows = ((body.h - 44) / 15).max(3) as usize;

    let end_idx = term.count.saturating_sub(term.scroll_up);
    let start_idx = end_idx.saturating_sub(max_rows);
    for (row, line_i) in (start_idx..end_idx).enumerate() {
        let line = term.get_visible_line(line_i);
        let color = if line.starts_with(b"[ERR") || line.starts_with(b"[ERROR]") {
            0xFFF8_7171
        } else if line.starts_with(b"[APM]") || line.starts_with(b"[VFS]") || line.starts_with(b"[POWER]") {
            0xFF34_D399
        } else if line.starts_with(b"abanto://>") {
            0xFF38_BDF8
        } else {
            0xFFE2_E8F0
        };
        canvas.text_fit(
            body.x + 10,
            body.y + 10 + (row as i32) * 15,
            body.w - 20,
            color,
            1,
            line,
        );
    }

    // Input prompt bar at bottom of terminal
    let prompt_y = body.y + body.h - 24;
    canvas.panel(body.x + 6, prompt_y - 4, body.w - 12, 22, 0xFF0F_172A, 0xFF38_BDF8, 0, 4, 235);

    let mut pf = LineFmt::new();
    pf.push_str("abanto://> ");
    let avail_input = max_cols.saturating_sub(12);
    let inp = &term.input[..term.input_len];
    let skip = inp.len().saturating_sub(avail_input);
    pf.push_bytes(&inp[skip..]);
    if is_focus && (frame_idx / 16) % 2 == 0 {
        pf.push_str("_");
    }
    canvas.text_fit(body.x + 12, prompt_y + 2, body.w - 24, 0xFF4A_DE80, 1, pf.as_bytes());
}

fn render_explorer_body(canvas: &GpuCanvas, win: &Window, body: Rect) {
    if win.exp_idx < 0 {
        return;
    }
    let exp = exp_ref(win.exp_idx as usize);
    let addr_y = body.y + 6;
    canvas.panel(body.x + 6, addr_y, body.w - 12, 22, 0xFF0F_1C33, 0xFF60_A5FA, 0, 4, 240);
    let mut af = LineFmt::new();
    af.push_str("URI: ");
    af.push_bytes(exp.cwd_bytes());
    canvas.text_fit(body.x + 14, addr_y + 7, body.w - 28, 0xFFBA_E6FD, 1, af.as_bytes());

    let r = win.rect;
    let toolbar_y = body.y + 34;
    let btns: [(i32, i32, &[u8], u32); 4] = [
        (r.x + 12, 46, b"Up", 0xFF1E_3A5F),
        (r.x + 64, 68, b"Refresh", 0xFF1E_3A5F),
        (r.x + 138, 78, b"+ Mkdir", 0xFF06_5F46),
        (r.x + 222, 96, b"Open / Run", 0xFF1D_4ED8),
    ];
    for &(bx, bw, lbl, fill) in &btns {
        canvas.panel(bx, toolbar_y, bw, 22, fill, 0xFF60_A5FA, 0, 4, 235);
        canvas.text(bx + 8, toolbar_y + 7, 0xFFF8_FAFC, 1, lbl);
    }

    let sidebar_w = 132.min((r.w / 3).max(100));
    let list_y = toolbar_y + 30;
    let list_h = (body.h - 94).max(60);
    canvas.panel(r.x + 10, list_y - 2, sidebar_w - 12, list_h, 0xFF0D_182D, 0xFF33_4155, 0, 4, 230);

    let places: [(&[u8], &[u8]); 6] = [
        (b"abanto://", b"abanto://"),
        (b"samples", b"abanto://samples"),
        (b"drivers", b"abanto://system/drivers"),
        (b"apps", b"abanto://apps"),
        (b"users", b"abanto://users"),
        (b"usb0://", b"usb0://"),
    ];
    for (i, &(lbl, uri)) in places.iter().enumerate() {
        let active = exp.cwd_bytes() == uri;
        let py = list_y + (i as i32) * 26;
        canvas.panel(
            r.x + 12,
            py,
            sidebar_w - 16,
            22,
            if active { 0xFF1D_4ED8 } else { 0xFF13_233E },
            if active { 0xFF7D_D3FC } else { 0xFF33_4155 },
            0,
            4,
            230,
        );
        canvas.text_fit(r.x + 18, py + 7, sidebar_w - 28, 0xFFF1_F5F9, 1, lbl);
    }

    let files_x = r.x + sidebar_w + 6;
    let files_w = r.w - sidebar_w - 18;
    let max_rows = ((r.h - TITLE_H - 96) / 24).max(3) as usize;

    if exp.entry_count == 0 {
        canvas.text_fit(files_x + 8, list_y + 10, files_w - 16, 0xFF94_A3B8, 1, b"(Empty folder)");
    } else {
        for row in 0..max_rows {
            let idx = exp.scroll + row;
            if idx >= exp.entry_count {
                break;
            }
            let e = &exp.entries[idx];
            let is_sel = idx == exp.selected;
            let ry = list_y + (row as i32) * 24;
            canvas.panel(
                files_x,
                ry,
                files_w,
                22,
                if is_sel { 0xFF1E_3A5F } else { 0xFF0F_172A },
                if is_sel { 0xFF38_BDF8 } else { 0xFF33_4155 },
                0,
                4,
                225,
            );
            let mut rf = LineFmt::new();
            let uri = e.uri_bytes();
            if e.is_dir {
                rf.push_str("[DIR] ");
            } else if uri.ends_with(b".adm") {
                rf.push_str("[ADM] ");
            } else if uri.ends_with(b".aep") {
                rf.push_str("[AEP] ");
            } else {
                rf.push_str("[FIL] ");
            }
            rf.push_bytes(uri);
            if !e.is_dir && e.size_bytes > 0 {
                rf.push_str(" (");
                rf.push_u64(e.size_bytes);
                rf.push_str("B)");
            }
            let tcol = if e.is_dir {
                0xFFFB_BF24
            } else if uri.ends_with(b".adm") {
                0xFF34_D399
            } else if uri.ends_with(b".aep") {
                0xFFC4_B5FD
            } else {
                0xFFE2_E8F0
            };
            canvas.text_fit(files_x + 8, ry + 7, files_w - 16, tcol, 1, rf.as_bytes());
        }
    }

    let prev = if exp.preview_len > 0 {
        exp.preview_bytes()
    } else {
        win.status_bytes()
    };
    canvas.text_fit(body.x + 10, body.y + body.h - 18, body.w - 20, 0xFF38_BDF8, 1, prev);
}

fn render_apm_body(canvas: &GpuCanvas, win: &Window, body: Rect) {
    let r = win.rect;
    let tab_y = r.y + TITLE_H + 8;
    let filter = win.apm_filter;
    let tabs: [(i32, i32, &[u8], bool); 5] = [
        (r.x + 12, 42, b"ALL", filter == 0),
        (r.x + 58, 124, b"abanto://samples", filter == 1),
        (r.x + 186, 148, b"system/drivers", filter == 2),
        (r.x + 338, 102, b"abanto://apps", filter == 3),
        (r.x + 444, 106, b"Device Mgr", filter == 4),
    ];
    for &(tx, tw, lbl, act) in &tabs {
        if tx + tw > r.x + r.w - 8 {
            continue;
        }
        canvas.panel(
            tx,
            tab_y,
            tw,
            24,
            if act { 0xFF1D_4ED8 } else { 0xFF1E_293B },
            if act { 0xFF7D_D3FC } else { 0xFF47_5569 },
            0,
            5,
            240,
        );
        canvas.text_fit(tx + 6, tab_y + 8, tw - 12, 0xFFF8_FAFC, 1, lbl);
    }

    let act_list = active_list_ref();
    let active_cnt = (act_list.count as usize).min(act_list.entries.len());

    // Device Manager dedicated view
    if filter == 4 {
        let hdr_y = tab_y + 34;
        canvas.text_fit(
            r.x + 14,
            hdr_y,
            r.w - 28,
            0xFF2D_D4BF,
            1,
            b"ABANTO DEVICE MANAGER  (KIND  ID   NAME         REV PCI       MEM   STATE)",
        );
        let rows_y = hdr_y + 18;
        let sel = (win.apm_act_sel as usize).min(active_cnt.saturating_sub(1));
        for row in 0..active_cnt.min(12) {
            let e = &act_list.entries[row];
            let is_sel = row == sel;
            let ry = rows_y + (row as i32) * 24;
            if ry + 24 > body.y + body.h - 22 {
                break;
            }
            canvas.panel(
                r.x + 12,
                ry,
                r.w - 24,
                22,
                if is_sel { 0xFF1E_3A5F } else { 0xFF0F_172A },
                if is_sel { 0xFF2D_D4BF } else { 0xFF33_4155 },
                0,
                4,
                230,
            );
            let line = format_active_row(e, is_sel);
            canvas.text_fit(
                r.x + 18,
                ry + 7,
                r.w - 36,
                if e.pkg_kind == PKG_KIND_AEP { 0xFFC4_B5FD } else { 0xFF34_D399 },
                1,
                line.as_bytes(),
            );
        }
        canvas.text_fit(
            body.x + 10,
            body.y + body.h - 18,
            body.w - 20,
            0xFF38_BDF8,
            1,
            b"Live Ring-3 Hardware Drivers (.adm) & Zero-HW Sandboxed Apps (.aep)",
        );
        return;
    }

    let browser_y = tab_y + 30;
    let cat = catalog_list_ref();
    let cat_total = (cat.count as usize).min(cat.entries.len());
    let mut filtered = [0usize; 16];
    let mut filtered_cnt = 0usize;
    for i in 0..cat_total {
        if filter_matches(filter, cat.entries[i].path_bytes()) && filtered_cnt < 16 {
            filtered[filtered_cnt] = i;
            filtered_cnt += 1;
        }
    }
    let sel_cat = (win.apm_cat_sel as usize).min(filtered_cnt.saturating_sub(1));

    for row in 0..filtered_cnt.min(5) {
        let entry = &cat.entries[filtered[row]];
        let is_sel = row == sel_cat;
        let ry = browser_y + (row as i32) * 24;
        canvas.panel(
            r.x + 12,
            ry,
            r.w - 24,
            22,
            if is_sel { 0xFF1E_3A5F } else { 0xFF0F_172A },
            if is_sel { 0xFF38_BDF8 } else { 0xFF33_4155 },
            0,
            4,
            225,
        );
        let line = format_catalog_row(entry, is_sel);
        let col = if entry.running != 0 {
            0xFF38_BDF8
        } else if entry.loaded != 0 {
            0xFF34_D399
        } else {
            0xFFE2_E8F0
        };
        canvas.text_fit(r.x + 18, ry + 7, r.w - 36, col, 1, line.as_bytes());
    }

    let act_bar_y = browser_y + 5 * 24 + 8;
    let action_btns: [(i32, i32, &[u8], u32, u32); 4] = [
        (r.x + 12, 102, b"+ INSTALL", 0xFF06_5F46, 0xFF34_D399),
        (r.x + 120, 98, b"> RUN APP", 0xFF5B_21B6, 0xFFA7_8BFA),
        (r.x + 224, 92, b"^ UPDATE", 0xFF1E_40AF, 0xFF60_A5FA),
        (r.x + 322, 92, b"- REMOVE", 0xFF7F_1D1D, 0xFFF8_7171),
    ];
    for &(bx, bw, lbl, fill, brd) in &action_btns {
        canvas.panel(bx, act_bar_y, bw, 26, fill, brd, 0, 5, 245);
        canvas.text(bx + 8, act_bar_y + 9, 0xFFF8_FAFC, 1, lbl);
    }

    let hdr_y = act_bar_y + 34;
    canvas.text_fit(
        r.x + 14,
        hdr_y,
        r.w - 28,
        0xFF2D_D4BF,
        1,
        b"ACTIVE PACKAGES  (KIND  ID   NAME         REV HW/CAPS  MEM  STATE)",
    );
    let rows_y = hdr_y + 18;
    let sel_act = (win.apm_act_sel as usize).min(active_cnt.saturating_sub(1));
    for row in 0..active_cnt.min(5) {
        let e = &act_list.entries[row];
        let is_sel = row == sel_act;
        let ry = rows_y + (row as i32) * 24;
        if ry + 24 > body.y + body.h - 20 {
            break;
        }
        canvas.panel(
            r.x + 12,
            ry,
            r.w - 24,
            22,
            if is_sel { 0xFF1E_3A5F } else { 0xFF0F_172A },
            if is_sel { 0xFF2D_D4BF } else { 0xFF33_4155 },
            0,
            4,
            225,
        );
        let line = format_active_row(e, is_sel);
        canvas.text_fit(
            r.x + 18,
            ry + 7,
            r.w - 36,
            if e.pkg_kind == PKG_KIND_AEP { 0xFFC4_B5FD } else { 0xFFF8_FAFC },
            1,
            line.as_bytes(),
        );
    }

    canvas.text_fit(body.x + 10, body.y + body.h - 18, body.w - 20, 0xFF38_BDF8, 1, win.status_bytes());
}

fn render_firefox_body(canvas: &GpuCanvas, win: &Window, volume: &GuiVfsClient, body: Rect) {
    let r = win.rect;
    let tab_y = r.y + TITLE_H + 8;
    let pages: [(i32, i32, &[u8], u8); 3] = [
        (r.x + 14, 120, b"Mesh Home", 0),
        (r.x + 140, 130, b"AppData Sandbox", 1),
        (r.x + 276, 130, b"Drivers Info", 2),
    ];
    for &(px, pw, lbl, idx) in &pages {
        let act = win.app_page == idx;
        canvas.panel(
            px,
            tab_y,
            pw,
            24,
            if act { 0xFFEA_580C } else { 0xFF1E_293B },
            if act { 0xFFFD_BA74 } else { 0xFF47_5569 },
            0,
            5,
            235,
        );
        canvas.text(px + 8, tab_y + 8, 0xFFF8_FAFC, 1, lbl);
    }

    let addr_y = tab_y + 32;
    canvas.panel(body.x + 8, addr_y, body.w - 16, 22, 0xFF0F_172A, 0xFF60_A5FA, 0, 4, 245);
    let url = match win.app_page {
        1 => b"URL: abanto://users/appdata/firefox/session.dat".as_slice(),
        2 => b"URL: abanto://system/drivers/status".as_slice(),
        _ => b"URL: abanto://mesh.local/v8".as_slice(),
    };
    canvas.text_fit(body.x + 16, addr_y + 7, body.w - 32, 0xFF93_C5FD, 1, url);

    let page_y = addr_y + 30;
    canvas.panel(body.x + 8, page_y, body.w - 16, (body.h - 90).max(80), 0xFF0D_1628, 0xFF33_4155, 0, 6, 245);
    match win.app_page {
        1 => {
            canvas.text(body.x + 20, page_y + 16, 0xFF34_D399, 1, b"FIREFOX AEP8 SANDBOX STORAGE");
            canvas.text(body.x + 20, page_y + 40, 0xFFE2_E8F0, 1, b"RW Allowed: abanto://users/appdata/firefox/");
            canvas.text(body.x + 20, page_y + 62, 0xFFF8_7171, 1, b"System/Kernel Folders: BLOCKED (Capability Ring-3)");
        }
        2 => {
            canvas.text(body.x + 20, page_y + 16, 0xFF38_BDF8, 1, b"ABANTO VFS & KERNEL MESH STATUS");
            let mut f = LineFmt::new();
            f.push_str("VFS Driver: ");
            f.push_bytes(volume.driver_label_bytes());
            f.push_str(" | Epoch: ");
            f.push_u64(volume.active_epoch);
            canvas.text_fit(body.x + 20, page_y + 42, body.w - 40, 0xFFE2_E8F0, 1, f.as_bytes());
            let mut f2 = LineFmt::new();
            f2.push_str("Inodes: ");
            f2.push_u64(volume.inode_count as u64);
            f2.push_str(" | Snapshots: ");
            f2.push_u64(volume.snap_count as u64);
            canvas.text_fit(body.x + 20, page_y + 64, body.w - 40, 0xFF34_D399, 1, f2.as_bytes());
        }
        _ => {
            canvas.text(body.x + 20, page_y + 16, 0xFFFB_923C, 2, b"ABANTO WEBMESH v8.0");
            canvas.text(body.x + 20, page_y + 48, 0xFFE2_E8F0, 1, b"Firefox.aep running in isolated AEP8 Ring-3 CR3");
            canvas.text(body.x + 20, page_y + 70, 0xFF34_D399, 1, b"Zero-HW Sandbox: Heap + AFS AppData + AsutraRing");
        }
    }
    canvas.text_fit(body.x + 12, body.y + body.h - 18, body.w - 24, 0xFF38_BDF8, 1, win.status_bytes());
}

fn render_video_body(canvas: &GpuCanvas, win: &Window, body: Rect) {
    let screen = Rect {
        x: body.x + 10,
        y: body.y + 10,
        w: body.w - 20,
        h: (body.h - 76).max(80),
    };
    canvas.panel(screen.x, screen.y, screen.w, screen.h, 0xFF04_0812, 0xFF4C_1D95, 0, 6, 250);

    // Animated ASBC 4K spectrum bars inside player viewport
    let bar_cnt = 10;
    let bw = ((screen.w - 24) / bar_cnt).max(12);
    let max_bh = (screen.h - 46).max(20);
    let t = win.app_tick;
    let palette: [u32; 5] = [0xFF38_BDF8, 0xFF81_8CF8, 0xFFC0_84FC, 0xFF34_D399, 0xFFF4_72B6];
    for b in 0..bar_cnt {
        let phase = ((t / 3) + (b as u32) * 5) % 16;
        let tri = if phase < 8 { phase + 2 } else { 18 - phase };
        let bh = ((tri as i32) * max_bh) / 10;
        let bx = screen.x + 12 + b * bw;
        let by = screen.y + screen.h - 14 - bh;
        let col = palette[(b as usize) % palette.len()];
        canvas.panel(bx + 2, by, bw - 6, bh, col, 0xFF1E_1B4B, 2, 3, 220);
    }

    canvas.text_fit(
        screen.x + 12,
        screen.y + 10,
        screen.w - 24,
        0xFFE9_D5FF,
        1,
        if win.app_playing {
            b"ASBC 4K PIPELINE | 60 FPS | STREAMING"
        } else {
            b"ASBC 4K PIPELINE | PAUSED"
        },
    );

    let r = win.rect;
    let btn_y = r.y + r.h - 54;
    canvas.panel(r.x + 16, btn_y, 96, 24, 0xFF5B_21B6, 0xFFA7_8BFA, 0, 5, 240);
    canvas.text(
        r.x + 26,
        btn_y + 8,
        0xFFF8_FAFC,
        1,
        if win.app_playing { b"|| Pause" } else { b"> Play" },
    );
    canvas.panel(r.x + 120, btn_y, 72, 24, 0xFF1E_293B, 0xFF60_A5FA, 0, 5, 240);
    canvas.text(r.x + 132, btn_y + 8, 0xFFF8_FAFC, 1, b"Reset");

    canvas.text_fit(body.x + 10, body.y + body.h - 18, body.w - 20, 0xFFC4_B5FD, 1, win.status_bytes());
}

fn render_external_aep_body(canvas: &GpuCanvas, win: &Window, body: Rect) {
    canvas.text_fit(body.x + 16, body.y + 20, body.w - 32, 0xFFE9_D5FF, 2, win.app_name_bytes());
    let mut uf = LineFmt::new();
    uf.push_str("Package : ");
    uf.push_bytes(win.app_uri_bytes());
    canvas.text_fit(body.x + 16, body.y + 54, body.w - 32, 0xFFE2_E8F0, 1, uf.as_bytes());

    let mut df = LineFmt::new();
    df.push_str("AppData : abanto://users/appdata/");
    df.push_bytes(win.app_name_bytes());
    df.push_str("/");
    canvas.text_fit(body.x + 16, body.y + 78, body.w - 32, 0xFF34_D399, 1, df.as_bytes());

    canvas.text_fit(
        body.x + 16,
        body.y + 106,
        body.w - 32,
        0xFF94_A3B8,
        1,
        b"Isolation: Zero-HW Ring-3 AEP8 (No MMIO/DMA/IRQ)",
    );
    canvas.text_fit(body.x + 16, body.y + body.h - 20, body.w - 32, 0xFF38_BDF8, 1, win.status_bytes());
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

    // Aero Glass Taskbar Backing + Top Gloss Strip
    canvas.panel(0, ty, w, TASKBAR_H, 0xFF0C_223E, 0xFF60_A5FA, 0, 0, 234);
    canvas.panel(0, ty + 1, w, 12, 0xFF7D_D3FC, 0xFF0C_223E, 2, 0, 65);

    // Left: Glowing Abanto Start Orb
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

    // Pinned Chrome Quick-Launch Dock Button right next to Start Orb
    let dock = wm.taskbar_chrome_dock_rect();
    canvas.panel(dock.x, dock.y, dock.w, dock.h, 0xFF0F_2444, 0xFF7D_D3FC, 0, 8, 240);
    draw_chrome_logo(canvas, dock.x + 7, dock.y + 6, 22);

    // Middle: Taskbar button per open window instance
    let mut active_win_total = 0usize;
    for i in 0..wm.z_count {
        if win_ref(wm.z_order[i]).active {
            active_win_total += 1;
        }
    }

    let mut vis_i = 0usize;
    for slot in 0..crate::wm::MAX_WINDOWS {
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

    // Right System Tray + [KB] On-Screen Keyboard Toggle + Live Clock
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

    // Format ticking HH:MM:SS clock from Kernel QueryClock ticks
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

    // Far-right Win7 "Show Desktop" Glass Sliver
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
    // Outer dark sapphire Aero border
    canvas.panel(sm.x, sm.y, sm.w, sm.h, 0xFF0E_2442, 0xFF7D_D3FC, 0, 10, 242);

    // Left Pinned Apps Frost Pane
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

    // Right System Links + Power Controls Pane
    let rx = sm.x + left_w + 16;
    let rw = sm.w - left_w - 24;
    canvas.text(rx + 6, sm.y + 18, 0xFFE0_F2FE, 1, b"ABANTO v8.0 USER");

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

    // Bottom Power Buttons: [Sleep] [Restart] [Off]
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

fn draw_chrome_logo(canvas: &GpuCanvas, x: i32, y: i32, size: i32) {
    let half = (size / 2).max(4);
    let inner = (size / 2).max(6);
    let ioff = (size - inner) / 2;
    // Top red arc band
    canvas.panel(x, y, size, half, 0xFFEA_4335, 0xFFEA_4335, 0, 6, 255);
    // Bottom-left green arc band
    canvas.panel(x, y + half, half, size - half, 0xFF34_A853, 0xFF34_A853, 0, 5, 255);
    // Bottom-right yellow arc band
    canvas.panel(x + half, y + half, size - half, size - half, 0xFFFB_BC05, 0xFFFB_BC05, 0, 5, 255);
    // Center white ring + Chrome blue core
    canvas.panel(x + ioff - 1, y + ioff - 1, inner + 2, inner + 2, 0xFFF8_FAFC, 0xFFF8_FAFC, 0, 6, 255);
    canvas.panel(x + ioff + 1, y + ioff + 1, (inner - 2).max(4), (inner - 2).max(4), 0xFF42_85F4, 0xFF93_C5FD, 0, 5, 255);
}

fn render_chrome_body(
    canvas: &GpuCanvas,
    win: &Window,
    body: Rect,
    is_focus: bool,
    frame_idx: u64,
) {
    if win.chrome_idx < 0 {
        return;
    }
    let cs = chrome_ref(win.chrome_idx as usize);
    let tab = &cs.tabs[cs.active_tab];

    // 1. Multi-tab Strip
    let tab_y = body.y + 4;
    let tab_w = ((body.w - 42) / (CHROME_MAX_TABS as i32)).clamp(84, 150);
    for i in 0..CHROME_MAX_TABS {
        let t = &cs.tabs[i];
        if !t.active {
            continue;
        }
        let tx = body.x + 6 + (i as i32) * (tab_w + 2);
        let is_cur = i == cs.active_tab;
        canvas.panel(
            tx,
            tab_y,
            tab_w,
            24,
            if is_cur { 0xFF1E_3A5F } else { 0xFF0F_172A },
            if is_cur { 0xFF7D_D3FC } else { 0xFF33_4155 },
            0,
            6,
            245,
        );
        draw_chrome_logo(canvas, tx + 5, tab_y + 5, 14);
        canvas.text_fit(tx + 22, tab_y + 8, tab_w - 42, 0xFFF8_FAFC, 1, t.title_bytes());
        canvas.text(tx + tab_w - 14, tab_y + 8, 0xFF94_A3B8, 1, b"x");
    }
    let plus_x = body.x + 6 + (CHROME_MAX_TABS as i32) * (tab_w + 2);
    canvas.panel(plus_x, tab_y, 26, 24, 0xFF1E_293B, 0xFF60_A5FA, 0, 5, 235);
    canvas.text(plus_x + 9, tab_y + 8, 0xFFF8_FAFC, 1, b"+");

    // 2. Navigation Toolbar + Omnibox + Controls
    let nav_y = tab_y + 28;
    let nav_btns: [(i32, &[u8]); 4] = [
        (body.x + 6, b"<"),
        (body.x + 32, b">"),
        (body.x + 58, b"R"),
        (body.x + 84, b"H"),
    ];
    for &(nx, lbl) in &nav_btns {
        canvas.panel(nx, nav_y, 24, 24, 0xFF16_2844, 0xFF47_5569, 0, 5, 240);
        canvas.text(nx + 8, nav_y + 8, 0xFFE2_E8F0, 1, lbl);
    }

    let right_ctrl_w = 122;
    let omni_w = (body.w - 120 - right_ctrl_w).max(120);
    let omni_x = body.x + 114;
    canvas.panel(
        omni_x,
        nav_y,
        omni_w,
        24,
        0xFF06_0D1A,
        if cs.omnibox_focused { 0xFF38_BDF8 } else { 0xFF47_5569 },
        0,
        10,
        250,
    );
    let lock_col = if tab.tls_on { 0xFF34_D399 } else { 0xFFFB_BF24 };
    canvas.text(omni_x + 8, nav_y + 8, lock_col, 1, if tab.tls_on { b"L" } else { b"!" });
    let mut of = LineFmt::new();
    let inp = &cs.omnibox[..cs.omnibox_len];
    of.push_bytes(inp);
    if is_focus && cs.omnibox_focused && (frame_idx / 16) % 2 == 0 {
        of.push_str("_");
    }
    canvas.text_fit(omni_x + 22, nav_y + 8, omni_w - 58, 0xFFE2_E8F0, 1, of.as_bytes());
    let alpn = match tab.alpn {
        3 => b"H3".as_slice(),
        2 => b"H2".as_slice(),
        _ => b"H1".as_slice(),
    };
    canvas.text(omni_x + omni_w - 28, nav_y + 8, 0xFF38_BDF8, 1, alpn);

    let rx = omni_x + omni_w + 6;
    canvas.panel(rx, nav_y, 26, 24, 0xFF1E_293B, 0xFFFB_BF24, 0, 5, 240);
    canvas.text(rx + 9, nav_y + 8, 0xFFFB_BF24, 1, b"*");

    canvas.panel(
        rx + 30,
        nav_y,
        40,
        24,
        if tab.view_mode == 1 { 0xFF1D_4ED8 } else { 0xFF1E_293B },
        0xFF60_A5FA,
        0,
        5,
        240,
    );
    canvas.text(rx + 38, nav_y + 8, 0xFFF8_FAFC, 1, b"HIS");

    canvas.panel(
        rx + 74,
        nav_y,
        40,
        24,
        if tab.bridge_mode { 0xFF06_5F46 } else { 0xFF1E_293B },
        if tab.bridge_mode { 0xFF34_D399 } else { 0xFFA7_8BFA },
        0,
        5,
        240,
    );
    canvas.text(rx + 86, nav_y + 8, 0xFFF8_FAFC, 1, b"V8");

    // 3. Bookmark Bar
    let bm_y = nav_y + 28;
    let bm_cnt = cs.bookmark_count.min(CHROME_MAX_BOOKMARKS);
    for i in 0..bm_cnt {
        let bx = body.x + 8 + (i as i32) * 82;
        if bx + 78 > body.x + body.w - 6 {
            break;
        }
        canvas.panel(bx, bm_y, 78, 20, 0xFF12_2138, 0xFF33_4155, 0, 4, 230);
        canvas.text_fit(bx + 6, bm_y + 6, 66, 0xFFBA_E6FD, 1, cs.bookmarks[i].label_bytes());
    }

    // 4. Main Viewport (History View | CRB1 60 FPS Bridge | Native HTML5+CSS3+JS DOM)
    let page_y = bm_y + 26;
    let page_h = (body.y + body.h - page_y - 22).max(90);
    canvas.panel(body.x + 6, page_y, body.w - 12, page_h, tab.bg_color, 0xFF33_4155, 0, 6, 250);

    if tab.view_mode == 1 {
        canvas.text(body.x + 18, page_y + 12, 0xFF38_BDF8, 1, b"BROWSING HISTORY (Click to Reopen)");
        for i in 0..cs.history_count {
            let hy = page_y + 34 + (i as i32) * 22;
            if hy + 20 > page_y + page_h - 6 {
                break;
            }
            canvas.panel(body.x + 16, hy, body.w - 32, 20, 0xFF0F_172A, 0xFF33_4155, 0, 4, 230);
            canvas.text_fit(
                body.x + 24,
                hy + 6,
                body.w - 48,
                0xFFE2_E8F0,
                1,
                &cs.history[i][..cs.history_lens[i] as usize],
            );
        }
    } else if tab.bridge_mode {
        canvas.text(body.x + 20, page_y + 14, 0xFF34_D399, 1, b"CRB1 60 FPS REMOTE CHROMIUM / V8 BRIDGE ACTIVE");
        let mut bf = LineFmt::new();
        bf.push_str("Stream: VideoTileFrame | Seq=");
        bf.push_u64(cs.bridge_seq as u64);
        bf.push_str(" | Frames=");
        bf.push_u64(cs.bridge_frames as u64);
        canvas.text_fit(body.x + 20, page_y + 36, body.w - 40, 0xFFE2_E8F0, 1, bf.as_bytes());
        let bars = 8;
        let bw = ((body.w - 60) / bars).max(20);
        for b in 0..bars {
            let phase = ((cs.bridge_frames / 2) + (b as u32) * 3) % 12;
            let bh = 22 + (phase as i32) * 6;
            let bx = body.x + 24 + b * bw;
            let by = page_y + page_h - 18 - bh;
            let col = if b % 3 == 0 {
                0xFF42_85F4
            } else if b % 3 == 1 {
                0xFF34_A853
            } else {
                0xFFFB_BC05
            };
            canvas.panel(bx, by, bw - 8, bh, col, 0xFF1E_293B, 2, 4, 220);
        }
    } else {
        let mut row_y = page_y + 14;
        for i in 0..tab.dom_count as usize {
            if row_y + 18 > page_y + 182 {
                break;
            }
            let txt = &tab.dom_lines[i][..tab.dom_lens[i] as usize];
            let scale = if i == 0 { 1 } else { 1 };
            canvas.text_fit(body.x + 20, row_y, body.w - 40, tab.dom_colors[i], scale, txt);
            row_y += if i == 0 { 28 } else { 22 };
        }
        if tab.cta_len > 0 && page_y + 214 < page_y + page_h {
            canvas.panel(body.x + 20, page_y + 188, 196, 26, 0xFF1D_4ED8, 0xFF7D_D3FC, 0, 6, 245);
            canvas.text_fit(body.x + 32, page_y + 197, 172, 0xFFF8_FAFC, 1, tab.cta_bytes());
        }
    }

    // 5. Status Bar
    canvas.text_fit(
        body.x + 10,
        body.y + body.h - 16,
        body.w - 20,
        0xFF38_BDF8,
        1,
        tab.status_bytes(),
    );
}
