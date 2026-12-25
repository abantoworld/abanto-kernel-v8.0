//! Built-in Window Body Render Views (`#![no_std]`)

use abanto_abi::module_lifecycle::PKG_KIND_AEP;

use crate::compositor::GpuCanvas;
use crate::core::{GuiVfsClient, LineFmt};
use crate::layout::{Rect, TITLE_H};
use crate::widgets::{
    active_list_ref, catalog_list_ref, filter_matches, format_active_row, format_catalog_row,
};
use crate::window::{exp_ref, term_ref, Window};

pub fn render_terminal_body(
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

pub fn render_explorer_body(canvas: &GpuCanvas, win: &Window, body: Rect) {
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

pub fn render_apm_body(canvas: &GpuCanvas, win: &Window, body: Rect) {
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

pub fn render_firefox_body(canvas: &GpuCanvas, win: &Window, volume: &GuiVfsClient, body: Rect) {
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

pub fn render_video_body(canvas: &GpuCanvas, win: &Window, body: Rect) {
    let screen = Rect {
        x: body.x + 10,
        y: body.y + 10,
        w: body.w - 20,
        h: (body.h - 76).max(80),
    };
    canvas.panel(screen.x, screen.y, screen.w, screen.h, 0xFF04_0812, 0xFF4C_1D95, 0, 6, 250);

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

pub fn render_external_aep_body(canvas: &GpuCanvas, win: &Window, body: Rect) {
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
