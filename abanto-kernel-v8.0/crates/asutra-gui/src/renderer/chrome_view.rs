//! Chrome Browser & On-Screen Keyboard Render Views (`#![no_std]`)

use crate::compositor::GpuCanvas;
use crate::core::LineFmt;
use crate::layout::{osk_key_rect, osk_toolbar_rects, OskKeyKind, Rect, OSK_KEYS};
use crate::widgets::osk_ref;
use crate::window::{chrome_ref, Window, CHROME_MAX_BOOKMARKS, CHROME_MAX_TABS};

pub fn draw_chrome_logo(canvas: &GpuCanvas, x: i32, y: i32, size: i32) {
    let half = (size / 2).max(4);
    let inner = (size / 2).max(6);
    let ioff = (size - inner) / 2;
    canvas.panel(x, y, size, half, 0xFFEA_4335, 0xFFEA_4335, 0, 6, 255);
    canvas.panel(x, y + half, half, size - half, 0xFF34_A853, 0xFF34_A853, 0, 5, 255);
    canvas.panel(
        x + half,
        y + half,
        size - half,
        size - half,
        0xFFFB_BC05,
        0xFFFB_BC05,
        0,
        5,
        255,
    );
    canvas.panel(
        x + ioff - 1,
        y + ioff - 1,
        inner + 2,
        inner + 2,
        0xFFF8_FAFC,
        0xFFF8_FAFC,
        0,
        6,
        255,
    );
    canvas.panel(
        x + ioff + 1,
        y + ioff + 1,
        (inner - 2).max(4),
        (inner - 2).max(4),
        0xFF42_85F4,
        0xFF93_C5FD,
        0,
        5,
        255,
    );
}

pub fn render_chrome_body(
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
            canvas.text_fit(body.x + 20, row_y, body.w - 40, tab.dom_colors[i], 1, txt);
            row_y += if i == 0 { 28 } else { 22 };
        }
        if tab.cta_len > 0 && page_y + 214 < page_y + page_h {
            canvas.panel(body.x + 20, page_y + 188, 196, 26, 0xFF1D_4ED8, 0xFF7D_D3FC, 0, 6, 245);
            canvas.text_fit(body.x + 32, page_y + 197, 172, 0xFFF8_FAFC, 1, tab.cta_bytes());
        }
    }

    canvas.text_fit(
        body.x + 10,
        body.y + body.h - 16,
        body.w - 20,
        0xFF38_BDF8,
        1,
        tab.status_bytes(),
    );
}

pub fn render_osk_body(
    canvas: &GpuCanvas,
    win: &Window,
    body: Rect,
    cx: i32,
    cy: i32,
) {
    let st = osk_ref();
    let _ = win;

    let (bg, key_bg, key_border, key_fg, hover_bg, press_bg, active_bg, mod_bg) = match st.theme {
        1 => (
            0xFFD8_E4F2,
            0xFFF1_F5F9,
            0xFF64_748B,
            0xFF0F_172A,
            0xFFBA_E6FD,
            0xFF38_BDF8,
            0xFF02_84C7,
            0xFFE2_E8F0,
        ),
        2 => (
            0xFF00_0000,
            0xFF09_090B,
            0xFFFA_CC15,
            0xFFFF_FF00,
            0xFF27_272A,
            0xFFFA_CC15,
            0xFF22_D3EE,
            0xFF18_181B,
        ),
        _ => (
            0xFF08_1324,
            0xFF13_2640,
            0xFF47_5569,
            0xFFF1_F5F9,
            0xFF1D_4ED8,
            0xFF38_BDF8,
            0xFF02_84C7,
            0xFF0F_1F36,
        ),
    };

    canvas.panel(body.x + 2, body.y + 2, body.w - 4, body.h - 4, bg, key_border, 0, 6, 248);

    let mut sf = LineFmt::new();
    sf.push_str("OSK ");
    if st.shift {
        sf.push_str("[SHIFT] ");
    }
    if st.caps {
        sf.push_str("[CAPS] ");
    }
    if st.last_len > 0 {
        sf.push_str("Last:");
        sf.push_bytes(st.last_bytes());
    } else {
        sf.push_str("Focus-Safe");
    }
    canvas.text_fit(
        body.x + 8,
        body.y + 10,
        (body.w - 166).max(80),
        if st.theme == 1 { 0xFF0F_172A } else { 0xFF7D_D3FC },
        1,
        sf.as_bytes(),
    );

    let (theme_r, size_r) = osk_toolbar_rects(body);
    let theme_lbl: &[u8] = match st.theme {
        1 => b"Light",
        2 => b"Contr",
        _ => b"Dark",
    };
    let size_lbl: &[u8] = match st.size {
        0 => b"Small",
        2 => b"Large",
        _ => b"Norm",
    };
    canvas.panel(
        theme_r.x,
        theme_r.y,
        theme_r.w,
        theme_r.h,
        if theme_r.contains(cx, cy) { hover_bg } else { mod_bg },
        key_border,
        0,
        4,
        245,
    );
    canvas.text(theme_r.x + 12, theme_r.y + 6, key_fg, 1, theme_lbl);

    canvas.panel(
        size_r.x,
        size_r.y,
        size_r.w,
        size_r.h,
        if size_r.contains(cx, cy) { hover_bg } else { mod_bg },
        key_border,
        0,
        4,
        245,
    );
    canvas.text(size_r.x + 12, size_r.y + 6, key_fg, 1, size_lbl);

    for (idx, def) in OSK_KEYS.iter().enumerate() {
        let kr = osk_key_rect(body, idx);
        let hovered = kr.contains(cx, cy);
        let pressed = st.pressed_idx == idx as i16 && st.press_frames > 0;
        let is_active_mod =
            (def.kind == OskKeyKind::Shift && st.shift) || (def.kind == OskKeyKind::Caps && st.caps);
        let is_special = def.kind != OskKeyKind::Char;

        let fill = if pressed {
            press_bg
        } else if is_active_mod {
            active_bg
        } else if hovered {
            hover_bg
        } else if is_special {
            mod_bg
        } else {
            key_bg
        };
        let bdr = if pressed || hovered || is_active_mod {
            0xFF7D_D3FC
        } else {
            key_border
        };

        canvas.panel(kr.x, kr.y, kr.w, kr.h, fill, bdr, 0, 4, 245);
        if st.theme != 2 && (hovered || pressed || is_active_mod) {
            canvas.panel(kr.x + 2, kr.y + 2, kr.w - 4, 6, 0xFFE0_F2FE, fill, 2, 2, 95);
        }

        let is_letter = def.normal.is_ascii_lowercase();
        let use_shifted = if is_letter {
            st.shift ^ st.caps
        } else {
            st.shift
        };
        let lbl = if use_shifted { def.lbl_shift } else { def.lbl_norm };
        let lw = (lbl.len() as i32) * 8;
        let tx = kr.x + (kr.w - lw) / 2;
        let ty = kr.y + (kr.h - 8) / 2;
        let tc = if pressed && st.theme == 2 {
            0xFF00_0000
        } else if is_active_mod || pressed {
            0xFFFF_FFFF
        } else {
            key_fg
        };
        canvas.text_fit(tx.max(kr.x + 2), ty, (kr.w - 4).max(8), tc, 1, lbl);
    }
}
