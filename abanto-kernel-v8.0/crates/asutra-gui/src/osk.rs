//! Always-On-Top On-Screen Virtual Keyboard Renderer & Input Injector (`#![no_std]`)
//!
//! Renders the interactive `keyboard.aep` (`AEP8`) virtual keyboard inside ASUTRA-GUI
//! without stealing keyboard focus from the active window (Terminal, Chrome Omnibox,
//! or Abanto Explorer). Keystrokes are injected into the shared `AsutraInputRing` via
//! `SyscallNumber::InjectKeyEvent`, and theme/size settings are persisted to
//! `abanto://users/appdata/keyboard/settings.cfg`.

use abanto_abi::syscall::sys_inject_key_event;

use crate::render::GpuCanvas;
use crate::vfs::{GuiVfsClient, LineFmt};
use crate::wm::{win_mut, win_ref, Rect, Window, WindowManager, TITLE_H};

pub const OSK_SETTINGS_URI: &[u8] = b"abanto://users/appdata/keyboard/settings.cfg";
pub const OSK_APPDATA_DIR: &[u8] = b"abanto://users/appdata/keyboard";

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum OskKeyKind {
    Char,
    Shift,
    Caps,
    Backspace,
    Tab,
    Enter,
    Escape,
    Space,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
}

#[derive(Copy, Clone)]
pub struct OskKeyDef {
    pub row: u8,
    /// Width in quarter-units (4 = 1 standard key).
    pub w_q: u8,
    pub kind: OskKeyKind,
    pub hid_usage: u16,
    pub normal: u8,
    pub shifted: u8,
    pub lbl_norm: &'static [u8],
    pub lbl_shift: &'static [u8],
}

pub const OSK_KEYS: &[OskKeyDef] = &[
    // Row 0: Esc, 1..0, -, =, Bksp (sum = 64 quarter-units = 16 keys)
    OskKeyDef { row: 0, w_q: 5, kind: OskKeyKind::Escape, hid_usage: 0x29, normal: 0x1B, shifted: 0x1B, lbl_norm: b"Esc", lbl_shift: b"Esc" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x1E, normal: b'1', shifted: b'!', lbl_norm: b"1", lbl_shift: b"!" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x1F, normal: b'2', shifted: b'@', lbl_norm: b"2", lbl_shift: b"@" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x20, normal: b'3', shifted: b'#', lbl_norm: b"3", lbl_shift: b"#" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x21, normal: b'4', shifted: b'$', lbl_norm: b"4", lbl_shift: b"$" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x22, normal: b'5', shifted: b'%', lbl_norm: b"5", lbl_shift: b"%" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x23, normal: b'6', shifted: b'^', lbl_norm: b"6", lbl_shift: b"^" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x24, normal: b'7', shifted: b'&', lbl_norm: b"7", lbl_shift: b"&" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x25, normal: b'8', shifted: b'*', lbl_norm: b"8", lbl_shift: b"*" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x26, normal: b'9', shifted: b'(', lbl_norm: b"9", lbl_shift: b"(" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x27, normal: b'0', shifted: b')', lbl_norm: b"0", lbl_shift: b")" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x2D, normal: b'-', shifted: b'_', lbl_norm: b"-", lbl_shift: b"_" },
    OskKeyDef { row: 0, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x2E, normal: b'=', shifted: b'+', lbl_norm: b"=", lbl_shift: b"+" },
    OskKeyDef { row: 0, w_q: 7, kind: OskKeyKind::Backspace, hid_usage: 0x2A, normal: 0x08, shifted: 0x08, lbl_norm: b"Bksp", lbl_shift: b"Bksp" },

    // Row 1: Tab, Q..P, [, ], / (sum = 60? padded nicely to 64)
    OskKeyDef { row: 1, w_q: 6, kind: OskKeyKind::Tab, hid_usage: 0x2B, normal: b'\t', shifted: b'\t', lbl_norm: b"Tab", lbl_shift: b"Tab" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x14, normal: b'q', shifted: b'Q', lbl_norm: b"q", lbl_shift: b"Q" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x1A, normal: b'w', shifted: b'W', lbl_norm: b"w", lbl_shift: b"W" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x08, normal: b'e', shifted: b'E', lbl_norm: b"e", lbl_shift: b"E" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x15, normal: b'r', shifted: b'R', lbl_norm: b"r", lbl_shift: b"R" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x17, normal: b't', shifted: b'T', lbl_norm: b"t", lbl_shift: b"T" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x1C, normal: b'y', shifted: b'Y', lbl_norm: b"y", lbl_shift: b"Y" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x18, normal: b'u', shifted: b'U', lbl_norm: b"u", lbl_shift: b"U" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x0C, normal: b'i', shifted: b'I', lbl_norm: b"i", lbl_shift: b"I" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x12, normal: b'o', shifted: b'O', lbl_norm: b"o", lbl_shift: b"O" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x13, normal: b'p', shifted: b'P', lbl_norm: b"p", lbl_shift: b"P" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x2F, normal: b'[', shifted: b'{', lbl_norm: b"[", lbl_shift: b"{" },
    OskKeyDef { row: 1, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x30, normal: b']', shifted: b'}', lbl_norm: b"]", lbl_shift: b"}" },
    OskKeyDef { row: 1, w_q: 6, kind: OskKeyKind::Char, hid_usage: 0x38, normal: b'/', shifted: b'?', lbl_norm: b"/", lbl_shift: b"?" },

    // Row 2: Caps, A..L, ;, ., Enter (sum = 60 -> 64)
    OskKeyDef { row: 2, w_q: 8, kind: OskKeyKind::Caps, hid_usage: 0x39, normal: 0, shifted: 0, lbl_norm: b"Caps", lbl_shift: b"CAPS" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x04, normal: b'a', shifted: b'A', lbl_norm: b"a", lbl_shift: b"A" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x16, normal: b's', shifted: b'S', lbl_norm: b"s", lbl_shift: b"S" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x07, normal: b'd', shifted: b'D', lbl_norm: b"d", lbl_shift: b"D" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x09, normal: b'f', shifted: b'F', lbl_norm: b"f", lbl_shift: b"F" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x0A, normal: b'g', shifted: b'G', lbl_norm: b"g", lbl_shift: b"G" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x0B, normal: b'h', shifted: b'H', lbl_norm: b"h", lbl_shift: b"H" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x0D, normal: b'j', shifted: b'J', lbl_norm: b"j", lbl_shift: b"J" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x0E, normal: b'k', shifted: b'K', lbl_norm: b"k", lbl_shift: b"K" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x0F, normal: b'l', shifted: b'L', lbl_norm: b"l", lbl_shift: b"L" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x33, normal: b';', shifted: b':', lbl_norm: b";", lbl_shift: b":" },
    OskKeyDef { row: 2, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x37, normal: b'.', shifted: b'>', lbl_norm: b".", lbl_shift: b">" },
    OskKeyDef { row: 2, w_q: 8, kind: OskKeyKind::Enter, hid_usage: 0x28, normal: b'\n', shifted: b'\n', lbl_norm: b"Enter", lbl_shift: b"Enter" },

    // Row 3: Shift, Z..M, ,, :, Up (sum = 60 -> 64)
    OskKeyDef { row: 3, w_q: 10, kind: OskKeyKind::Shift, hid_usage: 0xE1, normal: 0, shifted: 0, lbl_norm: b"Shift", lbl_shift: b"SHIFT" },
    OskKeyDef { row: 3, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x1D, normal: b'z', shifted: b'Z', lbl_norm: b"z", lbl_shift: b"Z" },
    OskKeyDef { row: 3, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x1B, normal: b'x', shifted: b'X', lbl_norm: b"x", lbl_shift: b"X" },
    OskKeyDef { row: 3, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x06, normal: b'c', shifted: b'C', lbl_norm: b"c", lbl_shift: b"C" },
    OskKeyDef { row: 3, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x19, normal: b'v', shifted: b'V', lbl_norm: b"v", lbl_shift: b"V" },
    OskKeyDef { row: 3, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x05, normal: b'b', shifted: b'B', lbl_norm: b"b", lbl_shift: b"B" },
    OskKeyDef { row: 3, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x11, normal: b'n', shifted: b'N', lbl_norm: b"n", lbl_shift: b"N" },
    OskKeyDef { row: 3, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x10, normal: b'm', shifted: b'M', lbl_norm: b"m", lbl_shift: b"M" },
    OskKeyDef { row: 3, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x36, normal: b',', shifted: b'<', lbl_norm: b",", lbl_shift: b"<" },
    OskKeyDef { row: 3, w_q: 4, kind: OskKeyKind::Char, hid_usage: 0x34, normal: b'\'', shifted: b'"', lbl_norm: b"'", lbl_shift: b"\"" },
    OskKeyDef { row: 3, w_q: 6, kind: OskKeyKind::ArrowUp, hid_usage: 0x52, normal: 0, shifted: 0, lbl_norm: b"^", lbl_shift: b"^" },
    OskKeyDef { row: 3, w_q: 8, kind: OskKeyKind::Shift, hid_usage: 0xE5, normal: 0, shifted: 0, lbl_norm: b"Shift", lbl_shift: b"SHIFT" },

    // Row 4: :, _, Space, Left, Down, Right (sum = 60 -> 64)
    OskKeyDef { row: 4, w_q: 5, kind: OskKeyKind::Char, hid_usage: 0x33, normal: b':', shifted: b':', lbl_norm: b":", lbl_shift: b":" },
    OskKeyDef { row: 4, w_q: 5, kind: OskKeyKind::Char, hid_usage: 0x31, normal: b'\\', shifted: b'|', lbl_norm: b"\\", lbl_shift: b"|" },
    OskKeyDef { row: 4, w_q: 32, kind: OskKeyKind::Space, hid_usage: 0x2C, normal: b' ', shifted: b' ', lbl_norm: b"Space", lbl_shift: b"Space" },
    OskKeyDef { row: 4, w_q: 6, kind: OskKeyKind::ArrowLeft, hid_usage: 0x50, normal: 0, shifted: 0, lbl_norm: b"<", lbl_shift: b"<" },
    OskKeyDef { row: 4, w_q: 6, kind: OskKeyKind::ArrowDown, hid_usage: 0x51, normal: 0, shifted: 0, lbl_norm: b"v", lbl_shift: b"v" },
    OskKeyDef { row: 4, w_q: 6, kind: OskKeyKind::ArrowRight, hid_usage: 0x4F, normal: 0, shifted: 0, lbl_norm: b">", lbl_shift: b">" },
];

pub struct OskState {
    pub shift: bool,
    pub caps: bool,
    /// 0 = Aero Dark Glass, 1 = Aero Light, 2 = High Contrast
    pub theme: u8,
    /// 0 = Compact, 1 = Normal, 2 = Large
    pub size: u8,
    pub pressed_idx: i16,
    pub press_frames: u8,
    pub last_label: [u8; 8],
    pub last_len: u8,
    pub settings_saved: bool,
    pub loaded: bool,
}

impl OskState {
    pub const EMPTY: Self = Self {
        shift: false,
        caps: false,
        theme: 0,
        size: 1,
        pressed_idx: -1,
        press_frames: 0,
        last_label: [0; 8],
        last_len: 0,
        settings_saved: false,
        loaded: false,
    };

    pub fn set_last(&mut self, s: &[u8]) {
        let n = s.len().min(8);
        self.last_label[..n].copy_from_slice(&s[..n]);
        self.last_len = n as u8;
    }

    pub fn last_bytes(&self) -> &[u8] {
        &self.last_label[..self.last_len as usize]
    }
}

static mut OSK_STATE: OskState = OskState::EMPTY;
static mut OSK_VFS_SCRATCH: [u8; 256] = [0; 256];

pub fn osk_ref() -> &'static OskState {
    unsafe { &*core::ptr::addr_of!(OSK_STATE) }
}

pub fn osk_mut() -> &'static mut OskState {
    unsafe { &mut *core::ptr::addr_of_mut!(OSK_STATE) }
}

pub fn tick_osk_anim() {
    let st = osk_mut();
    if st.press_frames > 0 {
        st.press_frames -= 1;
        if st.press_frames == 0 {
            st.pressed_idx = -1;
        }
    }
}

pub fn osk_window_dims(size: u8) -> (i32, i32) {
    match size {
        0 => (516, 198),
        2 => (684, 260),
        _ => (600, 228),
    }
}

pub fn osk_load_settings(volume: &mut GuiVfsClient) {
    let st = osk_mut();
    if st.loaded || !volume.disk_backed {
        return;
    }
    st.loaded = true;
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(OSK_VFS_SCRATCH) };
    if let Ok(n) = volume.cat(OSK_SETTINGS_URI, scratch) {
        let bytes = &scratch[..n];
        let mut i = 0usize;
        while i < bytes.len() {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            let line = &bytes[start..i];
            if line == b"theme=light" {
                st.theme = 1;
            } else if line == b"theme=contrast" {
                st.theme = 2;
            } else if line == b"theme=dark" {
                st.theme = 0;
            } else if line == b"size=compact" {
                st.size = 0;
            } else if line == b"size=large" {
                st.size = 2;
            } else if line == b"size=normal" {
                st.size = 1;
            }
            while i < bytes.len() && (bytes[i] == b'\n' || bytes[i] == b'\r') {
                i += 1;
            }
        }
    }
}

fn osk_save_settings(volume: &mut GuiVfsClient) {
    let st = osk_mut();
    let theme_line: &[u8] = match st.theme {
        1 => b"theme=light\n",
        2 => b"theme=contrast\n",
        _ => b"theme=dark\n",
    };
    let size_line: &[u8] = match st.size {
        0 => b"size=compact\n",
        2 => b"size=large\n",
        _ => b"size=normal\n",
    };
    let mut cfg = [0u8; 48];
    cfg[..theme_line.len()].copy_from_slice(theme_line);
    cfg[theme_line.len()..theme_line.len() + size_line.len()].copy_from_slice(size_line);
    let len = theme_line.len() + size_line.len();
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(OSK_VFS_SCRATCH) };
    let _ = volume.mkdir(OSK_APPDATA_DIR);
    st.settings_saved = volume.write_file(OSK_SETTINGS_URI, &cfg[..len], scratch).is_ok();
}

pub fn osk_toolbar_rects(body: Rect) -> (Rect, Rect) {
    let btn_y = body.y + 4;
    let theme_r = Rect {
        x: body.x + body.w - 150,
        y: btn_y,
        w: 72,
        h: 20,
    };
    let size_r = Rect {
        x: body.x + body.w - 74,
        y: btn_y,
        w: 68,
        h: 20,
    };
    (theme_r, size_r)
}

pub fn osk_row_units(row: u8) -> i32 {
    let mut sum = 0i32;
    for k in OSK_KEYS {
        if k.row == row {
            sum += k.w_q as i32;
        }
    }
    sum.max(1)
}

pub fn osk_key_rect(body: Rect, key_idx: usize) -> Rect {
    let def = &OSK_KEYS[key_idx];
    let pad_x = 6;
    let top_y = body.y + 28;
    let avail_w = (body.w - pad_x * 2).max(160);
    let avail_h = (body.y + body.h - top_y - 6).max(100);
    let gap = 3;
    let row_h = ((avail_h - gap * 4) / 5).max(16);
    let ry = top_y + (def.row as i32) * (row_h + gap);

    let total_q = osk_row_units(def.row);
    let mut prefix_q = 0i32;
    for i in 0..key_idx {
        if OSK_KEYS[i].row == def.row {
            prefix_q += OSK_KEYS[i].w_q as i32;
        }
    }
    let x0 = body.x + pad_x + (prefix_q * avail_w) / total_q;
    let x1 = body.x + pad_x + ((prefix_q + def.w_q as i32) * avail_w) / total_q;
    Rect {
        x: x0,
        y: ry,
        w: (x1 - x0 - gap).max(12),
        h: row_h,
    }
}

pub fn handle_osk_click(
    slot: usize,
    cx: i32,
    cy: i32,
    wm: &mut WindowManager,
    volume: &mut GuiVfsClient,
    input_cap: Option<u64>,
) {
    let r = win_ref(slot).rect;
    let body = Rect {
        x: r.x + 6,
        y: r.y + TITLE_H,
        w: r.w - 12,
        h: (r.h - TITLE_H - 6).max(40),
    };

    let (theme_r, size_r) = osk_toolbar_rects(body);
    if theme_r.contains(cx, cy) {
        let st = osk_mut();
        st.theme = (st.theme + 1) % 3;
        osk_save_settings(volume);
        let msg: &[u8] = if st.settings_saved {
            b"Saved theme to abanto://users/appdata/keyboard/settings.cfg"
        } else {
            b"Theme updated (format AFS v24 to persist settings.cfg)"
        };
        win_mut(slot).set_status(msg);
        return;
    }
    if size_r.contains(cx, cy) {
        let st = osk_mut();
        st.size = (st.size + 1) % 3;
        let (nw, nh) = osk_window_dims(st.size);
        let wa = wm.work_area();
        let w = win_mut(slot);
        w.rect.w = nw.min(wa.w - 16);
        w.rect.h = nh.min(wa.h - 16);
        if w.rect.x + w.rect.w > wa.w {
            w.rect.x = (wa.w - w.rect.w).max(0);
        }
        if w.rect.y + w.rect.h > wa.h {
            w.rect.y = (wa.h - w.rect.h).max(0);
        }
        w.saved_rect = w.rect;
        osk_save_settings(volume);
        let msg: &[u8] = if st.settings_saved {
            b"Saved size to abanto://users/appdata/keyboard/settings.cfg"
        } else {
            b"Size updated (format AFS v24 to persist settings.cfg)"
        };
        win_mut(slot).set_status(msg);
        return;
    }

    for (idx, def) in OSK_KEYS.iter().enumerate() {
        let kr = osk_key_rect(body, idx);
        if !kr.contains(cx, cy) {
            continue;
        }
        let st = osk_mut();
        st.pressed_idx = idx as i16;
        st.press_frames = 10;

        match def.kind {
            OskKeyKind::Shift => {
                st.shift = !st.shift;
                st.set_last(b"Shift");
                return;
            }
            OskKeyKind::Caps => {
                st.caps = !st.caps;
                st.set_last(b"Caps");
                return;
            }
            _ => {}
        }

        let is_letter = def.normal.is_ascii_lowercase();
        let use_shifted = if is_letter {
            st.shift ^ st.caps
        } else {
            st.shift
        };
        let ascii = if use_shifted { def.shifted } else { def.normal };
        let mods = if st.shift { 0x02u8 } else { 0u8 };
        let lbl = if use_shifted { def.lbl_shift } else { def.lbl_norm };
        st.set_last(lbl);

        if let Some(icap) = input_cap {
            let _ = sys_inject_key_event(icap, def.hid_usage, ascii, mods, true);
            let _ = sys_inject_key_event(icap, def.hid_usage, ascii, mods, false);
        }

        if st.shift {
            st.shift = false;
        }
        return;
    }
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

    // Theme background
    canvas.panel(body.x + 2, body.y + 2, body.w - 4, body.h - 4, bg, key_border, 0, 6, 248);

    // Compact top status & settings bar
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

    // Keys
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
