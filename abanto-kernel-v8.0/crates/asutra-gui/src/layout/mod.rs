//! Geometric Layout Primitives & Responsive Widget Coordinates (`#![no_std]`)

pub const TASKBAR_H: i32 = 42;
pub const TITLE_H: i32 = 30;
pub const MIN_WIN_W: i32 = 300;
pub const MIN_WIN_H: i32 = 200;

#[derive(Copy, Clone, Eq, PartialEq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const ZERO: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    };

    #[inline]
    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    #[inline]
    pub fn intersects(&self, other: Self) -> bool {
        if self.w <= 0 || self.h <= 0 || other.w <= 0 || other.h <= 0 {
            return false;
        }
        let ax1 = self.x.saturating_add(self.w);
        let ay1 = self.y.saturating_add(self.h);
        let bx1 = other.x.saturating_add(other.w);
        let by1 = other.y.saturating_add(other.h);
        self.x < bx1 && ax1 > other.x && self.y < by1 && ay1 > other.y
    }

    #[inline]
    pub fn union(&self, other: Self) -> Self {
        if self.w <= 0 || self.h <= 0 {
            return other;
        }
        if other.w <= 0 || other.h <= 0 {
            return *self;
        }
        let x0 = self.x.min(other.x);
        let y0 = self.y.min(other.y);
        let x1 = self.x.saturating_add(self.w).max(other.x.saturating_add(other.w));
        let y1 = self.y.saturating_add(self.h).max(other.y.saturating_add(other.h));
        Self {
            x: x0,
            y: y0,
            w: x1.saturating_sub(x0).max(0),
            h: y1.saturating_sub(y0).max(0),
        }
    }

    #[inline]
    pub fn title_bar(&self) -> Self {
        Self {
            x: self.x,
            y: self.y,
            w: self.w,
            h: TITLE_H,
        }
    }

    #[inline]
    pub fn btn_close(&self) -> Self {
        Self {
            x: self.x + self.w - 34,
            y: self.y + 5,
            w: 28,
            h: 20,
        }
    }

    #[inline]
    pub fn btn_max(&self) -> Self {
        Self {
            x: self.x + self.w - 62,
            y: self.y + 5,
            w: 24,
            h: 20,
        }
    }

    #[inline]
    pub fn btn_min(&self) -> Self {
        Self {
            x: self.x + self.w - 90,
            y: self.y + 5,
            w: 24,
            h: 20,
        }
    }

    #[inline]
    pub fn resize_corner(&self) -> Self {
        Self {
            x: self.x + self.w - 10,
            y: self.y + self.h - 10,
            w: 12,
            h: 12,
        }
    }

    #[inline]
    pub fn resize_right(&self) -> Self {
        Self {
            x: self.x + self.w - 6,
            y: self.y + TITLE_H,
            w: 8,
            h: (self.h - TITLE_H - 10).max(0),
        }
    }

    #[inline]
    pub fn resize_bottom(&self) -> Self {
        Self {
            x: self.x + 8,
            y: self.y + self.h - 6,
            w: (self.w - 18).max(0),
            h: 8,
        }
    }
}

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
    // Row 0: Esc, 1..0, -, =, Bksp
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

    // Row 1: Tab, Q..P, [, ], /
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

    // Row 2: Caps, A..L, ;, ., Enter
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

    // Row 3: Shift, Z..M, ,, ', Up, Shift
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

    // Row 4: :, \, Space, Left, Down, Right
    OskKeyDef { row: 4, w_q: 5, kind: OskKeyKind::Char, hid_usage: 0x33, normal: b':', shifted: b':', lbl_norm: b":", lbl_shift: b":" },
    OskKeyDef { row: 4, w_q: 5, kind: OskKeyKind::Char, hid_usage: 0x31, normal: b'\\', shifted: b'|', lbl_norm: b"\\", lbl_shift: b"|" },
    OskKeyDef { row: 4, w_q: 32, kind: OskKeyKind::Space, hid_usage: 0x2C, normal: b' ', shifted: b' ', lbl_norm: b"Space", lbl_shift: b"Space" },
    OskKeyDef { row: 4, w_q: 6, kind: OskKeyKind::ArrowLeft, hid_usage: 0x50, normal: 0, shifted: 0, lbl_norm: b"<", lbl_shift: b"<" },
    OskKeyDef { row: 4, w_q: 6, kind: OskKeyKind::ArrowDown, hid_usage: 0x51, normal: 0, shifted: 0, lbl_norm: b"v", lbl_shift: b"v" },
    OskKeyDef { row: 4, w_q: 6, kind: OskKeyKind::ArrowRight, hid_usage: 0x4F, normal: 0, shifted: 0, lbl_norm: b">", lbl_shift: b">" },
];

pub fn osk_window_dims(size: u8) -> (i32, i32) {
    match size {
        0 => (516, 198),
        2 => (684, 260),
        _ => (600, 228),
    }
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
