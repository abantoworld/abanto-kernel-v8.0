//! Full QWERTY + Function Key Layout & Theme Settings Codec (`#![no_std]`)

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum KeyKind {
    Char = 0,
    Shift = 1,
    Caps = 2,
    Backspace = 3,
    Tab = 4,
    Enter = 5,
    Escape = 6,
    Space = 7,
    ArrowUp = 8,
    ArrowDown = 9,
    ArrowLeft = 10,
    ArrowRight = 11,
}

#[derive(Copy, Clone)]
pub struct VKeyDef {
    pub row: u8,
    pub col_w_units: u8,
    pub kind: KeyKind,
    pub hid_usage: u16,
    pub normal: u8,
    pub shifted: u8,
    pub label_normal: &'static [u8],
    pub label_shifted: &'static [u8],
}

pub const KEY_LAYOUT: &[VKeyDef] = &[
    // Row 0: Esc, 1..0, -, =, Backspace (total 16 units)
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Escape, hid_usage: 0x29, normal: 0x1B, shifted: 0x1B, label_normal: b"Esc", label_shifted: b"Esc" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x1E, normal: b'1', shifted: b'!', label_normal: b"1", label_shifted: b"!" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x1F, normal: b'2', shifted: b'@', label_normal: b"2", label_shifted: b"@" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x20, normal: b'3', shifted: b'#', label_normal: b"3", label_shifted: b"#" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x21, normal: b'4', shifted: b'$', label_normal: b"4", label_shifted: b"$" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x22, normal: b'5', shifted: b'%', label_normal: b"5", label_shifted: b"%" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x23, normal: b'6', shifted: b'^', label_normal: b"6", label_shifted: b"^" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x24, normal: b'7', shifted: b'&', label_normal: b"7", label_shifted: b"&" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x25, normal: b'8', shifted: b'*', label_normal: b"8", label_shifted: b"*" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x26, normal: b'9', shifted: b'(', label_normal: b"9", label_shifted: b"(" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x27, normal: b'0', shifted: b')', label_normal: b"0", label_shifted: b")" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x2D, normal: b'-', shifted: b'_', label_normal: b"-", label_shifted: b"_" },
    VKeyDef { row: 0, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x2E, normal: b'=', shifted: b'+', label_normal: b"=", label_shifted: b"+" },
    VKeyDef { row: 0, col_w_units: 2, kind: KeyKind::Backspace, hid_usage: 0x2A, normal: 0x08, shifted: 0x08, label_normal: b"Bksp", label_shifted: b"Bksp" },

    // Row 1: Tab, Q..P, [, ], / (total 15 units)
    VKeyDef { row: 1, col_w_units: 2, kind: KeyKind::Tab, hid_usage: 0x2B, normal: b'\t', shifted: b'\t', label_normal: b"Tab", label_shifted: b"Tab" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x14, normal: b'q', shifted: b'Q', label_normal: b"q", label_shifted: b"Q" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x1A, normal: b'w', shifted: b'W', label_normal: b"w", label_shifted: b"W" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x08, normal: b'e', shifted: b'E', label_normal: b"e", label_shifted: b"E" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x15, normal: b'r', shifted: b'R', label_normal: b"r", label_shifted: b"R" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x17, normal: b't', shifted: b'T', label_normal: b"t", label_shifted: b"T" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x1C, normal: b'y', shifted: b'Y', label_normal: b"y", label_shifted: b"Y" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x18, normal: b'u', shifted: b'U', label_normal: b"u", label_shifted: b"U" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x0C, normal: b'i', shifted: b'I', label_normal: b"i", label_shifted: b"I" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x12, normal: b'o', shifted: b'O', label_normal: b"o", label_shifted: b"O" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x13, normal: b'p', shifted: b'P', label_normal: b"p", label_shifted: b"P" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x2F, normal: b'[', shifted: b'{', label_normal: b"[", label_shifted: b"{" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x30, normal: b']', shifted: b'}', label_normal: b"]", label_shifted: b"}" },
    VKeyDef { row: 1, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x38, normal: b'/', shifted: b'?', label_normal: b"/", label_shifted: b"?" },

    // Row 2: Caps, A..L, ;, Enter (total 14 units)
    VKeyDef { row: 2, col_w_units: 2, kind: KeyKind::Caps, hid_usage: 0x39, normal: 0, shifted: 0, label_normal: b"Caps", label_shifted: b"CAPS" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x04, normal: b'a', shifted: b'A', label_normal: b"a", label_shifted: b"A" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x16, normal: b's', shifted: b'S', label_normal: b"s", label_shifted: b"S" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x07, normal: b'd', shifted: b'D', label_normal: b"d", label_shifted: b"D" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x09, normal: b'f', shifted: b'F', label_normal: b"f", label_shifted: b"F" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x0A, normal: b'g', shifted: b'G', label_normal: b"g", label_shifted: b"G" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x0B, normal: b'h', shifted: b'H', label_normal: b"h", label_shifted: b"H" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x0D, normal: b'j', shifted: b'J', label_normal: b"j", label_shifted: b"J" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x0E, normal: b'k', shifted: b'K', label_normal: b"k", label_shifted: b"K" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x0F, normal: b'l', shifted: b'L', label_normal: b"l", label_shifted: b"L" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x33, normal: b';', shifted: b':', label_normal: b";", label_shifted: b":" },
    VKeyDef { row: 2, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x37, normal: b'.', shifted: b'>', label_normal: b".", label_shifted: b">" },
    VKeyDef { row: 2, col_w_units: 2, kind: KeyKind::Enter, hid_usage: 0x28, normal: b'\n', shifted: b'\n', label_normal: b"Enter", label_shifted: b"Enter" },

    // Row 3: Shift, Z..M, ,, Up (total 12 units)
    VKeyDef { row: 3, col_w_units: 2, kind: KeyKind::Shift, hid_usage: 0xE1, normal: 0, shifted: 0, label_normal: b"Shift", label_shifted: b"SHIFT" },
    VKeyDef { row: 3, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x1D, normal: b'z', shifted: b'Z', label_normal: b"z", label_shifted: b"Z" },
    VKeyDef { row: 3, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x1B, normal: b'x', shifted: b'X', label_normal: b"x", label_shifted: b"X" },
    VKeyDef { row: 3, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x06, normal: b'c', shifted: b'C', label_normal: b"c", label_shifted: b"C" },
    VKeyDef { row: 3, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x19, normal: b'v', shifted: b'V', label_normal: b"v", label_shifted: b"V" },
    VKeyDef { row: 3, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x05, normal: b'b', shifted: b'B', label_normal: b"b", label_shifted: b"B" },
    VKeyDef { row: 3, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x11, normal: b'n', shifted: b'N', label_normal: b"n", label_shifted: b"N" },
    VKeyDef { row: 3, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x10, normal: b'm', shifted: b'M', label_normal: b"m", label_shifted: b"M" },
    VKeyDef { row: 3, col_w_units: 1, kind: KeyKind::Char, hid_usage: 0x36, normal: b',', shifted: b'<', label_normal: b",", label_shifted: b"<" },
    VKeyDef { row: 3, col_w_units: 1, kind: KeyKind::ArrowUp, hid_usage: 0x52, normal: 0, shifted: 0, label_normal: b"^", label_shifted: b"^" },

    // Row 4: Space, Left, Down, Right
    VKeyDef { row: 4, col_w_units: 7, kind: KeyKind::Space, hid_usage: 0x2C, normal: b' ', shifted: b' ', label_normal: b"Space", label_shifted: b"Space" },
    VKeyDef { row: 4, col_w_units: 1, kind: KeyKind::ArrowLeft, hid_usage: 0x50, normal: 0, shifted: 0, label_normal: b"<", label_shifted: b"<" },
    VKeyDef { row: 4, col_w_units: 1, kind: KeyKind::ArrowDown, hid_usage: 0x51, normal: 0, shifted: 0, label_normal: b"v", label_shifted: b"v" },
    VKeyDef { row: 4, col_w_units: 1, kind: KeyKind::ArrowRight, hid_usage: 0x4F, normal: 0, shifted: 0, label_normal: b">", label_shifted: b">" },
];

pub const DEFAULT_SETTINGS_CFG: &[u8] = b"theme=dark\nsize=normal\n";

#[derive(Copy, Clone, Eq, PartialEq)]
pub struct KeyboardSettings {
    /// 0 = Aero Dark Glass, 1 = Aero Light, 2 = High Contrast
    pub theme: u8,
    /// 0 = Compact, 1 = Normal, 2 = Large
    pub size: u8,
}

impl KeyboardSettings {
    pub const DEFAULT: Self = Self { theme: 0, size: 1 };

    pub fn parse(bytes: &[u8]) -> Self {
        let mut s = Self::DEFAULT;
        let mut i = 0usize;
        while i < bytes.len() {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            let line = &bytes[start..i];
            if line == b"theme=light" {
                s.theme = 1;
            } else if line == b"theme=contrast" {
                s.theme = 2;
            } else if line == b"theme=dark" {
                s.theme = 0;
            } else if line == b"size=compact" {
                s.size = 0;
            } else if line == b"size=large" {
                s.size = 2;
            } else if line == b"size=normal" {
                s.size = 1;
            }
            while i < bytes.len() && (bytes[i] == b'\n' || bytes[i] == b'\r') {
                i += 1;
            }
        }
        s
    }

    pub fn encode(&self, out: &mut [u8; 48]) -> usize {
        let t: &[u8] = match self.theme {
            1 => b"theme=light\n",
            2 => b"theme=contrast\n",
            _ => b"theme=dark\n",
        };
        let sz: &[u8] = match self.size {
            0 => b"size=compact\n",
            2 => b"size=large\n",
            _ => b"size=normal\n",
        };
        let mut n = 0usize;
        out[n..n + t.len()].copy_from_slice(t);
        n += t.len();
        out[n..n + sz.len()].copy_from_slice(sz);
        n += sz.len();
        n
    }
}
