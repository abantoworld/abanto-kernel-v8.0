//! Always-On-Top On-Screen Keyboard (`keyboard.aep`) State & Input Injection (`#![no_std]`)

use abanto_abi::syscall::sys_inject_key_event;

use crate::core::GuiVfsClient;
use crate::layout::{osk_key_rect, osk_toolbar_rects, osk_window_dims, OskKeyKind, Rect, OSK_KEYS, TITLE_H};
use crate::window::{win_mut, win_ref, WindowManager};

pub const OSK_SETTINGS_URI: &[u8] = b"abanto://users/appdata/keyboard/settings.cfg";
pub const OSK_APPDATA_DIR: &[u8] = b"abanto://users/appdata/keyboard";

pub struct OskState {
    pub shift: bool,
    pub caps: bool,
    pub theme: u8,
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
