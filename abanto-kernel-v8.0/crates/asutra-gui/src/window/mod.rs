//! Windows 7 Aero Glass Dynamic Window Manager & Desktop State (`#![no_std]`)
//!
//! Manages up to `MAX_WINDOWS` (128) simultaneous floating windows with true Z-order,
//! multi-instance cascading, title-bar drag, Windows 7 Aero Snap (Left/Right/Maximize),
//! border resizing, draggable desktop icons, Aero Glass taskbar, and Abanto Start Menu.

use crate::core::LineFmt;
use crate::layout::{osk_window_dims, Rect, TASKBAR_H, TITLE_H};
use crate::widgets::osk_ref;

pub const MAX_WINDOWS: usize = 128;
pub const MAX_TERM_SLOTS: usize = 48;
pub const MAX_EXP_SLOTS: usize = 48;
pub const MAX_CHROME_SLOTS: usize = 8;
pub const MAX_DESKTOP_ICONS: usize = 8;

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum WindowKind {
    Terminal,
    Explorer,
    ApmCenter,
    VideoPlayer,
    Firefox,
    Chrome,
    Keyboard,
    ExternalAep,
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum SnapMode {
    None,
    Left,
    Right,
    Top,
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum ResizeEdge {
    None,
    Right,
    Bottom,
    Corner,
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum InteractionState {
    Idle,
    Hover,
    WindowDragging,
    PayloadDragging,
}

pub const MAX_GUI_DAMAGE: usize = 32;

#[inline]
fn gui_rects_overlap_or_touch(a: Rect, b: Rect) -> bool {
    let ax1 = a.x.saturating_add(a.w);
    let ay1 = a.y.saturating_add(a.h);
    let bx1 = b.x.saturating_add(b.w);
    let by1 = b.y.saturating_add(b.h);
    a.x <= bx1 && ax1 >= b.x && a.y <= by1 && ay1 >= b.y
}

#[inline]
fn gui_rect_union(a: Rect, b: Rect) -> Rect {
    let x0 = a.x.min(b.x);
    let y0 = a.y.min(b.y);
    let x1 = a.x.saturating_add(a.w).max(b.x.saturating_add(b.w));
    let y1 = a.y.saturating_add(a.h).max(b.y.saturating_add(b.h));
    Rect {
        x: x0,
        y: y0,
        w: x1.saturating_sub(x0).max(0),
        h: y1.saturating_sub(y0).max(0),
    }
}

/// Fixed-size `[Rect; 32]` damage tracker inside `asutra-gui.aui` (zero heap).
#[derive(Copy, Clone)]
pub struct GuiDamageTracker {
    rects: [Rect; MAX_GUI_DAMAGE],
    count: usize,
    full_dirty: bool,
}

impl GuiDamageTracker {
    pub const EMPTY: Self = Self {
        rects: [Rect::ZERO; MAX_GUI_DAMAGE],
        count: 0,
        full_dirty: false,
    };

    #[inline]
    pub fn clear(&mut self) {
        self.count = 0;
        self.full_dirty = false;
    }

    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.full_dirty || self.count > 0
    }

    #[inline]
    pub fn is_full_dirty(&self) -> bool {
        self.full_dirty
    }

    #[inline]
    pub fn mark_full(&mut self) {
        self.full_dirty = true;
        self.count = 0;
    }

    pub fn mark_dirty(&mut self, rect: Rect) {
        if self.full_dirty || rect.w <= 0 || rect.h <= 0 {
            return;
        }
        let mut merged = rect;
        let mut i = 0usize;
        while i < self.count {
            if gui_rects_overlap_or_touch(self.rects[i], merged) {
                merged = gui_rect_union(self.rects[i], merged);
                self.count -= 1;
                self.rects[i] = self.rects[self.count];
            } else {
                i += 1;
            }
        }
        if self.count >= MAX_GUI_DAMAGE {
            self.full_dirty = true;
            self.count = 0;
            return;
        }
        self.rects[self.count] = merged;
        self.count += 1;
    }

    #[inline]
    pub fn mark_pair_dirty(&mut self, old_rect: Rect, new_rect: Rect) {
        self.mark_dirty(gui_rect_union(old_rect, new_rect));
    }

    pub fn snapshot_into(&self, out: &mut [Rect; MAX_GUI_DAMAGE]) -> (usize, bool) {
        if self.full_dirty {
            return (0, true);
        }
        let n = self.count;
        for i in 0..n {
            out[i] = self.rects[i];
        }
        (n, false)
    }
}

/// Static, zero-heap, exact 128-byte cross-app drag-and-drop payload slot.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct DragPayload {
    pub active: u8,
    pub kind: u8,
    pub label_len: u8,
    pub data_len: u8,
    pub source_app_id: u32,
    pub target_app_id: u32,
    pub ghost_rect: Rect,
    pub label_hash: u32,
    pub data: [u8; 96],
}

const _: () = assert!(core::mem::size_of::<DragPayload>() == 128);

impl DragPayload {
    pub const EMPTY: Self = Self {
        active: 0,
        kind: 0,
        label_len: 0,
        data_len: 0,
        source_app_id: 0,
        target_app_id: 0,
        ghost_rect: Rect::ZERO,
        label_hash: 0,
        data: [0; 96],
    };

    pub fn begin(&mut self, source_app_id: u32, kind: u8, ghost_rect: Rect, label: &[u8]) {
        self.active = 1;
        self.kind = kind;
        self.source_app_id = source_app_id;
        self.target_app_id = 0;
        self.ghost_rect = ghost_rect;
        let n = label.len().min(self.data.len());
        self.data = [0; 96];
        self.data[..n].copy_from_slice(&label[..n]);
        self.label_len = n as u8;
        self.data_len = n as u8;
        let mut h: u32 = 0x811C_9DC5;
        for &b in &label[..n] {
            h ^= b as u32;
            h = h.wrapping_mul(0x0100_0193);
        }
        self.label_hash = h;
    }

    #[inline]
    pub fn update_ghost(&mut self, x: i32, y: i32, target_app_id: u32) {
        self.ghost_rect.x = x;
        self.ghost_rect.y = y;
        self.target_app_id = target_app_id;
    }

    #[inline]
    pub fn clear(&mut self) {
        *self = Self::EMPTY;
    }

    #[inline]
    pub fn label_bytes(&self) -> &[u8] {
        &self.data[..self.label_len as usize]
    }
}

#[derive(Copy, Clone)]
pub struct Window {
    pub active: bool,
    pub id: u32,
    pub kind: WindowKind,
    pub rect: Rect,
    pub saved_rect: Rect,
    pub minimized: bool,
    pub maximized: bool,
    pub snap: SnapMode,
    pub always_on_top: bool,
    pub no_focus_steal: bool,
    pub title: [u8; 48],
    pub title_len: u8,
    pub term_idx: i16,
    pub exp_idx: i16,
    pub chrome_idx: i16,
    /// APM Center tabs: 0=ALL, 1=samples, 2=system/drivers, 3=apps, 4=DeviceMgr
    pub apm_filter: u8,
    pub apm_cat_sel: u16,
    pub apm_act_sel: u16,
    pub app_playing: bool,
    pub app_page: u8,
    pub app_tick: u32,
    pub app_name: [u8; 32],
    pub app_name_len: u8,
    pub app_uri: [u8; 64],
    pub app_uri_len: u8,
    pub status: [u8; 76],
    pub status_len: u8,
}

impl Window {
    pub const EMPTY: Self = Self {
        active: false,
        id: 0,
        kind: WindowKind::Terminal,
        rect: Rect::ZERO,
        saved_rect: Rect::ZERO,
        minimized: false,
        maximized: false,
        snap: SnapMode::None,
        always_on_top: false,
        no_focus_steal: false,
        title: [0; 48],
        title_len: 0,
        term_idx: -1,
        exp_idx: -1,
        chrome_idx: -1,
        apm_filter: 0,
        apm_cat_sel: 0,
        apm_act_sel: 0,
        app_playing: true,
        app_page: 0,
        app_tick: 0,
        app_name: [0; 32],
        app_name_len: 0,
        app_uri: [0; 64],
        app_uri_len: 0,
        status: [0; 76],
        status_len: 0,
    };

    pub fn set_title(&mut self, s: &[u8]) {
        let n = s.len().min(self.title.len());
        self.title[..n].copy_from_slice(&s[..n]);
        self.title_len = n as u8;
    }

    pub fn title_bytes(&self) -> &[u8] {
        &self.title[..self.title_len as usize]
    }

    pub fn set_status(&mut self, s: &[u8]) {
        let n = s.len().min(self.status.len());
        self.status[..n].copy_from_slice(&s[..n]);
        self.status_len = n as u8;
    }

    pub fn status_bytes(&self) -> &[u8] {
        &self.status[..self.status_len as usize]
    }

    pub fn set_app_info(&mut self, name: &[u8], uri: &[u8]) {
        let nl = name.len().min(self.app_name.len());
        self.app_name[..nl].copy_from_slice(&name[..nl]);
        self.app_name_len = nl as u8;
        let ul = uri.len().min(self.app_uri.len());
        self.app_uri[..ul].copy_from_slice(&uri[..ul]);
        self.app_uri_len = ul as u8;
    }

    pub fn app_name_bytes(&self) -> &[u8] {
        &self.app_name[..self.app_name_len as usize]
    }

    pub fn app_uri_bytes(&self) -> &[u8] {
        &self.app_uri[..self.app_uri_len as usize]
    }
}

pub const TERM_LINE_CAP: usize = 84;
pub const TERM_HIST_LINES: usize = 20;

#[derive(Copy, Clone)]
pub struct TermState {
    pub in_use: bool,
    pub lines: [[u8; TERM_LINE_CAP]; TERM_HIST_LINES],
    pub line_lens: [u8; TERM_HIST_LINES],
    pub head: usize,
    pub count: usize,
    pub scroll_up: usize,
    pub input: [u8; 128],
    pub input_len: usize,
    pub last_cmd: [u8; 128],
    pub last_cmd_len: usize,
}

impl TermState {
    pub const EMPTY: Self = Self {
        in_use: false,
        lines: [[0; TERM_LINE_CAP]; TERM_HIST_LINES],
        line_lens: [0; TERM_HIST_LINES],
        head: 0,
        count: 0,
        scroll_up: 0,
        input: [0; 128],
        input_len: 0,
        last_cmd: [0; 128],
        last_cmd_len: 0,
    };

    pub fn reset(&mut self) {
        self.head = 0;
        self.count = 0;
        self.scroll_up = 0;
        self.input_len = 0;
        self.last_cmd_len = 0;
    }

    pub fn push_line(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            let slot = self.head % TERM_HIST_LINES;
            self.line_lens[slot] = 0;
            self.head = self.head.wrapping_add(1);
            if self.count < TERM_HIST_LINES {
                self.count += 1;
            }
            self.scroll_up = 0;
            return;
        }
        let mut offset = 0usize;
        while offset < bytes.len() {
            let chunk_end = (offset + TERM_LINE_CAP).min(bytes.len());
            let chunk = &bytes[offset..chunk_end];
            let slot = self.head % TERM_HIST_LINES;
            for (i, &b) in chunk.iter().enumerate() {
                self.lines[slot][i] = if (0x20..=0x7E).contains(&b) { b } else { b' ' };
            }
            self.line_lens[slot] = chunk.len() as u8;
            self.head = self.head.wrapping_add(1);
            if self.count < TERM_HIST_LINES {
                self.count += 1;
            }
            offset = chunk_end;
        }
        self.scroll_up = 0;
    }

    pub fn push_multiline(&mut self, raw: &[u8]) {
        let mut start = 0usize;
        for (i, &b) in raw.iter().enumerate() {
            if b == b'\n' {
                let mut end = i;
                if end > start && raw[end - 1] == b'\r' {
                    end -= 1;
                }
                self.push_line(&raw[start..end]);
                start = i + 1;
            }
        }
        if start < raw.len() {
            self.push_line(&raw[start..]);
        }
    }

    pub fn get_visible_line(&self, line_from_oldest: usize) -> &[u8] {
        if line_from_oldest >= self.count {
            return b"";
        }
        let oldest = self.head.saturating_sub(self.count);
        let idx = (oldest + line_from_oldest) % TERM_HIST_LINES;
        &self.lines[idx][..self.line_lens[idx] as usize]
    }
}

pub const EXP_MAX_ENTRIES: usize = 24;

#[derive(Copy, Clone)]
pub struct ExpEntry {
    pub is_dir: bool,
    pub uri: [u8; 72],
    pub uri_len: u8,
    pub size_bytes: u64,
}

impl ExpEntry {
    pub const EMPTY: Self = Self {
        is_dir: false,
        uri: [0; 72],
        uri_len: 0,
        size_bytes: 0,
    };

    pub fn uri_bytes(&self) -> &[u8] {
        &self.uri[..self.uri_len as usize]
    }
}

#[derive(Copy, Clone)]
pub struct ExpState {
    pub in_use: bool,
    pub cwd: [u8; 96],
    pub cwd_len: u8,
    pub entries: [ExpEntry; EXP_MAX_ENTRIES],
    pub entry_count: usize,
    pub selected: usize,
    pub scroll: usize,
    pub preview: [u8; 96],
    pub preview_len: u8,
    pub last_click_row: i32,
    pub last_click_frame: u64,
}

impl ExpState {
    pub const EMPTY: Self = Self {
        in_use: false,
        cwd: [0; 96],
        cwd_len: 0,
        entries: [ExpEntry::EMPTY; EXP_MAX_ENTRIES],
        entry_count: 0,
        selected: 0,
        scroll: 0,
        preview: [0; 96],
        preview_len: 0,
        last_click_row: -1,
        last_click_frame: 0,
    };

    pub fn reset(&mut self, uri: &[u8]) {
        self.set_cwd(uri);
        self.entry_count = 0;
        self.selected = 0;
        self.scroll = 0;
        self.preview_len = 0;
        self.last_click_row = -1;
        self.last_click_frame = 0;
    }

    pub fn set_cwd(&mut self, uri: &[u8]) {
        let n = uri.len().min(self.cwd.len());
        self.cwd[..n].copy_from_slice(&uri[..n]);
        self.cwd_len = n as u8;
    }

    pub fn cwd_bytes(&self) -> &[u8] {
        &self.cwd[..self.cwd_len as usize]
    }

    pub fn set_preview(&mut self, msg: &[u8]) {
        let n = msg.len().min(self.preview.len());
        for i in 0..n {
            let b = msg[i];
            self.preview[i] = if (0x20..=0x7E).contains(&b) { b } else { b' ' };
        }
        self.preview_len = n as u8;
    }

    pub fn preview_bytes(&self) -> &[u8] {
        &self.preview[..self.preview_len as usize]
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum IconAction {
    Terminal,
    Explorer,
    ApmCenter,
    DeviceManager,
    Chrome,
    Keyboard,
    Firefox,
    VideoPlayer,
    UsersFolder,
}

#[derive(Copy, Clone)]
pub struct DesktopIcon {
    pub action: IconAction,
    pub x: i32,
    pub y: i32,
    pub badge: [u8; 4],
    pub badge_len: u8,
    pub label: [u8; 16],
    pub label_len: u8,
    pub fill: u32,
    pub accent: u32,
}

impl DesktopIcon {
    const fn make(
        action: IconAction,
        x: i32,
        y: i32,
        badge_src: &[u8],
        label_src: &[u8],
        fill: u32,
        accent: u32,
    ) -> Self {
        let mut badge = [0u8; 4];
        let mut i = 0usize;
        while i < badge_src.len() && i < 4 {
            badge[i] = badge_src[i];
            i += 1;
        }
        let mut label = [0u8; 16];
        let mut j = 0usize;
        while j < label_src.len() && j < 16 {
            label[j] = label_src[j];
            j += 1;
        }
        Self {
            action,
            x,
            y,
            badge,
            badge_len: i as u8,
            label,
            label_len: j as u8,
            fill,
            accent,
        }
    }

    pub fn rect(&self) -> Rect {
        Rect {
            x: self.x,
            y: self.y,
            w: 84,
            h: 72,
        }
    }

    pub fn badge_bytes(&self) -> &[u8] {
        &self.badge[..self.badge_len as usize]
    }

    pub fn label_bytes(&self) -> &[u8] {
        &self.label[..self.label_len as usize]
    }
}

pub struct WindowManager {
    pub screen_w: i32,
    pub screen_h: i32,
    pub next_win_id: u32,
    pub cascade_step: i32,
    pub z_order: [usize; MAX_WINDOWS],
    pub z_count: usize,
    pub icons: [DesktopIcon; MAX_DESKTOP_ICONS],
    pub selected_icon: Option<usize>,
    pub dragging_icon: Option<usize>,
    pub icon_drag_off_x: i32,
    pub icon_drag_off_y: i32,
    pub icon_press_cx: i32,
    pub icon_press_cy: i32,
    pub icon_moved: bool,
    pub last_icon_click_idx: Option<usize>,
    pub last_icon_click_frame: u64,
    pub last_icon_click_x: i32,
    pub last_icon_click_y: i32,
    pub dragging_win: Option<usize>,
    pub win_drag_off_x: i32,
    pub win_drag_off_y: i32,
    pub drag_locked_w: i32,
    pub drag_locked_h: i32,
    pub drag_union_dirty: Option<Rect>,
    pub snap_preview: SnapMode,
    pub resizing_win: Option<usize>,
    pub resize_edge: ResizeEdge,
    pub resize_orig_rect: Rect,
    pub resize_start_cx: i32,
    pub resize_start_cy: i32,
    pub last_title_click_win: Option<usize>,
    pub last_title_click_frame: u64,
    pub last_title_click_x: i32,
    pub last_title_click_y: i32,
    pub start_menu_open: bool,
    pub context_menu_open: bool,
    pub context_menu_x: i32,
    pub context_menu_y: i32,
    pub show_desktop_active: bool,
    pub interaction_state: InteractionState,
    pub drag_payload: DragPayload,
    pub damage: GuiDamageTracker,
    pub tray_status: [u8; 72],
    pub tray_status_len: u8,
}

pub const CHROME_MAX_TABS: usize = 4;
pub const CHROME_DOM_LINES: usize = 10;
pub const CHROME_MAX_HISTORY: usize = 8;
pub const CHROME_MAX_BOOKMARKS: usize = 6;

#[derive(Copy, Clone)]
pub struct ChromeBookmark {
    pub label: [u8; 16],
    pub label_len: u8,
    pub url: [u8; 64],
    pub url_len: u8,
}

impl ChromeBookmark {
    pub const EMPTY: Self = Self {
        label: [0; 16],
        label_len: 0,
        url: [0; 64],
        url_len: 0,
    };

    pub fn set(&mut self, label: &[u8], url: &[u8]) {
        let ll = label.len().min(16);
        self.label = [0; 16];
        self.label[..ll].copy_from_slice(&label[..ll]);
        self.label_len = ll as u8;
        let ul = url.len().min(64);
        self.url = [0; 64];
        self.url[..ul].copy_from_slice(&url[..ul]);
        self.url_len = ul as u8;
    }

    pub fn label_bytes(&self) -> &[u8] {
        &self.label[..self.label_len as usize]
    }

    pub fn url_bytes(&self) -> &[u8] {
        &self.url[..self.url_len as usize]
    }
}

#[derive(Copy, Clone)]
pub struct ChromeTab {
    pub active: bool,
    pub url: [u8; 96],
    pub url_len: u8,
    pub title: [u8; 32],
    pub title_len: u8,
    pub status: [u8; 64],
    pub status_len: u8,
    pub http_status: u16,
    pub alpn: u8,
    pub tls_on: bool,
    pub js_count: u8,
    pub bridge_mode: bool,
    pub view_mode: u8, // 0=Page, 1=History, 2=Bookmarks
    pub bg_color: u32,
    pub accent_color: u32,
    pub text_color: u32,
    pub dom_lines: [[u8; 76]; CHROME_DOM_LINES],
    pub dom_lens: [u8; CHROME_DOM_LINES],
    pub dom_colors: [u32; CHROME_DOM_LINES],
    pub dom_count: u8,
    pub cta_label: [u8; 28],
    pub cta_len: u8,
    pub rtt_us: u32,
}

impl ChromeTab {
    pub const EMPTY: Self = Self {
        active: false,
        url: [0; 96],
        url_len: 0,
        title: [0; 32],
        title_len: 0,
        status: [0; 64],
        status_len: 0,
        http_status: 200,
        alpn: 2,
        tls_on: true,
        js_count: 0,
        bridge_mode: false,
        view_mode: 0,
        bg_color: 0xFF0B_1528,
        accent_color: 0xFF38_BDF8,
        text_color: 0xFFE2_E8F0,
        dom_lines: [[0; 76]; CHROME_DOM_LINES],
        dom_lens: [0; CHROME_DOM_LINES],
        dom_colors: [0xFFE2_E8F0; CHROME_DOM_LINES],
        dom_count: 0,
        cta_label: [0; 28],
        cta_len: 0,
        rtt_us: 120,
    };

    pub fn set_url(&mut self, s: &[u8]) {
        let n = s.len().min(96);
        self.url[..n].copy_from_slice(&s[..n]);
        self.url_len = n as u8;
    }

    pub fn url_bytes(&self) -> &[u8] {
        &self.url[..self.url_len as usize]
    }

    pub fn set_title(&mut self, s: &[u8]) {
        let n = s.len().min(32);
        self.title[..n].copy_from_slice(&s[..n]);
        self.title_len = n as u8;
    }

    pub fn title_bytes(&self) -> &[u8] {
        &self.title[..self.title_len as usize]
    }

    pub fn set_status(&mut self, s: &[u8]) {
        let n = s.len().min(64);
        self.status[..n].copy_from_slice(&s[..n]);
        self.status_len = n as u8;
    }

    pub fn status_bytes(&self) -> &[u8] {
        &self.status[..self.status_len as usize]
    }

    pub fn clear_dom(&mut self) {
        self.dom_count = 0;
        self.cta_len = 0;
    }

    pub fn push_dom_line(&mut self, text: &[u8], color: u32) {
        if (self.dom_count as usize) >= CHROME_DOM_LINES {
            return;
        }
        let idx = self.dom_count as usize;
        let n = text.len().min(76);
        for i in 0..n {
            let b = text[i];
            self.dom_lines[idx][i] = if (0x20..=0x7E).contains(&b) { b } else { b' ' };
        }
        self.dom_lens[idx] = n as u8;
        self.dom_colors[idx] = color;
        self.dom_count += 1;
    }

    pub fn set_cta(&mut self, label: &[u8]) {
        let n = label.len().min(28);
        self.cta_label[..n].copy_from_slice(&label[..n]);
        self.cta_len = n as u8;
    }

    pub fn cta_bytes(&self) -> &[u8] {
        &self.cta_label[..self.cta_len as usize]
    }
}

#[derive(Copy, Clone)]
pub struct ChromeState {
    pub in_use: bool,
    pub tabs: [ChromeTab; CHROME_MAX_TABS],
    pub active_tab: usize,
    pub omnibox: [u8; 96],
    pub omnibox_len: usize,
    pub omnibox_focused: bool,
    pub history: [[u8; 64]; CHROME_MAX_HISTORY],
    pub history_lens: [u8; CHROME_MAX_HISTORY],
    pub history_count: usize,
    pub history_pos: usize,
    pub bookmarks: [ChromeBookmark; CHROME_MAX_BOOKMARKS],
    pub bookmark_count: usize,
    pub bridge_seq: u32,
    pub bridge_frames: u32,
}

impl ChromeState {
    pub const EMPTY: Self = Self {
        in_use: false,
        tabs: [ChromeTab::EMPTY; CHROME_MAX_TABS],
        active_tab: 0,
        omnibox: [0; 96],
        omnibox_len: 0,
        omnibox_focused: false,
        history: [[0; 64]; CHROME_MAX_HISTORY],
        history_lens: [0; CHROME_MAX_HISTORY],
        history_count: 0,
        history_pos: 0,
        bookmarks: [ChromeBookmark::EMPTY; CHROME_MAX_BOOKMARKS],
        bookmark_count: 0,
        bridge_seq: 1,
        bridge_frames: 0,
    };

    pub fn reset(&mut self) {
        *self = Self::EMPTY;
        self.in_use = true;
        self.tabs[0].active = true;
        self.tabs[0].set_url(b"https://abanto.local/");
        self.tabs[0].set_title(b"Abanto Web");
        self.tabs[0].set_status(b"AppData: abanto://users/appdata/chrome/ | Ready");
        self.set_omnibox(b"https://abanto.local/");
        self.bookmarks[0].set(b"Home", b"https://abanto.local/");
        self.bookmarks[1].set(b"Net", b"https://abanto.local/net");
        self.bookmarks[2].set(b"Docs", b"https://abanto.local/docs");
        self.bookmarks[3].set(b"Example", b"https://example.com/");
        self.bookmark_count = 4;
    }

    pub fn set_omnibox(&mut self, url: &[u8]) {
        let n = url.len().min(96);
        self.omnibox[..n].copy_from_slice(&url[..n]);
        self.omnibox_len = n;
    }

    pub fn push_history(&mut self, url: &[u8]) {
        if self.history_count > 0 {
            let last = self.history_count - 1;
            let ll = self.history_lens[last] as usize;
            if &self.history[last][..ll] == url {
                self.history_pos = last;
                return;
            }
        }
        let n = url.len().min(64);
        if self.history_count < CHROME_MAX_HISTORY {
            let idx = self.history_count;
            self.history[idx][..n].copy_from_slice(&url[..n]);
            self.history_lens[idx] = n as u8;
            self.history_count += 1;
            self.history_pos = idx;
        } else {
            for i in 0..CHROME_MAX_HISTORY - 1 {
                self.history[i] = self.history[i + 1];
                self.history_lens[i] = self.history_lens[i + 1];
            }
            let last = CHROME_MAX_HISTORY - 1;
            self.history[last] = [0; 64];
            self.history[last][..n].copy_from_slice(&url[..n]);
            self.history_lens[last] = n as u8;
            self.history_pos = last;
        }
    }
}

static mut WINDOWS: [Window; MAX_WINDOWS] = [Window::EMPTY; MAX_WINDOWS];
static mut TERMS: [TermState; MAX_TERM_SLOTS] = [TermState::EMPTY; MAX_TERM_SLOTS];
static mut EXPS: [ExpState; MAX_EXP_SLOTS] = [ExpState::EMPTY; MAX_EXP_SLOTS];
static mut CHROMES: [ChromeState; MAX_CHROME_SLOTS] = [ChromeState::EMPTY; MAX_CHROME_SLOTS];

pub fn win_ref(slot: usize) -> &'static Window {
    unsafe { &(*core::ptr::addr_of!(WINDOWS))[slot] }
}

pub fn win_mut(slot: usize) -> &'static mut Window {
    unsafe { &mut (*core::ptr::addr_of_mut!(WINDOWS))[slot] }
}

pub fn term_ref(idx: usize) -> &'static TermState {
    unsafe { &(*core::ptr::addr_of!(TERMS))[idx] }
}

pub fn term_mut(idx: usize) -> &'static mut TermState {
    unsafe { &mut (*core::ptr::addr_of_mut!(TERMS))[idx] }
}

pub fn exp_ref(idx: usize) -> &'static ExpState {
    unsafe { &(*core::ptr::addr_of!(EXPS))[idx] }
}

pub fn exp_mut(idx: usize) -> &'static mut ExpState {
    unsafe { &mut (*core::ptr::addr_of_mut!(EXPS))[idx] }
}

pub fn chrome_ref(idx: usize) -> &'static ChromeState {
    unsafe { &(*core::ptr::addr_of!(CHROMES))[idx] }
}

pub fn chrome_mut(idx: usize) -> &'static mut ChromeState {
    unsafe { &mut (*core::ptr::addr_of_mut!(CHROMES))[idx] }
}

fn alloc_chrome_slot() -> i16 {
    unsafe {
        let pool = &mut *core::ptr::addr_of_mut!(CHROMES);
        for (i, c) in pool.iter_mut().enumerate() {
            if !c.in_use {
                c.reset();
                return i as i16;
            }
        }
    }
    -1
}

fn free_chrome_slot(idx: i16) {
    if idx >= 0 && (idx as usize) < MAX_CHROME_SLOTS {
        unsafe {
            (*core::ptr::addr_of_mut!(CHROMES))[idx as usize].in_use = false;
        }
    }
}

fn alloc_term_slot() -> i16 {
    unsafe {
        let pool = &mut *core::ptr::addr_of_mut!(TERMS);
        for (i, t) in pool.iter_mut().enumerate() {
            if !t.in_use {
                t.in_use = true;
                t.reset();
                return i as i16;
            }
        }
    }
    -1
}

fn free_term_slot(idx: i16) {
    if idx >= 0 && (idx as usize) < MAX_TERM_SLOTS {
        unsafe {
            (*core::ptr::addr_of_mut!(TERMS))[idx as usize].in_use = false;
        }
    }
}

fn alloc_exp_slot(uri: &[u8]) -> i16 {
    unsafe {
        let pool = &mut *core::ptr::addr_of_mut!(EXPS);
        for (i, e) in pool.iter_mut().enumerate() {
            if !e.in_use {
                e.in_use = true;
                e.reset(uri);
                return i as i16;
            }
        }
    }
    -1
}

fn free_exp_slot(idx: i16) {
    if idx >= 0 && (idx as usize) < MAX_EXP_SLOTS {
        unsafe {
            (*core::ptr::addr_of_mut!(EXPS))[idx as usize].in_use = false;
        }
    }
}

impl WindowManager {
    pub fn new(screen_w: i32, screen_h: i32) -> Self {
        Self {
            screen_w,
            screen_h,
            next_win_id: 1,
            cascade_step: 0,
            z_order: [0; MAX_WINDOWS],
            z_count: 0,
            icons: [
                DesktopIcon::make(IconAction::Explorer, 22, 22, b"FS", b"Explorer", 0xFF1D_4ED8, 0xFF60_A5FA),
                DesktopIcon::make(IconAction::Terminal, 22, 108, b">_", b"Terminal", 0xFF0F_172A, 0xFF38_BDF8),
                DesktopIcon::make(IconAction::ApmCenter, 22, 194, b"APM", b"APM Center", 0xFF06_5F46, 0xFF34_D399),
                DesktopIcon::make(IconAction::DeviceManager, 22, 280, b"DEV", b"Device Mgr", 0xFF1E_3A8A, 0xFF2D_D4BF),
                DesktopIcon::make(IconAction::Chrome, 118, 22, b"CHR", b"Chrome", 0xFF1D_4ED8, 0xFFFACC15),
                DesktopIcon::make(IconAction::Firefox, 118, 108, b"FF", b"Firefox", 0xFF9A_3412, 0xFFFB_923C),
                DesktopIcon::make(IconAction::VideoPlayer, 118, 194, b"VID", b"VideoPlay", 0xFF5B_21B6, 0xFFA7_8BFA),
                DesktopIcon::make(IconAction::UsersFolder, 118, 280, b"USR", b"abanto://", 0xFF0E_7490, 0xFF67_E8F9),
            ],
            selected_icon: None,
            dragging_icon: None,
            icon_drag_off_x: 0,
            icon_drag_off_y: 0,
            icon_press_cx: 0,
            icon_press_cy: 0,
            icon_moved: false,
            last_icon_click_idx: None,
            last_icon_click_frame: 0,
            last_icon_click_x: 0,
            last_icon_click_y: 0,
            dragging_win: None,
            win_drag_off_x: 0,
            win_drag_off_y: 0,
            drag_locked_w: 0,
            drag_locked_h: 0,
            drag_union_dirty: None,
            snap_preview: SnapMode::None,
            resizing_win: None,
            resize_edge: ResizeEdge::None,
            resize_orig_rect: Rect::ZERO,
            resize_start_cx: 0,
            resize_start_cy: 0,
            last_title_click_win: None,
            last_title_click_frame: 0,
            last_title_click_x: 0,
            last_title_click_y: 0,
            start_menu_open: false,
            context_menu_open: false,
            context_menu_x: 0,
            context_menu_y: 0,
            show_desktop_active: false,
            interaction_state: InteractionState::Idle,
            drag_payload: DragPayload::EMPTY,
            damage: GuiDamageTracker::EMPTY,
            tray_status: [0; 72],
            tray_status_len: 0,
        }
    }

    pub fn context_menu_rect(&self) -> Rect {
        let wa = self.work_area();
        let cw = 172;
        let ch = 136;
        let x = self.context_menu_x.clamp(4, (wa.w - cw - 4).max(4));
        let y = self.context_menu_y.clamp(4, (wa.h - ch - 4).max(4));
        Rect { x, y, w: cw, h: ch }
    }

    pub fn work_area(&self) -> Rect {
        Rect {
            x: 0,
            y: 0,
            w: self.screen_w,
            h: (self.screen_h - TASKBAR_H).max(240),
        }
    }

    pub fn set_tray_status(&mut self, s: &[u8]) {
        let n = s.len().min(self.tray_status.len());
        self.tray_status[..n].copy_from_slice(&s[..n]);
        self.tray_status_len = n as u8;
    }

    #[allow(dead_code)]
    pub fn tray_status_bytes(&self) -> &[u8] {
        &self.tray_status[..self.tray_status_len as usize]
    }

    pub fn focused_window(&self) -> Option<usize> {
        if self.start_menu_open {
            return None;
        }
        for i in (0..self.z_count).rev() {
            let slot = self.z_order[i];
            let w = win_ref(slot);
            if w.active && !w.minimized && !w.no_focus_steal {
                return Some(slot);
            }
        }
        None
    }

    pub fn bring_to_front(&mut self, slot: usize) {
        if let Some(pos) = (0..self.z_count).find(|&i| self.z_order[i] == slot) {
            let is_top = win_ref(slot).always_on_top;
            let mut target = self.z_count - 1;
            if !is_top {
                while target > 0 && win_ref(self.z_order[target]).always_on_top {
                    target -= 1;
                }
            }
            if pos < target {
                for j in pos..target {
                    self.z_order[j] = self.z_order[j + 1];
                }
                self.z_order[target] = slot;
            } else if pos > target {
                for j in (target..pos).rev() {
                    self.z_order[j + 1] = self.z_order[j];
                }
                self.z_order[target] = slot;
            }
        }
        let w = win_mut(slot);
        w.minimized = false;
        self.show_desktop_active = false;
    }

    pub fn find_keyboard_window(&self) -> Option<usize> {
        for i in 0..self.z_count {
            let slot = self.z_order[i];
            let w = win_ref(slot);
            if w.active && w.kind == WindowKind::Keyboard {
                return Some(slot);
            }
        }
        None
    }

    pub fn spawn_window(
        &mut self,
        kind: WindowKind,
        initial_uri: Option<&[u8]>,
        app_name: Option<&[u8]>,
    ) -> Option<usize> {
        let mut free_slot = None;
        unsafe {
            let pool = &*core::ptr::addr_of!(WINDOWS);
            for (i, w) in pool.iter().enumerate() {
                if !w.active {
                    free_slot = Some(i);
                    break;
                }
            }
        }
        let slot = free_slot?;
        let id = self.next_win_id;
        self.next_win_id = self.next_win_id.wrapping_add(1);

        let wa = self.work_area();
        let (base_w, base_h) = match kind {
            WindowKind::Terminal => ((wa.w - 180).clamp(480, 680), (wa.h - 110).clamp(320, 420)),
            WindowKind::Explorer => ((wa.w - 160).clamp(520, 720), (wa.h - 100).clamp(340, 440)),
            WindowKind::ApmCenter => ((wa.w - 140).clamp(580, 760), (wa.h - 90).clamp(360, 460)),
            WindowKind::Firefox => ((wa.w - 200).clamp(500, 660), (wa.h - 120).clamp(330, 410)),
            WindowKind::Chrome => ((wa.w - 130).clamp(560, 780), (wa.h - 76).clamp(360, 480)),
            WindowKind::Keyboard => osk_window_dims(osk_ref().size),
            WindowKind::VideoPlayer => (440, 300),
            WindowKind::ExternalAep => (420, 270),
        };

        let (x, y) = if kind == WindowKind::Keyboard {
            (
                ((wa.w - base_w) / 2).max(8),
                (wa.h - base_h - 10).max(16),
            )
        } else {
            let step = self.cascade_step;
            self.cascade_step = (self.cascade_step + 1) % 10;
            let max_x = (wa.w - base_w - 20).max(40);
            let max_y = (wa.h - base_h - 20).max(20);
            ((150 + step * 26).min(max_x), (28 + step * 24).min(max_y))
        };

        let w = win_mut(slot);
        *w = Window::EMPTY;
        w.active = true;
        w.id = id;
        w.kind = kind;
        w.rect = Rect {
            x,
            y,
            w: base_w,
            h: base_h,
        };
        w.saved_rect = w.rect;

        let mut tf = LineFmt::new();
        match kind {
            WindowKind::Terminal => {
                w.term_idx = alloc_term_slot();
                tf.push_str("Asutra Terminal #");
                tf.push_u64(id as u64);
                tf.push_str(" (abanto://)");
                w.set_status(b"Focused keyboard input | Commands: help, ls, afs, apm, restart, off, sleep");
                if w.term_idx >= 0 {
                    let t = term_mut(w.term_idx as usize);
                    t.push_line(b"ABANTO-KERNEL v8.1 Asutra Terminal (Ring-3 Interactive Shell)");
                    t.push_line(b"Type 'help' for AFS v24, APM, VFS & Power commands. Up-arrow = repeat.");
                }
            }
            WindowKind::Explorer => {
                let target = initial_uri.unwrap_or(b"abanto://");
                w.exp_idx = alloc_exp_slot(target);
                tf.push_str("Abanto Explorer #");
                tf.push_u64(id as u64);
                tf.push_str(" - ");
                tf.push_bytes(target);
                w.set_status(b"Double-click folder to open, .adm to install driver, .aep to run app");
            }
            WindowKind::ApmCenter => {
                let mode = if initial_uri == Some(b"devmgr") { 4 } else { 0 };
                w.apm_filter = mode;
                if mode == 4 {
                    tf.push_str("Abanto Device Manager #");
                } else {
                    tf.push_str("APM Package & App Center #");
                }
                tf.push_u64(id as u64);
                w.set_status(b"Select .adm or .aep & click + INSTALL, > RUN APP, ^ UPDATE, - REMOVE");
            }
            WindowKind::Firefox => {
                let name = app_name.unwrap_or(b"firefox");
                let uri = initial_uri.unwrap_or(b"abanto://mesh.local/v8");
                w.set_app_info(name, uri);
                tf.push_str("Firefox.aep #");
                tf.push_u64(id as u64);
                tf.push_str(" [AEP8 Sandbox]");
                w.set_status(b"Zero-HW Sandbox: Heap + AFS AppData + AsutraRing");
            }
            WindowKind::Chrome => {
                w.chrome_idx = alloc_chrome_slot();
                let name = app_name.unwrap_or(b"chrome");
                let uri = initial_uri.unwrap_or(b"https://abanto.local/");
                w.set_app_info(name, uri);
                tf.push_str("Google Chrome (chrome.aep #");
                tf.push_u64(id as u64);
                tf.push_str(")");
                w.set_status(b"HTML5+CSS3+JS | TLS 1.3 | H2/H3 | CRB1 60 FPS Bridge");
            }
            WindowKind::Keyboard => {
                w.always_on_top = true;
                w.no_focus_steal = true;
                w.set_app_info(b"keyboard", b"abanto://users/appdata/keyboard/");
                tf.push_str("On-Screen Keyboard (keyboard.aep)");
                w.set_status(b"Always-On-Top | Focus-Safe | abanto://users/appdata/keyboard/");
            }
            WindowKind::VideoPlayer => {
                let name = app_name.unwrap_or(b"videoplayer");
                let uri = initial_uri.unwrap_or(b"abanto://samples/stream_4k.asbc");
                w.set_app_info(name, uri);
                w.app_playing = true;
                tf.push_str("VideoPlayer.aep #");
                tf.push_u64(id as u64);
                tf.push_str(" [ASBC 4K]");
                w.set_status(b"Playing ASBC Hardware Scanout Pipeline (Click Play/Pause)");
            }
            WindowKind::ExternalAep => {
                let name = app_name.unwrap_or(b"app");
                let uri = initial_uri.unwrap_or(b"abanto://apps/app.aep");
                w.set_app_info(name, uri);
                tf.push_bytes(name);
                tf.push_str(".aep #");
                tf.push_u64(id as u64);
                tf.push_str(" [AEP8]");
                w.set_status(b"Running inside Zero-HW Ring-3 AEP8 Sandbox");
            }
        }
        w.set_title(tf.as_bytes());

        if self.z_count < MAX_WINDOWS {
            let mut ins = self.z_count;
            if kind != WindowKind::Keyboard {
                while ins > 0 && win_ref(self.z_order[ins - 1]).always_on_top {
                    ins -= 1;
                }
            }
            for j in (ins..self.z_count).rev() {
                self.z_order[j + 1] = self.z_order[j];
            }
            self.z_order[ins] = slot;
            self.z_count += 1;
        }
        self.start_menu_open = false;
        self.show_desktop_active = false;
        self.damage.mark_dirty(win_ref(slot).rect);
        Some(slot)
    }

    pub fn close_window(&mut self, slot: usize) {
        let w = win_mut(slot);
        if !w.active {
            return;
        }
        let old_id = w.id;
        let old_rect = w.rect;
        if w.term_idx >= 0 {
            free_term_slot(w.term_idx);
        }
        if w.exp_idx >= 0 {
            free_exp_slot(w.exp_idx);
        }
        if w.chrome_idx >= 0 {
            free_chrome_slot(w.chrome_idx);
        }
        *w = Window::EMPTY;
        unsafe {
            (*::core::ptr::addr_of_mut!(crate::compositor::WINDOW_SURFACE_CACHE)).invalidate(old_id);
        }
        self.damage.mark_dirty(old_rect);
        if let Some(pos) = (0..self.z_count).find(|&i| self.z_order[i] == slot) {
            for j in pos..self.z_count - 1 {
                self.z_order[j] = self.z_order[j + 1];
            }
            self.z_count -= 1;
        }
        if self.dragging_win == Some(slot) {
            self.dragging_win = None;
            self.drag_locked_w = 0;
            self.drag_locked_h = 0;
            self.drag_union_dirty = None;
            self.snap_preview = SnapMode::None;
        }
        if self.resizing_win == Some(slot) {
            self.resizing_win = None;
            self.resize_edge = ResizeEdge::None;
        }
    }

    pub fn toggle_maximize(&mut self, slot: usize) {
        let wa = self.work_area();
        let w = win_mut(slot);
        let old_rect = w.rect;
        if w.maximized || w.snap != SnapMode::None {
            w.rect = w.saved_rect;
            w.maximized = false;
            w.snap = SnapMode::None;
        } else {
            w.saved_rect = w.rect;
            w.rect = wa;
            w.maximized = true;
            w.snap = SnapMode::Top;
        }
        let new_rect = w.rect;
        self.damage.mark_pair_dirty(old_rect, new_rect);
    }

    pub fn apply_snap(&mut self, slot: usize, mode: SnapMode) {
        let wa = self.work_area();
        let half_w = wa.w / 2;
        let w = win_mut(slot);
        let old_rect = w.rect;
        if !w.maximized && w.snap == SnapMode::None {
            w.saved_rect = w.rect;
        }
        match mode {
            SnapMode::Top => {
                w.rect = wa;
                w.maximized = true;
                w.snap = SnapMode::Top;
            }
            SnapMode::Left => {
                w.rect = Rect {
                    x: 0,
                    y: 0,
                    w: half_w,
                    h: wa.h,
                };
                w.maximized = false;
                w.snap = SnapMode::Left;
            }
            SnapMode::Right => {
                w.rect = Rect {
                    x: half_w,
                    y: 0,
                    w: wa.w - half_w,
                    h: wa.h,
                };
                w.maximized = false;
                w.snap = SnapMode::Right;
            }
            SnapMode::None => {}
        }
        let new_rect = w.rect;
        self.damage.mark_pair_dirty(old_rect, new_rect);
    }

    pub fn toggle_show_desktop(&mut self) {
        let mut any_visible = false;
        for i in 0..self.z_count {
            let slot = self.z_order[i];
            let w = win_ref(slot);
            if w.active && !w.minimized {
                any_visible = true;
                break;
            }
        }
        if any_visible {
            for i in 0..self.z_count {
                let slot = self.z_order[i];
                win_mut(slot).minimized = true;
            }
            self.show_desktop_active = true;
        } else {
            for i in 0..self.z_count {
                let slot = self.z_order[i];
                win_mut(slot).minimized = false;
            }
            self.show_desktop_active = false;
        }
        self.start_menu_open = false;
    }

    pub fn hit_test_window(&self, cx: i32, cy: i32) -> Option<usize> {
        if cy >= self.screen_h - TASKBAR_H {
            return None;
        }
        for i in (0..self.z_count).rev() {
            let slot = self.z_order[i];
            let w = win_ref(slot);
            if w.active && !w.minimized && w.rect.contains(cx, cy) {
                return Some(slot);
            }
        }
        None
    }

    pub fn taskbar_start_orb_rect(&self) -> Rect {
        Rect {
            x: 6,
            y: self.screen_h - TASKBAR_H + 3,
            w: 88,
            h: TASKBAR_H - 6,
        }
    }

    pub fn taskbar_show_desktop_rect(&self) -> Rect {
        Rect {
            x: self.screen_w - 16,
            y: self.screen_h - TASKBAR_H,
            w: 16,
            h: TASKBAR_H,
        }
    }

    pub fn taskbar_chrome_dock_rect(&self) -> Rect {
        Rect {
            x: 100,
            y: self.screen_h - TASKBAR_H + 4,
            w: 36,
            h: TASKBAR_H - 8,
        }
    }

    pub fn taskbar_kb_rect(&self) -> Rect {
        Rect {
            x: self.screen_w - 228,
            y: self.screen_h - TASKBAR_H + 6,
            w: 32,
            h: TASKBAR_H - 12,
        }
    }

    pub fn taskbar_button_rect(&self, visible_idx: usize, total_btns: usize) -> Rect {
        let start_x = 144;
        let end_x = self.screen_w - 238;
        let avail = (end_x - start_x).max(120);
        let n = total_btns.max(1) as i32;
        let gap = 4;
        let bw = ((avail - gap * (n - 1)) / n).clamp(44, 146);
        let bx = start_x + (visible_idx as i32) * (bw + gap);
        Rect {
            x: bx,
            y: self.screen_h - TASKBAR_H + 4,
            w: bw,
            h: TASKBAR_H - 8,
        }
    }

    pub fn start_menu_rect(&self) -> Rect {
        let h = 434.min(self.screen_h - TASKBAR_H - 12);
        Rect {
            x: 6,
            y: self.screen_h - TASKBAR_H - h,
            w: 440.min(self.screen_w - 16),
            h,
        }
    }
}
