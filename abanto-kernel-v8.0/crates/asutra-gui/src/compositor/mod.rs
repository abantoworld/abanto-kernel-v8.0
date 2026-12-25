//! Spatial Compositor, ASBC Shader Programs & GDI v1.0 Submission Pass (`#![no_std]`)
//!
//! Strictly hardware-decoupled: zero PCIe BAR, MMIO, or raw physical framebuffer pointers.
//! All buffer commands, scanout presents, fence waits, and cursor updates flow through
//! `GdiClient` (`CapabilityKind::GdiDevice`), while text/ASBC overlays flush via `GpuCanvas`.

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand, ASUTRA_SHADER_MAGIC};
use abanto_abi::gdi::{GdiRect, GDI_PRESENT_IMMEDIATE};
use abanto_abi::syscall::sys_gpu_submit;

use crate::api::GdiClient;
use crate::layout::{Rect, TASKBAR_H};
use crate::window::{win_ref, WindowManager, MAX_GUI_DAMAGE};

/// Frosted Glass + Rounded SDF + Vertical Gradient + 1px Rim Border shader bytecode.
pub fn build_glass_sdf_shader(corner_radius_px: u8) -> [u8; 16] {
    let magic = ASUTRA_SHADER_MAGIC.to_le_bytes();
    [
        magic[0],
        magic[1],
        magic[2],
        magic[3],
        0x01, // Frosted Glass SDF pipeline
        corner_radius_px,
        0x02, // Shader ISA v2
        0x00,
        0x10, // EmitVertexQuad
        0x21, // SampleSpatialGradient
        0x22, // RoundedSdfClip
        0x23, // GlassAlphaComposite
        0x32, // CompositeBorderHairline
        0xFF, // EndProgram
        0,
        0,
    ]
}

/// Crisp High-Contrast Spatial Header Bar shader bytecode.
pub fn build_header_sdf_shader(corner_radius_px: u8) -> [u8; 16] {
    let magic = ASUTRA_SHADER_MAGIC.to_le_bytes();
    [
        magic[0],
        magic[1],
        magic[2],
        magic[3],
        0x02,
        corner_radius_px,
        0x02,
        0x00,
        0x10, // EmitVertexQuad
        0x22, // RoundedSdfClip
        0x32, // CompositeBorderHairline
        0xFF, // EndProgram
        0,
        0,
        0,
        0,
    ]
}

/// Soft translucent Aero Glass sheen shader bytecode (slot 2).
pub fn build_soft_glass_shader(corner_radius_px: u8) -> [u8; 16] {
    let magic = ASUTRA_SHADER_MAGIC.to_le_bytes();
    [
        magic[0],
        magic[1],
        magic[2],
        magic[3],
        0x03, // Soft Aero Gloss overlay pipeline
        corner_radius_px,
        0x02, // Shader ISA v2
        0x00,
        0x10, // EmitVertexQuad
        0x21, // SampleSpatialGradient
        0x22, // RoundedSdfClip
        0x23, // GlassAlphaComposite
        0xFF, // EndProgram
        0,
        0,
        0,
    ]
}

/// Pure rectangular gradient/solid fill shader bytecode (slot 3).
/// Zero corner rounding and zero hairline border so clipped `union_rect` updates are seamless.
pub fn build_flat_fill_shader() -> [u8; 16] {
    let magic = ASUTRA_SHADER_MAGIC.to_le_bytes();
    [
        magic[0],
        magic[1],
        magic[2],
        magic[3],
        0x04, // Flat rectangular fill pipeline
        0x00, // 0px corner radius
        0x02, // Shader ISA v2
        0x00,
        0x10, // EmitVertexQuad
        0x21, // SampleSpatialGradient
        0xFF, // EndProgram
        0,
        0,
        0,
        0,
        0,
    ]
}

/// Exact integer ARGB vertical gradient interpolation matching Ring-0 rasterizer.
#[inline]
pub fn lerp_argb_gui(c0: u32, c1: u32, num: i32, den: i32) -> u32 {
    if den <= 1 || num <= 0 {
        return c0;
    }
    if num >= den {
        return c1;
    }
    let n = num as u32;
    let d = den as u32;
    let inv = d - n;
    let a = (((c0 >> 24) & 0xFF) * inv + ((c1 >> 24) & 0xFF) * n) / d;
    let r = (((c0 >> 16) & 0xFF) * inv + ((c1 >> 16) & 0xFF) * n) / d;
    let g = (((c0 >> 8) & 0xFF) * inv + ((c1 >> 8) & 0xFF) * n) / d;
    let b = ((c0 & 0xFF) * inv + (c1 & 0xFF) * n) / d;
    (a << 24) | (r << 16) | (g << 8) | b
}

/// Exact signed 2D clip rectangle with fixed-pitch source surface offsets.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct ClippedRect {
    pub clip_x0: i32,
    pub clip_y0: i32,
    pub clip_x1: i32,
    pub clip_y1: i32,
    pub src_x: i32,
    pub src_y: i32,
    pub copy_w: i32,
    pub copy_h: i32,
}

/// Clips `(win_x, win_y, win_w, win_h)` strictly against `(0, 0, screen_w, screen_h)`.
#[inline]
pub fn clip_window_rect(
    win_x: i32,
    win_y: i32,
    win_w: i32,
    win_h: i32,
    screen_w: i32,
    screen_h: i32,
) -> Option<ClippedRect> {
    if win_w <= 0 || win_h <= 0 || screen_w <= 0 || screen_h <= 0 {
        return None;
    }
    let clip_x0 = win_x.max(0);
    let clip_y0 = win_y.max(0);
    let clip_x1 = win_x.saturating_add(win_w).min(screen_w);
    let clip_y1 = win_y.saturating_add(win_h).min(screen_h);
    if clip_x0 >= clip_x1 || clip_y0 >= clip_y1 {
        return None;
    }
    Some(ClippedRect {
        clip_x0,
        clip_y0,
        clip_x1,
        clip_y1,
        src_x: clip_x0 - win_x,
        src_y: clip_y0 - win_y,
        copy_w: clip_x1 - clip_x0,
        copy_h: clip_y1 - clip_y0,
    })
}

pub const MAX_CACHED_SURFACES: usize = 8;
pub const MAX_SURF_PANELS: usize = 160;
pub const MAX_SURF_TEXTS: usize = 128;
pub const MAX_SURF_ORDER: usize = MAX_SURF_PANELS + MAX_SURF_TEXTS;
const SURF_TAG_TEXT: u16 = 0x8000;

#[derive(Copy, Clone)]
pub struct CachedPanelCmd {
    pub rx: i16,
    pub ry: i16,
    pub w: u16,
    pub h: u16,
    pub primary: u32,
    pub secondary: u32,
    pub shader: u8,
    pub radius: u8,
    pub alpha: u8,
    pub _pad: u8,
}

impl CachedPanelCmd {
    pub const EMPTY: Self = Self {
        rx: 0,
        ry: 0,
        w: 0,
        h: 0,
        primary: 0,
        secondary: 0,
        shader: 0,
        radius: 0,
        alpha: 255,
        _pad: 0,
    };
}

#[derive(Copy, Clone)]
pub struct CachedTextCmd {
    pub rx: i16,
    pub ry: i16,
    pub max_px_w: i16,
    pub color: u32,
    pub scale: u8,
    pub len: u8,
    pub bytes: [u8; 92],
}

impl CachedTextCmd {
    pub const EMPTY: Self = Self {
        rx: 0,
        ry: 0,
        max_px_w: 0,
        color: 0,
        scale: 1,
        len: 0,
        bytes: [0u8; 92],
    };
}

/// Zero-heap cached off-screen window surface stored in window-local coordinates `(0..surface_w, 0..surface_h)`.
/// Replayed rigidly during `WindowDragging` without re-running widget layout.
#[derive(Copy, Clone)]
pub struct WindowSurfaceSlot {
    pub valid: bool,
    pub win_id: u32,
    pub surface_w: i32,
    pub surface_h: i32,
    pub is_focus: bool,
    pub last_use_seq: u32,
    pub panel_count: usize,
    pub text_count: usize,
    pub order_count: usize,
    pub panels: [CachedPanelCmd; MAX_SURF_PANELS],
    pub texts: [CachedTextCmd; MAX_SURF_TEXTS],
    pub order: [u16; MAX_SURF_ORDER],
}

impl WindowSurfaceSlot {
    pub const EMPTY: Self = Self {
        valid: false,
        win_id: 0,
        surface_w: 0,
        surface_h: 0,
        is_focus: false,
        last_use_seq: 0,
        panel_count: 0,
        text_count: 0,
        order_count: 0,
        panels: [CachedPanelCmd::EMPTY; MAX_SURF_PANELS],
        texts: [CachedTextCmd::EMPTY; MAX_SURF_TEXTS],
        order: [0u16; MAX_SURF_ORDER],
    };

    pub fn begin_record(&mut self, win_id: u32, w: i32, h: i32, is_focus: bool, seq: u32) {
        self.valid = true;
        self.win_id = win_id;
        self.surface_w = w;
        self.surface_h = h;
        self.is_focus = is_focus;
        self.last_use_seq = seq;
        self.panel_count = 0;
        self.text_count = 0;
        self.order_count = 0;
    }

    pub fn record_panel(
        &mut self,
        rx: i32,
        ry: i32,
        w: i32,
        h: i32,
        primary: u32,
        secondary: u32,
        shader: u8,
        radius: u8,
        alpha: u8,
    ) {
        if w <= 0 || h <= 0 || self.panel_count >= MAX_SURF_PANELS || self.order_count >= MAX_SURF_ORDER {
            return;
        }
        let idx = self.panel_count;
        self.panels[idx] = CachedPanelCmd {
            rx: rx.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            ry: ry.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            w: w.clamp(0, u16::MAX as i32) as u16,
            h: h.clamp(0, u16::MAX as i32) as u16,
            primary,
            secondary,
            shader,
            radius,
            alpha,
            _pad: 0,
        };
        self.order[self.order_count] = idx as u16;
        self.panel_count += 1;
        self.order_count += 1;
    }

    pub fn record_text(&mut self, rx: i32, ry: i32, max_px_w: i32, color: u32, scale: u8, bytes: &[u8]) {
        if bytes.is_empty() || self.text_count >= MAX_SURF_TEXTS || self.order_count >= MAX_SURF_ORDER {
            return;
        }
        let idx = self.text_count;
        let n = bytes.len().min(92);
        let mut slot = CachedTextCmd {
            rx: rx.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            ry: ry.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            max_px_w: max_px_w.clamp(0, i16::MAX as i32) as i16,
            color,
            scale: scale.max(1),
            len: n as u8,
            bytes: [0u8; 92],
        };
        slot.bytes[..n].copy_from_slice(&bytes[..n]);
        self.texts[idx] = slot;
        self.order[self.order_count] = SURF_TAG_TEXT | (idx as u16);
        self.text_count += 1;
        self.order_count += 1;
    }
}

pub struct WindowSurfaceCache {
    slots: [WindowSurfaceSlot; MAX_CACHED_SURFACES],
    use_seq: u32,
}

impl WindowSurfaceCache {
    pub const EMPTY: Self = Self {
        slots: [WindowSurfaceSlot::EMPTY; MAX_CACHED_SURFACES],
        use_seq: 1,
    };

    #[inline]
    pub fn find(&mut self, win_id: u32) -> Option<&WindowSurfaceSlot> {
        let seq = self.use_seq.wrapping_add(1).max(1);
        self.use_seq = seq;
        for s in self.slots.iter_mut() {
            if s.valid && s.win_id == win_id {
                s.last_use_seq = seq;
                return Some(s);
            }
        }
        None
    }

    pub fn alloc_slot(&mut self, win_id: u32, w: i32, h: i32, is_focus: bool) -> &mut WindowSurfaceSlot {
        let seq = self.use_seq.wrapping_add(1).max(1);
        self.use_seq = seq;
        let mut target_idx = 0usize;
        let mut found = false;
        let mut oldest_seq = u32::MAX;
        for (i, s) in self.slots.iter().enumerate() {
            if s.valid && s.win_id == win_id {
                target_idx = i;
                found = true;
                break;
            }
            if !s.valid {
                target_idx = i;
                oldest_seq = 0;
            } else if oldest_seq != 0 && s.last_use_seq < oldest_seq {
                oldest_seq = s.last_use_seq;
                target_idx = i;
            }
        }
        let _ = found;
        let slot = &mut self.slots[target_idx];
        slot.begin_record(win_id, w, h, is_focus, seq);
        slot
    }

    pub fn invalidate(&mut self, win_id: u32) {
        for s in self.slots.iter_mut() {
            if s.valid && s.win_id == win_id {
                s.valid = false;
            }
        }
    }
}

pub static mut WINDOW_SURFACE_CACHE: WindowSurfaceCache = WindowSurfaceCache::EMPTY;

pub struct GpuCanvas<'a> {
    pub ring: &'a AsutraCommandRing,
    pub ring_handle: u64,
    pub screen_w: i32,
    pub screen_h: i32,
    clip_rect: Option<Rect>,
    record_slot: Option<*mut WindowSurfaceSlot>,
}

impl<'a> GpuCanvas<'a> {
    pub fn new(ring: &'a AsutraCommandRing, ring_handle: u64, screen_w: i32, screen_h: i32) -> Self {
        Self {
            ring,
            ring_handle,
            screen_w: screen_w.max(1),
            screen_h: screen_h.max(1),
            clip_rect: None,
            record_slot: None,
        }
    }

    #[inline]
    pub fn with_clip(&self, clip: Rect) -> Self {
        let clamped = clip_window_rect(clip.x, clip.y, clip.w, clip.h, self.screen_w, self.screen_h)
            .map(|c| Rect {
                x: c.clip_x0,
                y: c.clip_y0,
                w: c.copy_w,
                h: c.copy_h,
            })
            .unwrap_or(Rect::ZERO);
        Self {
            ring: self.ring,
            ring_handle: self.ring_handle,
            screen_w: self.screen_w,
            screen_h: self.screen_h,
            clip_rect: Some(clamped),
            record_slot: self.record_slot,
        }
    }

    #[inline]
    pub fn with_recorder(&self, slot: &mut WindowSurfaceSlot) -> Self {
        Self {
            ring: self.ring,
            ring_handle: self.ring_handle,
            screen_w: self.screen_w,
            screen_h: self.screen_h,
            clip_rect: None,
            record_slot: Some(slot as *mut WindowSurfaceSlot),
        }
    }

    #[inline]
    fn effective_clip(&self) -> (i32, i32, i32, i32) {
        if let Some(cr) = self.clip_rect {
            let x0 = cr.x.max(0);
            let y0 = cr.y.max(0);
            let x1 = cr.x.saturating_add(cr.w).min(self.screen_w);
            let y1 = cr.y.saturating_add(cr.h).min(self.screen_h);
            (x0, y0, x1, y1)
        } else {
            (0, 0, self.screen_w, self.screen_h)
        }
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
        if let Some(rec_ptr) = self.record_slot {
            unsafe {
                (*rec_ptr).record_panel(x, y, w, h, primary, secondary, shader, radius, alpha);
            }
            return;
        }
        let (bx0, by0, bx1, by1) = self.effective_clip();
        if bx0 >= bx1 || by0 >= by1 {
            return;
        }
        let cx0 = x.max(bx0);
        let cy0 = y.max(by0);
        let cx1 = x.saturating_add(w).min(bx1);
        let cy1 = y.saturating_add(h).min(by1);
        if cx0 >= cx1 || cy0 >= cy1 {
            return;
        }
        let clipped_any = cx0 > x || cy0 > y || cx1 < x.saturating_add(w) || cy1 < y.saturating_add(h);
        let eff_shader: u32 = if clipped_any && shader == 2 { 3 } else { shader.into() };
        let eff_radius = if clipped_any || (cx1 - cx0) < 6 || (cy1 - cy0) < 6 || eff_shader == 3 {
            0u16
        } else {
            radius.into()
        };
        let (p_col, s_col) = if clipped_any {
            (
                lerp_argb_gui(primary, secondary, cy0 - y, h),
                lerp_argb_gui(primary, secondary, cy1 - y, h),
            )
        } else {
            (primary, secondary)
        };
        self.push(AsutraGpuCommand::draw_spatial_panel(
            cx0,
            cy0,
            (cx1 - cx0) as u32,
            (cy1 - cy0) as u32,
            p_col,
            s_col,
            eff_shader,
            eff_radius,
            alpha,
        ));
    }

    /// Emits a flat rectangular vertical-gradient slice strictly clipped to `self.effective_clip()`
    /// with interpolated colors matching the full original panel `(x, y, w, h)`.
    #[inline]
    pub fn panel_gradient_clipped(
        &self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        primary: u32,
        secondary: u32,
        alpha: u8,
    ) {
        if w <= 0 || h <= 0 {
            return;
        }
        let (bx0, by0, bx1, by1) = self.effective_clip();
        if bx0 >= bx1 || by0 >= by1 {
            return;
        }
        let cx0 = x.max(bx0);
        let cy0 = y.max(by0);
        let cx1 = x.saturating_add(w).min(bx1);
        let cy1 = y.saturating_add(h).min(by1);
        if cx0 >= cx1 || cy0 >= cy1 {
            return;
        }
        let c_top = lerp_argb_gui(primary, secondary, cy0 - y, h);
        let c_bot = lerp_argb_gui(primary, secondary, cy1 - y, h);
        self.push(AsutraGpuCommand::draw_spatial_panel(
            cx0,
            cy0,
            (cx1 - cx0) as u32,
            (cy1 - cy0) as u32,
            c_top,
            c_bot,
            3, // flat fill shader (radius=0, border=false)
            0,
            alpha,
        ));
    }

    #[inline]
    pub fn text(&self, x: i32, y: i32, color: u32, scale: u8, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some(rec_ptr) = self.record_slot {
            let max_px = (bytes.len().min(92) as i32) * 8 * (scale.max(1) as i32);
            unsafe {
                (*rec_ptr).record_text(x, y, max_px, color, scale, bytes);
            }
            return;
        }
        self.emit_text_clipped(x, y, i32::MAX / 2, color, scale, bytes);
    }

    pub fn text_fit(&self, x: i32, y: i32, max_px_w: i32, color: u32, scale: u8, bytes: &[u8]) {
        if max_px_w <= 0 || bytes.is_empty() {
            return;
        }
        if let Some(rec_ptr) = self.record_slot {
            unsafe {
                (*rec_ptr).record_text(x, y, max_px_w, color, scale, bytes);
            }
            return;
        }
        self.emit_text_clipped(x, y, max_px_w, color, scale, bytes);
    }

    /// Emits text strictly clipped to `(0, 0, screen_w, screen_h)` and `x + max_px_w`.
    /// When `x < 0`, advances past clipped left glyphs so negative-X never shifts or corrupts text.
    fn emit_text_clipped(
        &self,
        x: i32,
        y: i32,
        max_px_w: i32,
        color: u32,
        scale: u8,
        bytes: &[u8],
    ) {
        if bytes.is_empty() || max_px_w <= 0 {
            return;
        }
        let sc = scale.max(1);
        let char_w = 8 * (sc as i32);
        let char_h = 8 * (sc as i32);
        let (bx0, by0, bx1, by1) = self.effective_clip();
        if bx0 >= bx1 || by0 >= by1 {
            return;
        }
        if y < by0 || y >= by1 || y.saturating_add(char_h) > self.screen_h {
            return;
        }
        let right_limit = x.saturating_add(max_px_w).min(bx1);
        if right_limit <= bx0 || x >= right_limit {
            return;
        }
        let (draw_x, slice) = if x < bx0 {
            let skip = ((bx0 - x + char_w - 1) / char_w) as usize;
            if skip >= bytes.len() {
                return;
            }
            (x + (skip as i32) * char_w, &bytes[skip..])
        } else {
            (x, bytes)
        };
        if draw_x < 0 || draw_x >= right_limit {
            return;
        }
        let max_chars = (((right_limit - draw_x) / char_w).max(0) as usize).min(92);
        if max_chars == 0 || slice.is_empty() {
            return;
        }
        let n = slice.len().min(max_chars);
        self.push(AsutraGpuCommand::draw_text(
            draw_x,
            y,
            color,
            sc.into(),
            &slice[..n],
        ));
    }

    /// Rigidly blits a cached off-screen window surface at `(win_x, win_y)` with exact
    /// left/right/top/bottom clipping and zero widget re-layout.
    pub fn blit_window_surface(&self, slot: &WindowSurfaceSlot, win_x: i32, win_y: i32) {
        let (bx0, by0, bx1, by1) = self.effective_clip();
        if bx0 >= bx1 || by0 >= by1 {
            return;
        }
        let win_x0 = win_x.max(bx0);
        let win_y0 = win_y.max(by0);
        let win_x1 = win_x.saturating_add(slot.surface_w).min(bx1);
        let win_y1 = win_y.saturating_add(slot.surface_h).min(by1);
        if win_x0 >= win_x1 || win_y0 >= win_y1 {
            return;
        }
        for i in 0..slot.order_count {
            let tag = slot.order[i];
            if (tag & SURF_TAG_TEXT) != 0 {
                let ti = (tag & !SURF_TAG_TEXT) as usize;
                if ti >= slot.text_count {
                    continue;
                }
                let t = &slot.texts[ti];
                let tx = win_x.saturating_add(t.rx as i32);
                let ty = win_y.saturating_add(t.ry as i32);
                if ty < win_y0 || ty >= win_y1 {
                    continue;
                }
                let right_lim = tx.saturating_add(t.max_px_w as i32).min(win_x1);
                if right_lim <= win_x0 {
                    continue;
                }
                let sc = t.scale.max(1);
                let char_w = 8 * (sc as i32);
                let raw = &t.bytes[..t.len as usize];
                let (draw_x, slice) = if tx < win_x0 {
                    let skip = ((win_x0 - tx + char_w - 1) / char_w) as usize;
                    if skip >= raw.len() {
                        continue;
                    }
                    (tx + (skip as i32) * char_w, &raw[skip..])
                } else {
                    (tx, raw)
                };
                if draw_x < 0 || draw_x >= right_lim {
                    continue;
                }
                let max_chars = (((right_lim - draw_x) / char_w).max(0) as usize).min(92);
                if max_chars == 0 || slice.is_empty() {
                    continue;
                }
                let n = slice.len().min(max_chars);
                self.push(AsutraGpuCommand::draw_text(
                    draw_x,
                    ty,
                    t.color,
                    sc.into(),
                    &slice[..n],
                ));
            } else {
                let pi = tag as usize;
                if pi >= slot.panel_count {
                    continue;
                }
                let p = &slot.panels[pi];
                let px = win_x.saturating_add(p.rx as i32);
                let py = win_y.saturating_add(p.ry as i32);
                let pw = p.w as i32;
                let ph = p.h as i32;
                let cx0 = px.max(win_x0);
                let cy0 = py.max(win_y0);
                let cx1 = px.saturating_add(pw).min(win_x1);
                let cy1 = py.saturating_add(ph).min(win_y1);
                if cx0 >= cx1 || cy0 >= cy1 {
                    continue;
                }
                let clipped_any =
                    cx0 > px || cy0 > py || cx1 < px.saturating_add(pw) || cy1 < py.saturating_add(ph);
                let eff_shader: u32 = if clipped_any && p.shader == 2 {
                    3
                } else {
                    p.shader.into()
                };
                let eff_radius = if clipped_any || (cx1 - cx0) < 6 || (cy1 - cy0) < 6 || eff_shader == 3 {
                    0u16
                } else {
                    p.radius.into()
                };
                let (p_col, s_col) = if clipped_any {
                    (
                        lerp_argb_gui(p.primary, p.secondary, cy0 - py, ph),
                        lerp_argb_gui(p.primary, p.secondary, cy1 - py, ph),
                    )
                } else {
                    (p.primary, p.secondary)
                };
                self.push(AsutraGpuCommand::draw_spatial_panel(
                    cx0,
                    cy0,
                    (cx1 - cx0) as u32,
                    (cy1 - cy0) as u32,
                    p_col,
                    s_col,
                    eff_shader,
                    eff_radius,
                    p.alpha,
                ));
            }
        }
    }
}

/// Submits composited desktop frame updates, cursor moves, and scanout flushes through GDI v1.0.
/// Skips redundant full-screen clears/blits on idle frames and under GOP fallback where the
/// ASBC ring already renders directly to the scanout backbuffer.
pub fn commit_gdi_compositor_pass(
    gdi: &mut GdiClient,
    wm: &WindowManager,
    cx: i32,
    cy: i32,
    _left_down: bool,
    scene_dirty: bool,
    cursor_moved: bool,
    poll_events: bool,
) {
    if !gdi.is_available() {
        return;
    }

    let is_virtio = gdi.is_virtio_gpu();
    if is_virtio && scene_dirty {
        let w = wm.screen_w.max(640) as u32;
        let h = wm.screen_h.max(480) as u32;
        if !gdi.ensure_surface(w, h) {
            if poll_events {
                gdi.subscribe_events();
            }
            return;
        }

        let mut rects = [Rect::ZERO; MAX_GUI_DAMAGE];
        let (cnt, full_dirty) = wm.damage.snapshot_into(&mut rects);
        let sw = gdi.surface_w as i32;
        let sh = gdi.surface_h as i32;
        let bbox = if full_dirty || cnt == 0 {
            Some(GdiRect {
                x: 0,
                y: 0,
                width: gdi.surface_w,
                height: gdi.surface_h,
            })
        } else {
            let mut have = false;
            let mut bx0 = sw;
            let mut by0 = sh;
            let mut bx1 = 0i32;
            let mut by1 = 0i32;
            for i in 0..cnt {
                let r = rects[i];
                let x0 = r.x.clamp(0, sw);
                let y0 = r.y.clamp(0, sh);
                let x1 = r.x.saturating_add(r.w).clamp(0, sw);
                let y1 = r.y.saturating_add(r.h).clamp(0, sh);
                if x1 > x0 && y1 > y0 {
                    if x0 < bx0 {
                        bx0 = x0;
                    }
                    if y0 < by0 {
                        by0 = y0;
                    }
                    if x1 > bx1 {
                        bx1 = x1;
                    }
                    if y1 > by1 {
                        by1 = y1;
                    }
                    have = true;
                }
            }
            if have && bx1 > bx0 && by1 > by0 {
                Some(GdiRect {
                    x: bx0,
                    y: by0,
                    width: (bx1 - bx0) as u32,
                    height: (by1 - by0) as u32,
                })
            } else {
                None
            }
        };

        if let Some(dirty_rect) = bbox {
            let dx0 = dirty_rect.x;
            let dy0 = dirty_rect.y;
            let dw = dirty_rect.width as i32;
            let dh = dirty_rect.height as i32;
            let dirty_bounds = Rect {
                x: dx0,
                y: dy0,
                w: dw,
                h: dh,
            };

            gdi.begin_batch();
            if full_dirty {
                gdi.push_clear(0xFF09_1D3A);
            } else {
                // Atomic partial update: never trigger full-surface Clear on drag frames
                gdi.push_fill_rect(dx0, dy0, dw, dh, 0xFF09_1D3A, 255);
            }

            let sky = Rect {
                x: 0,
                y: 0,
                w: wm.screen_w,
                h: wm.screen_h / 2,
            };
            if sky.intersects(dirty_bounds) {
                let sx0 = sky.x.max(dx0);
                let sy0 = sky.y.max(dy0);
                let sx1 = (sky.x + sky.w).min(dx0 + dw);
                let sy1 = (sky.y + sky.h).min(dy0 + dh);
                if sx1 > sx0 && sy1 > sy0 {
                    gdi.push_fill_rect(sx0, sy0, sx1 - sx0, sy1 - sy0, 0xFF0D_2E5C, 255);
                }
            }

            for i in 0..wm.z_count {
                let slot = wm.z_order[i];
                let win = win_ref(slot);
                if win.active && !win.minimized && win.rect.intersects(dirty_bounds) {
                    gdi.push_border_rect(
                        win.rect.x,
                        win.rect.y,
                        win.rect.w,
                        win.rect.h,
                        0xFF0E_213E,
                        0xFF7D_D3FC,
                        232,
                    );
                }
            }

            let tb = Rect {
                x: 0,
                y: wm.screen_h - TASKBAR_H,
                w: wm.screen_w,
                h: TASKBAR_H,
            };
            if tb.intersects(dirty_bounds) {
                gdi.push_border_rect(
                    tb.x,
                    tb.y,
                    tb.w,
                    tb.h,
                    0xFF0C_223E,
                    0xFF60_A5FA,
                    234,
                );
            }

            let _ = gdi.submit_commands();
            let _ = gdi.present(dirty_rect, GDI_PRESENT_IMMEDIATE);
        }
    }

    if cursor_moved && gdi.has_hw_cursor() {
        gdi.set_cursor(true, cx, cy);
    }

    if poll_events {
        gdi.subscribe_events();
    }
}
