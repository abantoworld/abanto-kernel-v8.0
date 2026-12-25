//! Display Scanout Controller (`#![no_std]`, zero heap)
//!
//! Coordinates PAT Write-Combining GOP scanout blits using the SWAR/scalar blitter,
//! fixed-size `[GdiRect; 32]` damage tracking, and a `12x16` cursor save-under
//! fast-path when VirtIO-GPU hardware scanout is absent.

use crate::simd::{blit_scanline_bytes, SimdCapabilities};
use abanto_abi::gdi::{GdiRect, ADM_GPU_GOP_VA};

pub const MAX_DAMAGE_RECTS: usize = 32;
pub const CURSOR_PATCH_W: usize = 12;
pub const CURSOR_PATCH_H: usize = 16;

#[inline]
pub fn rects_intersect(a: GdiRect, b: GdiRect) -> bool {
    if a.width == 0 || a.height == 0 || b.width == 0 || b.height == 0 {
        return false;
    }
    let ax1 = a.x.saturating_add(a.width as i32);
    let ay1 = a.y.saturating_add(a.height as i32);
    let bx1 = b.x.saturating_add(b.width as i32);
    let by1 = b.y.saturating_add(b.height as i32);
    a.x < bx1 && ax1 > b.x && a.y < by1 && ay1 > b.y
}

#[inline]
fn rects_overlap_or_touch(a: GdiRect, b: GdiRect) -> bool {
    let ax1 = a.x.saturating_add(a.width as i32);
    let ay1 = a.y.saturating_add(a.height as i32);
    let bx1 = b.x.saturating_add(b.width as i32);
    let by1 = b.y.saturating_add(b.height as i32);
    a.x <= bx1 && ax1 >= b.x && a.y <= by1 && ay1 >= b.y
}

#[inline]
fn rect_union(a: GdiRect, b: GdiRect) -> GdiRect {
    let x0 = a.x.min(b.x);
    let y0 = a.y.min(b.y);
    let x1 = a.x.saturating_add(a.width as i32).max(b.x.saturating_add(b.width as i32));
    let y1 = a.y.saturating_add(a.height as i32).max(b.y.saturating_add(b.height as i32));
    GdiRect {
        x: x0,
        y: y0,
        width: x1.saturating_sub(x0).max(0) as u32,
        height: y1.saturating_sub(y0).max(0) as u32,
    }
}

/// Collapses up to `count` dirty rectangles into a single screen-clamped bounding box
/// so scanout backends perform one transfer/flush per frame.
pub fn coalesce_bounding_box(
    rects: &[GdiRect; MAX_DAMAGE_RECTS],
    count: usize,
    max_w: u32,
    max_h: u32,
) -> Option<GdiRect> {
    let lim = count.min(MAX_DAMAGE_RECTS);
    if lim == 0 || max_w == 0 || max_h == 0 {
        return None;
    }
    let mw = max_w as i32;
    let mh = max_h as i32;
    let mut have = false;
    let mut bbox = GdiRect {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    };
    for i in 0..lim {
        let r = rects[i];
        if r.width == 0 || r.height == 0 {
            continue;
        }
        let x0 = r.x.clamp(0, mw);
        let y0 = r.y.clamp(0, mh);
        let x1 = r.x.saturating_add(r.width as i32).clamp(0, mw);
        let y1 = r.y.saturating_add(r.height as i32).clamp(0, mh);
        if x1 <= x0 || y1 <= y0 {
            continue;
        }
        let clamped = GdiRect {
            x: x0,
            y: y0,
            width: (x1 - x0) as u32,
            height: (y1 - y0) as u32,
        };
        if !have {
            bbox = clamped;
            have = true;
        } else {
            bbox = rect_union(bbox, clamped);
        }
    }
    if have && bbox.width > 0 && bbox.height > 0 {
        Some(bbox)
    } else {
        None
    }
}

/// Fixed-size `[GdiRect; 32]` damage tracker with overlap coalescing and full-screen fallback.
#[derive(Copy, Clone)]
pub struct DamageTracker {
    rects: [GdiRect; MAX_DAMAGE_RECTS],
    count: usize,
    full_dirty: bool,
}

impl DamageTracker {
    pub const EMPTY: Self = Self {
        rects: [GdiRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }; MAX_DAMAGE_RECTS],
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
    pub fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn mark_full(&mut self) {
        self.full_dirty = true;
        self.count = 0;
    }

    pub fn mark_dirty(&mut self, rect: GdiRect) {
        if self.full_dirty || rect.width == 0 || rect.height == 0 {
            return;
        }
        let mut merged = rect;
        let mut i = 0usize;
        while i < self.count {
            if rects_overlap_or_touch(self.rects[i], merged) {
                merged = rect_union(self.rects[i], merged);
                self.count -= 1;
                self.rects[i] = self.rects[self.count];
            } else {
                i += 1;
            }
        }
        if self.count >= MAX_DAMAGE_RECTS {
            self.full_dirty = true;
            self.count = 0;
            return;
        }
        self.rects[self.count] = merged;
        self.count += 1;
    }

    pub fn drain_into(&mut self, out: &mut [GdiRect; MAX_DAMAGE_RECTS]) -> (usize, bool) {
        if self.full_dirty {
            self.full_dirty = false;
            self.count = 0;
            return (0, true);
        }
        let n = self.count;
        for i in 0..n {
            out[i] = self.rects[i];
        }
        self.count = 0;
        (n, false)
    }
}

#[derive(Copy, Clone)]
pub struct DisplayModeState {
    pub width: u32,
    pub height: u32,
    pub gop_pitch_bytes: u32,
    pub gop_phys: u64,
    pub gop_mapped_vaddr: u64,
    pub cursor_visible: bool,
    pub cursor_x: i32,
    pub cursor_y: i32,
    pub cursor_shape: u32,
    pub prev_cursor_x: i32,
    pub prev_cursor_y: i32,
    pub cursor_saved: bool,
    pub cursor_bg: [u32; CURSOR_PATCH_W * CURSOR_PATCH_H],
}

/// Exact signed 2D clip rectangle with fixed-pitch source surface offsets.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct ClippedBlit {
    pub clip_x0: i32,
    pub clip_y0: i32,
    pub clip_x1: i32,
    pub clip_y1: i32,
    pub src_x: u32,
    pub src_y: u32,
    pub copy_w: u32,
    pub copy_h: u32,
}

/// Clips `(win_x, win_y, win_w, win_h)` against screen bounds `(0, 0, screen_w, screen_h)`
/// using exact signed arithmetic so negative-X / right / bottom edges never misalign stride.
#[inline]
pub fn clip_rect_with_src_offset(
    win_x: i32,
    win_y: i32,
    win_w: i32,
    win_h: i32,
    screen_w: i32,
    screen_h: i32,
) -> Option<ClippedBlit> {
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
    Some(ClippedBlit {
        clip_x0,
        clip_y0,
        clip_x1,
        clip_y1,
        src_x: (clip_x0 - win_x) as u32,
        src_y: (clip_y0 - win_y) as u32,
        copy_w: (clip_x1 - clip_x0) as u32,
        copy_h: (clip_y1 - clip_y0) as u32,
    })
}

/// Blits a rigid off-screen BGRA/ARGB32 window surface onto a destination buffer at
/// `(win_x, win_y)` with exact edge clipping and fixed `src_pitch_bytes` stride.
///
/// # Safety
/// Caller must ensure `src_ptr` covers `src_h * src_pitch_bytes` and `dst_ptr` covers
/// `dst_h * dst_pitch_bytes`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn blit_window_surface_clipped(
    dst_ptr: *mut u8,
    dst_w: i32,
    dst_h: i32,
    dst_pitch_bytes: usize,
    src_ptr: *const u8,
    src_w: i32,
    src_h: i32,
    src_pitch_bytes: usize,
    win_x: i32,
    win_y: i32,
    simd: SimdCapabilities,
) -> bool {
    if dst_ptr.is_null() || src_ptr.is_null() || dst_pitch_bytes == 0 || src_pitch_bytes == 0 {
        return false;
    }
    let Some(clip) = clip_rect_with_src_offset(win_x, win_y, src_w, src_h, dst_w, dst_h) else {
        return false;
    };
    let copy_bytes = (clip.copy_w as usize) * 4;
    let src_x_bytes = (clip.src_x as usize) * 4;
    let dst_x_bytes = (clip.clip_x0 as usize) * 4;
    if src_x_bytes.saturating_add(copy_bytes) > src_pitch_bytes {
        return false;
    }
    for ry in 0..clip.copy_h {
        let src_off = ((clip.src_y + ry) as usize) * src_pitch_bytes + src_x_bytes;
        let dst_off = ((clip.clip_y0 as u32 + ry) as usize) * dst_pitch_bytes + dst_x_bytes;
        unsafe {
            blit_scanline_bytes(dst_ptr.add(dst_off), src_ptr.add(src_off), copy_bytes, simd);
        }
    }
    true
}

impl DisplayModeState {
    pub const EMPTY: Self = Self {
        width: 1280,
        height: 800,
        gop_pitch_bytes: 0,
        gop_phys: 0,
        gop_mapped_vaddr: 0,
        cursor_visible: false,
        cursor_x: 640,
        cursor_y: 400,
        cursor_shape: 0,
        prev_cursor_x: 640,
        prev_cursor_y: 400,
        cursor_saved: false,
        cursor_bg: [0u32; CURSOR_PATCH_W * CURSOR_PATCH_H],
    };

    pub fn init(&mut self, w: u32, h: u32, pitch_bytes: u32, gop_phys: u64) {
        self.width = w.max(1);
        self.height = h.max(1);
        self.gop_pitch_bytes = pitch_bytes;
        self.gop_phys = gop_phys;
        self.gop_mapped_vaddr = if gop_phys != 0 { ADM_GPU_GOP_VA } else { 0 };
        self.cursor_saved = false;
    }

    #[inline]
    pub fn saved_cursor_rect(&self) -> GdiRect {
        GdiRect {
            x: self.prev_cursor_x,
            y: self.prev_cursor_y,
            width: CURSOR_PATCH_W as u32,
            height: CURSOR_PATCH_H as u32,
        }
    }

    /// Blits `dirty_rect` from `src_va` (ARGB32/BGRA32) into the PAT WC mapped GOP scanout.
    ///
    /// # Safety
    /// Caller must ensure `src_va` maps a valid `src_w * src_h` buffer at `src_stride_bytes`.
    pub unsafe fn present_to_gop(
        &mut self,
        src_va: u64,
        src_w: u32,
        src_h: u32,
        src_stride_bytes: u32,
        dirty: GdiRect,
        simd: SimdCapabilities,
    ) -> bool {
        if self.gop_mapped_vaddr == 0 || src_va == 0 || self.gop_pitch_bytes == 0 {
            return false;
        }
        let max_w = self.width.min(src_w) as i32;
        let max_h = self.height.min(src_h) as i32;
        let (rx, ry, rw, rh) = if dirty.width == 0 || dirty.height == 0 {
            (0i32, 0i32, max_w, max_h)
        } else {
            (dirty.x, dirty.y, dirty.width as i32, dirty.height as i32)
        };
        let Some(clip) = clip_rect_with_src_offset(rx, ry, rw, rh, max_w, max_h) else {
            return true;
        };

        let flushed = GdiRect {
            x: clip.clip_x0,
            y: clip.clip_y0,
            width: clip.copy_w,
            height: clip.copy_h,
        };
        if self.cursor_saved && rects_intersect(flushed, self.saved_cursor_rect()) {
            self.cursor_saved = false;
        }

        let row_bytes = (clip.copy_w as usize) * 4;
        let dst_x_off = (clip.clip_x0 as usize) * 4;
        let src_x_off = (clip.clip_x0 as usize) * 4;
        for dy in 0..clip.copy_h {
            let py = clip.clip_y0 as u32 + dy;
            let src_line = src_va + (py as u64) * (src_stride_bytes as u64) + src_x_off as u64;
            let dst_line =
                self.gop_mapped_vaddr + (py as u64) * (self.gop_pitch_bytes as u64) + dst_x_off as u64;
            unsafe {
                blit_scanline_bytes(dst_line as *mut u8, src_line as *const u8, row_bytes, simd);
            }
        }
        true
    }

    /// Restores the saved `12x16` background patch at `(prev_cursor_x, prev_cursor_y)`.
    ///
    /// # Safety
    /// Caller must ensure `gop_mapped_vaddr` points to valid mapped scanout memory.
    pub unsafe fn restore_cursor_patch_gop(&mut self) {
        if !self.cursor_saved || self.gop_mapped_vaddr == 0 || self.gop_pitch_bytes == 0 {
            return;
        }
        let pitch_px = (self.gop_pitch_bytes / 4) as i32;
        let max_w = self.width as i32;
        let max_h = self.height as i32;
        let base = self.gop_mapped_vaddr as *mut u32;
        for ry in 0..CURSOR_PATCH_H {
            let py = self.prev_cursor_y + ry as i32;
            if py < 0 || py >= max_h {
                continue;
            }
            for rx in 0..CURSOR_PATCH_W {
                let px = self.prev_cursor_x + rx as i32;
                if px < 0 || px >= max_w {
                    continue;
                }
                let off = (py * pitch_px + px) as usize;
                let bg = self.cursor_bg[ry * CURSOR_PATCH_W + rx];
                unsafe { core::ptr::write_volatile(base.add(off), bg) };
            }
        }
        self.cursor_saved = false;
    }

    /// Cursor fast-path for PAT WC GOP scanout: restores old `12x16` background patch,
    /// saves new `12x16` patch at `(cx, cy)`, and draws cursor sprite without re-rendering windows.
    ///
    /// # Safety
    /// Caller must ensure `gop_mapped_vaddr` points to valid mapped scanout memory.
    pub unsafe fn draw_cursor_fast_gop(
        &mut self,
        cx: i32,
        cy: i32,
        fill: u32,
        border: u32,
        shape: u32,
    ) -> bool {
        if self.gop_mapped_vaddr == 0 || self.gop_pitch_bytes == 0 {
            return false;
        }
        unsafe { self.restore_cursor_patch_gop() };

        let max_w = self.width as i32;
        let max_h = self.height as i32;
        let clamped_x = cx.clamp(0, (max_w - 1).max(0));
        let clamped_y = cy.clamp(0, (max_h - 1).max(0));
        let pitch_px = (self.gop_pitch_bytes / 4) as i32;
        let base = self.gop_mapped_vaddr as *mut u32;

        // Save underlying 12x16 patch before drawing cursor sprite.
        for ry in 0..CURSOR_PATCH_H {
            let py = clamped_y + ry as i32;
            for rx in 0..CURSOR_PATCH_W {
                let px = clamped_x + rx as i32;
                let idx = ry * CURSOR_PATCH_W + rx;
                if px >= 0 && px < max_w && py >= 0 && py < max_h {
                    let off = (py * pitch_px + px) as usize;
                    self.cursor_bg[idx] = unsafe { core::ptr::read_volatile(base.add(off)) };
                } else {
                    self.cursor_bg[idx] = 0;
                }
            }
        }

        // Draw 12x16 cursor sprite matching dynamic shape codes (0..=5).
        let sprite = cursor_sprite_12x16(shape);
        for (ry, row) in sprite.iter().enumerate() {
            let py = clamped_y + ry as i32;
            if py < 0 || py >= max_h {
                continue;
            }
            for (rx, &ch) in row.iter().enumerate() {
                if ch == b' ' {
                    continue;
                }
                let px = clamped_x + rx as i32;
                if px < 0 || px >= max_w {
                    continue;
                }
                let color = if ch == b'#' { border } else { fill };
                let off = (py * pitch_px + px) as usize;
                unsafe { core::ptr::write_volatile(base.add(off), color) };
            }
        }

        self.prev_cursor_x = clamped_x;
        self.prev_cursor_y = clamped_y;
        self.cursor_x = clamped_x;
        self.cursor_y = clamped_y;
        self.cursor_shape = shape;
        self.cursor_saved = true;
        true
    }
}

#[inline]
const fn cursor_sprite_12x16(shape: u32) -> &'static [&'static [u8; 12]; 16] {
    const ARROW: [&[u8; 12]; 16] = [
        b"#           ",
        b"##          ",
        b"#.#         ",
        b"#..#        ",
        b"#...#       ",
        b"#....#      ",
        b"#.....#     ",
        b"#......#    ",
        b"#.......#   ",
        b"#....#####  ",
        b"#..#.#      ",
        b"#.# #.#     ",
        b"##  #.#     ",
        b"#    #.#    ",
        b"     ##     ",
        b"            ",
    ];
    const HAND: [&[u8; 12]; 16] = [
        b"   ##       ",
        b"  #..#      ",
        b"  #..#      ",
        b"  #..####   ",
        b"  #..#.#.#  ",
        b"  #..#.#.#  ",
        b"##...#.#.## ",
        b"#.#.......# ",
        b"#.........# ",
        b" #........# ",
        b" #.......#  ",
        b"  #......#  ",
        b"  #......#  ",
        b"   ######   ",
        b"            ",
        b"            ",
    ];
    const IBEAM: [&[u8; 12]; 16] = [
        b"  ### ###   ",
        b"    #.#     ",
        b"     #      ",
        b"     #      ",
        b"     #      ",
        b"     #      ",
        b"     #      ",
        b"     #      ",
        b"     #      ",
        b"     #      ",
        b"     #      ",
        b"     #      ",
        b"    #.#     ",
        b"  ### ###   ",
        b"            ",
        b"            ",
    ];
    const RESIZE_DIAG: [&[u8; 12]; 16] = [
        b"######      ",
        b"#...#       ",
        b"#..#        ",
        b"#.#.#       ",
        b"## #.#      ",
        b"#   #.#     ",
        b"     #.# ## ",
        b"      #.#.# ",
        b"       #..# ",
        b"      #...# ",
        b"     ###### ",
        b"            ",
        b"            ",
        b"            ",
        b"            ",
        b"            ",
    ];
    const RESIZE_EW: [&[u8; 12]; 16] = [
        b"            ",
        b"            ",
        b"            ",
        b"            ",
        b"   #    #   ",
        b"  ##    ##  ",
        b" #..####..# ",
        b"#..........#",
        b" #..####..# ",
        b"  ##    ##  ",
        b"   #    #   ",
        b"            ",
        b"            ",
        b"            ",
        b"            ",
        b"            ",
    ];
    const RESIZE_NS: [&[u8; 12]; 16] = [
        b"     ##     ",
        b"    #..#    ",
        b"   #....#   ",
        b"  ###..###  ",
        b"    #..#    ",
        b"    #..#    ",
        b"    #..#    ",
        b"    #..#    ",
        b"  ###..###  ",
        b"   #....#   ",
        b"    #..#    ",
        b"     ##     ",
        b"            ",
        b"            ",
        b"            ",
        b"            ",
    ];
    match shape {
        1 => &HAND,
        2 => &IBEAM,
        3 => &RESIZE_DIAG,
        4 => &RESIZE_EW,
        5 => &RESIZE_NS,
        _ => &ARROW,
    }
}
