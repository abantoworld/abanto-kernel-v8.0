//! 64-bit SWAR Parallel Pixel Blender & Scanline Blitter (`#![no_std]`)
//!
//! Designed for `x86_64-unknown-none` (`-mmx,-sse,-sse2,+soft-float`): uses only
//! standard 64-bit general-purpose registers (zero `{xmm*}`/`{ymm*}` inline `asm!`
//! register constraints or `#[target_feature]` attributes).
//!
//! - Scanline copies use `core::ptr::copy_nonoverlapping`
//! - Dual-pixel alpha blending & fills use 64-bit SWAR (`u64` two-pixel packing)
//! - `CPUID` + `XGETBV(0)` feature probing is preserved for informational diagnostics

use core::arch::asm;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SimdCapabilities {
    pub osxsave: bool,
    pub avx: bool,
    pub xcr0_ymm: bool,
    pub avx2: bool,
}

impl SimdCapabilities {
    pub const NONE: Self = Self {
        osxsave: false,
        avx: false,
        xcr0_ymm: false,
        avx2: false,
    };

    #[inline]
    pub const fn avx2_usable(&self) -> bool {
        self.osxsave && self.avx && self.xcr0_ymm && self.avx2
    }
}

#[inline]
unsafe fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    unsafe {
        asm!(
            "mov rdi, rbx",
            "cpuid",
            "mov esi, ebx",
            "mov rbx, rdi",
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            lateout("esi") ebx,
            lateout("edx") edx,
            out("rdi") _,
            options(nomem, nostack, preserves_flags)
        );
    }
    (eax, ebx, ecx, edx)
}

#[inline]
unsafe fn xgetbv0() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "xgetbv",
            in("ecx") 0u32,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// Informational runtime probe of `CPUID` (`leaf 7, subleaf 0, EBX bit 5`) and OS `XCR0` state.
/// Never emits SSE/AVX register instructions; purely informational under soft-float ABI.
pub fn probe_simd_capabilities() -> SimdCapabilities {
    let mut caps = SimdCapabilities::NONE;
    let (max_leaf, _, _, _) = unsafe { cpuid(0, 0) };
    if max_leaf < 7 {
        return caps;
    }
    let (_, _, ecx1, _) = unsafe { cpuid(1, 0) };
    caps.osxsave = (ecx1 & (1 << 27)) != 0;
    caps.avx = (ecx1 & (1 << 28)) != 0;
    if !caps.osxsave || !caps.avx {
        return caps;
    }
    let xcr0 = unsafe { xgetbv0() };
    caps.xcr0_ymm = (xcr0 & 0x6) == 0x6;
    if !caps.xcr0_ymm {
        return caps;
    }
    let (_, ebx7, _, _) = unsafe { cpuid(7, 0) };
    caps.avx2 = (ebx7 & (1 << 5)) != 0;
    caps
}

/// Copies `byte_len` contiguous bytes from `src` to `dst` using `core::ptr::copy_nonoverlapping`
/// (GPR-only, soft-float ABI safe).
///
/// # Safety
/// `src` and `dst` must be valid non-overlapping regions of at least `byte_len` bytes.
#[inline]
pub unsafe fn blit_scanline_bytes(
    dst: *mut u8,
    src: *const u8,
    byte_len: usize,
    _caps: SimdCapabilities,
) {
    if dst.is_null() || src.is_null() || byte_len == 0 {
        return;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, byte_len);
    }
}

/// Scalar/GPR scanline blitter alias using `core::ptr::copy_nonoverlapping`.
///
/// # Safety
/// `src` and `dst` must be valid non-overlapping regions of at least `byte_len` bytes.
#[inline]
pub unsafe fn blit_scanline_scalar(dst: *mut u8, src: *const u8, byte_len: usize) {
    if dst.is_null() || src.is_null() || byte_len == 0 {
        return;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, byte_len);
    }
}

/// Single-pixel ARGB8888 alpha blend (`0xFFRRGGBB`) using 64-bit integer arithmetic.
#[inline(always)]
pub const fn blend_argb_swar(bg: u32, fg: u32, alpha: u32) -> u32 {
    if alpha >= 255 {
        return 0xFF00_0000 | (fg & 0x00FF_FFFF);
    }
    if alpha == 0 {
        return 0xFF00_0000 | (bg & 0x00FF_FFFF);
    }
    let a = alpha as u64;
    let inv = 255u64 - a;

    let bg_rb = (bg as u64) & 0x00FF_00FF;
    let fg_rb = (fg as u64) & 0x00FF_00FF;
    let rb = ((fg_rb * a + bg_rb * inv) >> 8) & 0x00FF_00FF;

    let bg_g = ((bg as u64) >> 8) & 0x0000_00FF;
    let fg_g = ((fg as u64) >> 8) & 0x0000_00FF;
    let g = (fg_g * a + bg_g * inv) & 0x0000_FF00;

    0xFF00_0000 | ((rb | g) as u32)
}

/// 64-bit SWAR dual-pixel parallel ARGB8888 alpha blend.
///
/// Packs two 32-bit pixels (`[px1 | px0]`) in a single `u64` GPR.
/// Because each 8-bit channel occupies a 16-bit sub-lane and `max(255 * a + 255 * (255 - a)) = 65025 < 65536`,
/// R/B and G lanes never overflow into adjacent lanes.
#[inline(always)]
pub const fn blend_argb_dual_swar(bg_pair: u64, fg_pair: u64, alpha: u32) -> u64 {
    let a = (if alpha > 255 { 255 } else { alpha }) as u64;
    let inv = 255u64 - a;

    const MASK_RB: u64 = 0x00FF_00FF_00FF_00FF;
    const MASK_G_SHIFTED: u64 = 0x0000_00FF_0000_00FF;
    const MASK_G_OUT: u64 = 0x0000_FF00_0000_FF00;
    const MASK_ALPHA_OPAQUE: u64 = 0xFF00_0000_FF00_0000;

    let bg_rb = bg_pair & MASK_RB;
    let fg_rb = fg_pair & MASK_RB;
    let rb = ((fg_rb * a + bg_rb * inv) >> 8) & MASK_RB;

    let bg_g = (bg_pair >> 8) & MASK_G_SHIFTED;
    let fg_g = (fg_pair >> 8) & MASK_G_SHIFTED;
    let g = (fg_g * a + bg_g * inv) & MASK_G_OUT;

    MASK_ALPHA_OPAQUE | rb | g
}

/// Fills `count` consecutive `u32` pixels with `color` using 64-bit `u64` dual-pixel stores.
///
/// # Safety
/// `dst` must be valid for writes of `count` `u32` elements.
pub unsafe fn fill_scanline_swar(dst: *mut u32, count: usize, color: u32) {
    if dst.is_null() || count == 0 {
        return;
    }
    let pair = ((color as u64) << 32) | (color as u64);
    let mut i = 0usize;
    while i + 2 <= count {
        unsafe {
            core::ptr::write_unaligned(dst.add(i) as *mut u64, pair);
        }
        i += 2;
    }
    if i < count {
        unsafe {
            core::ptr::write(dst.add(i), color);
        }
    }
}

/// Blends `count` consecutive `u32` destination pixels with `fg_color` at opacity `alpha` (`0..=255`)
/// using 64-bit SWAR dual-pixel parallel blending.
///
/// # Safety
/// `dst` must be valid for reads and writes of `count` `u32` elements.
pub unsafe fn blend_scanline_swar(dst: *mut u32, count: usize, fg_color: u32, alpha: u32) {
    if dst.is_null() || count == 0 || alpha == 0 {
        return;
    }
    if alpha >= 255 {
        unsafe { fill_scanline_swar(dst, count, fg_color) };
        return;
    }
    let fg_pair = ((fg_color as u64) << 32) | (fg_color as u64);
    let mut i = 0usize;
    while i + 2 <= count {
        unsafe {
            let p = dst.add(i) as *mut u64;
            let bg_pair = core::ptr::read_unaligned(p);
            let out_pair = blend_argb_dual_swar(bg_pair, fg_pair, alpha);
            core::ptr::write_unaligned(p, out_pair);
        }
        i += 2;
    }
    if i < count {
        unsafe {
            let p = dst.add(i);
            let bg = core::ptr::read(p);
            core::ptr::write(p, blend_argb_swar(bg, fg_color, alpha));
        }
    }
}

/// Converts a planar `YUV420p` rectangle (`w x h`) into `RGB32` (`0xFFRRGGBB`) inside `dst`
/// using GPR-only fixed-point BT.601 conversion and 64-bit SWAR dual-pixel stores.
///
/// # Safety
/// `dst` must be valid for at least `(y0 + h) * dst_stride_px` `u32` pixels.
pub unsafe fn yuv420p_to_rgb32(
    yuv: &[u8],
    dst: *mut u32,
    dst_stride_px: u32,
    x0: u32,
    y0: u32,
    w: u32,
    h: u32,
    _caps: SimdCapabilities,
) {
    if dst.is_null() || w == 0 || h == 0 {
        return;
    }
    let y_plane_len = (w as usize).saturating_mul(h as usize);
    let uv_w = ((w + 1) / 2) as usize;
    let uv_h = ((h + 1) / 2) as usize;
    let uv_plane_len = uv_w.saturating_mul(uv_h);
    let Some(needed) = y_plane_len.checked_add(uv_plane_len.saturating_mul(2)) else {
        return;
    };
    if yuv.len() < needed {
        return;
    }
    let y_plane = &yuv[..y_plane_len];
    let u_plane = &yuv[y_plane_len..y_plane_len + uv_plane_len];
    let v_plane = &yuv[y_plane_len + uv_plane_len..y_plane_len + 2 * uv_plane_len];

    unsafe {
        yuv420p_to_rgb32_swar(
            y_plane,
            u_plane,
            v_plane,
            dst,
            dst_stride_px,
            x0,
            y0,
            w,
            h,
            uv_w,
        );
    }
}

unsafe fn yuv420p_to_rgb32_swar(
    y_plane: &[u8],
    u_plane: &[u8],
    v_plane: &[u8],
    dst: *mut u32,
    dst_stride_px: u32,
    x0: u32,
    y0: u32,
    w: u32,
    h: u32,
    uv_w: usize,
) {
    for py in 0..h {
        let uv_row = ((py / 2) as usize) * uv_w;
        let y_row = (py as usize) * (w as usize);
        let dst_row = unsafe { dst.add(((y0 + py) * dst_stride_px + x0) as usize) };
        let mut px = 0usize;
        let w_usize = w as usize;
        while px + 2 <= w_usize {
            let uv_idx = uv_row + (px >> 1);
            let uv = u_plane[uv_idx] as i32 - 128;
            let vv = v_plane[uv_idx] as i32 - 128;
            let p0 = bt601_pixel(y_plane[y_row + px] as i32, uv, vv);
            let p1 = bt601_pixel(y_plane[y_row + px + 1] as i32, uv, vv);
            let packed = ((p1 as u64) << 32) | (p0 as u64);
            unsafe {
                core::ptr::write_unaligned(dst_row.add(px) as *mut u64, packed);
            }
            px += 2;
        }
        if px < w_usize {
            let yv = y_plane[y_row + px] as i32;
            let uv = u_plane[uv_row + (px >> 1)] as i32 - 128;
            let vv = v_plane[uv_row + (px >> 1)] as i32 - 128;
            unsafe {
                core::ptr::write(dst_row.add(px), bt601_pixel(yv, uv, vv));
            }
        }
    }
}

#[inline(always)]
fn bt601_pixel(yv: i32, uv: i32, vv: i32) -> u32 {
    let c = yv - 16;
    let r = ((298 * c + 409 * vv + 128) >> 8).clamp(0, 255) as u32;
    let g = ((298 * c - 100 * uv - 208 * vv + 128) >> 8).clamp(0, 255) as u32;
    let b = ((298 * c + 516 * uv + 128) >> 8).clamp(0, 255) as u32;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}
