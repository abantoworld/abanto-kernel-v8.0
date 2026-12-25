//! ABANTO-KERNEL v8.1 Graphics Driver Interface (GDI) v1.0 ABI Types
//!
//! Pure `#![no_std]`, zero heap, C-ABI fixed-width structs with generational handles
//! and zero raw pointers or trait objects across the ABI boundary.

use core::mem::size_of;

pub const GDI_ABI_MAJOR: u16 = 1;
pub const GDI_ABI_MINOR: u16 = 0;

/// Magic identifier `"GDI1"` in little-endian u32.
pub const GDI_MAGIC: u32 = 0x3149_4447;

/// Reserved module_id for the standalone hardware GPU driver (`asutra_gpu.adm`).
pub const ADM_ID_ASUTRA_GPU: u16 = 217;

/// Canonical Ring-3 virtual windows inside `asutra_gpu.adm` CR3 sandbox.
pub const ADM_GPU_BAR4_VA: u64 = 0x0000_0052_0000_0000;
pub const ADM_GDI_REQ_VA: u64 = 0x0000_0068_0000_0000;
pub const ADM_GDI_DATA_VA: u64 = 0x0000_006A_0000_0000;
pub const ADM_GPU_GOP_VA: u64 = 0x0000_0070_0000_0000;
pub const ADM_GPU_BACKING_BASE_VA: u64 = 0x0000_0100_0000_0000;
pub const ADM_GPU_BACKING_STRIDE: u64 = 0x0100_0000;

/// 32 KiB zero-copy staging window for GDI command batches, cursor sprites, and events.
pub const ADM_GDI_DATA_MAX: usize = 32 * 1024;

/// Hard upper bounds preventing integer overflow on dimension/allocation checks.
pub const GDI_MAX_WIDTH: u32 = 8192;
pub const GDI_MAX_HEIGHT: u32 = 4320;
pub const GDI_MAX_BPP_BYTES: u32 = 4;
pub const GDI_MAX_BUFFER_BYTES: u64 = 64 * 1024 * 1024;
pub const GDI_MAX_BATCH_COMMANDS: usize = 256;

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiVersion {
    pub major: u16,
    pub minor: u16,
}

impl GdiVersion {
    pub const V1_0: Self = Self {
        major: GDI_ABI_MAJOR,
        minor: GDI_ABI_MINOR,
    };

    #[inline]
    pub const fn is_compatible_with_v1(&self) -> bool {
        self.major == GDI_ABI_MAJOR
    }
}

const _: () = assert!(size_of::<GdiVersion>() == 4);

/// Explicit capability flags advertised by `asutra_gpu.adm` (or GOP fallback).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiCapabilities(pub u32);

impl GdiCapabilities {
    pub const NONE: Self = Self(0);
    pub const ZERO_COPY_IMPORT: Self = Self(1 << 0);
    pub const DIRECT_SCANOUT: Self = Self(1 << 1);
    pub const HARDWARE_CURSOR: Self = Self(1 << 2);
    pub const VIRTUAL_GPU: Self = Self(1 << 3);
    pub const GPU_COMPUTE: Self = Self(1 << 4);
    pub const VSYNC: Self = Self(1 << 5);
    pub const AVX2_BLIT: Self = Self(1 << 6);

    #[inline]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

/// Generational opaque buffer handle preventing use-after-destroy / domain-mismatch.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BufferHandle {
    pub id: u32,
    pub generation: u32,
}

impl BufferHandle {
    pub const INVALID: Self = Self {
        id: 0,
        generation: 0,
    };

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.id != 0 && self.generation != 0
    }
}

const _: () = assert!(size_of::<BufferHandle>() == 8);

/// Generational opaque fence handle for asynchronous GPU completion tracking.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct FenceHandle {
    pub id: u32,
    pub generation: u32,
}

impl FenceHandle {
    pub const INVALID: Self = Self {
        id: 0,
        generation: 0,
    };

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.id != 0 && self.generation != 0
    }
}

const _: () = assert!(size_of::<FenceHandle>() == 8);

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum GdiPixelFormat {
    Unknown = 0,
    Bgra8888 = 1,
    Argb8888 = 2,
    Rgbx8888 = 3,
    Yuv420p = 4,
}

impl GdiPixelFormat {
    #[inline]
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            1 => Some(Self::Bgra8888),
            2 => Some(Self::Argb8888),
            3 => Some(Self::Rgbx8888),
            4 => Some(Self::Yuv420p),
            _ => None,
        }
    }

    #[inline]
    pub const fn bytes_per_pixel(self) -> u32 {
        match self {
            Self::Bgra8888 | Self::Argb8888 | Self::Rgbx8888 => 4,
            Self::Yuv420p => 1,
            Self::Unknown => 0,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl GdiRect {
    pub const ZERO: Self = Self {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    };
}

const _: () = assert!(size_of::<GdiRect>() == 16);

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum GdiBackendKind {
    GopFallback = 0,
    VirtioGpu = 1,
    IntelProbe = 2,
    AmdProbe = 3,
    NvidiaProbe = 4,
}

#[repr(i32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum GdiStatus {
    Ok = 0,
    ErrInvalidVersion = -1,
    ErrInvalidStructSize = -2,
    ErrInvalidHandle = -3,
    ErrInvalidOwnership = -4,
    ErrOverflow = -5,
    ErrInvalidArg = -6,
    ErrUnknownCommand = -7,
    ErrNotSupported = -8,
    ErrBusy = -9,
    ErrNoMemory = -10,
    ErrDeviceLost = -11,
    ErrTimeout = -12,
}

pub const GDI_USAGE_SCANOUT: u32 = 1 << 0;
pub const GDI_USAGE_CURSOR: u32 = 1 << 1;
pub const GDI_USAGE_TRANSFER_SRC: u32 = 1 << 2;
pub const GDI_USAGE_RENDER_TARGET: u32 = 1 << 3;

pub const GDI_PRESENT_VSYNC: u32 = 1 << 0;
pub const GDI_PRESENT_IMMEDIATE: u32 = 1 << 1;
