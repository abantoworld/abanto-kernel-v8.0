//! ABANTO-KERNEL v8.1 GDI v1.0 Asynchronous Events

use crate::gdi::types::FenceHandle;
use core::mem::size_of;

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum GdiEventKind {
    None = 0,
    FenceCompleted = 1,
    VsyncTick = 2,
    ModeChanged = 3,
    DeviceLost = 4,
    DeviceCapabilitiesChanged = 5,
    BufferRevoked = 6,
}

impl GdiEventKind {
    #[inline]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::FenceCompleted),
            2 => Some(Self::VsyncTick),
            3 => Some(Self::ModeChanged),
            4 => Some(Self::DeviceLost),
            5 => Some(Self::DeviceCapabilitiesChanged),
            6 => Some(Self::BufferRevoked),
            _ => None,
        }
    }
}

pub const GDI_EVENT_MASK_FENCE: u32 = 1 << 0;
pub const GDI_EVENT_MASK_VSYNC: u32 = 1 << 1;
pub const GDI_EVENT_MASK_MODE: u32 = 1 << 2;
pub const GDI_EVENT_MASK_ERROR: u32 = 1 << 3;
pub const GDI_EVENT_MASK_CAPS: u32 = 1 << 4;
pub const GDI_EVENT_MASK_REVOKED: u32 = 1 << 5;

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiEvent {
    pub struct_size: u32,
    pub kind: u32,
    pub seq: u64,
    pub fence: FenceHandle,
    pub param0: u64,
    pub param1: u64,
}

impl GdiEvent {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        kind: GdiEventKind::None as u32,
        seq: 0,
        fence: FenceHandle::INVALID,
        param0: 0,
        param1: 0,
    };

    #[inline]
    pub const fn make(kind: GdiEventKind, seq: u64, fence: FenceHandle, param0: u64, param1: u64) -> Self {
        Self {
            struct_size: Self::SIZE,
            kind: kind as u32,
            seq,
            fence,
            param0,
            param1,
        }
    }
}

const _: () = assert!(size_of::<GdiEvent>() == 40);
