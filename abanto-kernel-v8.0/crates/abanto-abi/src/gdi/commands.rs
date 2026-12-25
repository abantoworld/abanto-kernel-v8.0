//! ABANTO-KERNEL v8.1 GDI v1.0 Command Payloads & Unified C-ABI Request Envelope
//!
//! Strictly fixed-width `#[repr(C)]` descriptors. Zero Rust trait objects and zero raw
//! pointers inside any ABI structure; sideband byte payloads travel via validated syscall slices.

use crate::gdi::types::{
    BufferHandle, FenceHandle, GdiCapabilities, GdiRect, GdiStatus, GdiVersion, GDI_ABI_MAJOR,
    GDI_ABI_MINOR, GDI_MAGIC,
};
use core::mem::size_of;

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum GdiOp {
    QueryVersion = 1,
    QueryCapabilities = 2,
    CreateBuffer = 3,
    ImportBuffer = 4,
    DestroyBuffer = 5,
    SubmitCommands = 6,
    Present = 7,
    SetCursor = 8,
    WaitFence = 9,
    SubscribeEvents = 10,
}

impl GdiOp {
    #[inline]
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            1 => Some(Self::QueryVersion),
            2 => Some(Self::QueryCapabilities),
            3 => Some(Self::CreateBuffer),
            4 => Some(Self::ImportBuffer),
            5 => Some(Self::DestroyBuffer),
            6 => Some(Self::SubmitCommands),
            7 => Some(Self::Present),
            8 => Some(Self::SetCursor),
            9 => Some(Self::WaitFence),
            10 => Some(Self::SubscribeEvents),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiVersionResp {
    pub struct_size: u32,
    pub version: GdiVersion,
}

impl GdiVersionResp {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const V1_0: Self = Self {
        struct_size: Self::SIZE,
        version: GdiVersion::V1_0,
    };
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiCapabilitiesResp {
    pub struct_size: u32,
    pub flags: GdiCapabilities,
    pub max_width: u32,
    pub max_height: u32,
    pub vendor_id: u16,
    pub device_id: u16,
    pub revision_id: u8,
    pub backend_kind: u8,
    pub _pad: u16,
    pub driver_name: [u8; 32],
}

impl GdiCapabilitiesResp {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        flags: GdiCapabilities::NONE,
        max_width: 0,
        max_height: 0,
        vendor_id: 0xFFFF,
        device_id: 0xFFFF,
        revision_id: 0,
        backend_kind: 0,
        _pad: 0,
        driver_name: [0; 32],
    };
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiCreateBufferReq {
    pub struct_size: u32,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: u32,
    pub format: u32,
    pub usage_flags: u32,
    pub out_handle: BufferHandle,
    pub out_byte_size: u64,
    pub out_phys_hint: u64,
}

impl GdiCreateBufferReq {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        width: 0,
        height: 0,
        stride_bytes: 0,
        format: 0,
        usage_flags: 0,
        out_handle: BufferHandle::INVALID,
        out_byte_size: 0,
        out_phys_hint: 0,
    };
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiImportBufferReq {
    pub struct_size: u32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: u32,
    pub _pad: u32,
    pub aima_phys_addr: u64,
    pub byte_size: u64,
    pub out_handle: BufferHandle,
}

impl GdiImportBufferReq {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        format: 0,
        width: 0,
        height: 0,
        stride_bytes: 0,
        _pad: 0,
        aima_phys_addr: 0,
        byte_size: 0,
        out_handle: BufferHandle::INVALID,
    };
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiDestroyBufferReq {
    pub struct_size: u32,
    pub _pad: u32,
    pub handle: BufferHandle,
}

impl GdiDestroyBufferReq {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        _pad: 0,
        handle: BufferHandle::INVALID,
    };
}

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum GdiBatchOp {
    Nop = 0,
    Clear = 1,
    FillRect = 2,
    BlitPixels = 3,
    FlushDirty = 4,
    Yuv420ToRgb32 = 5,
    DrawBorderRect = 6,
}

impl GdiBatchOp {
    #[inline]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Nop),
            1 => Some(Self::Clear),
            2 => Some(Self::FillRect),
            3 => Some(Self::BlitPixels),
            4 => Some(Self::FlushDirty),
            5 => Some(Self::Yuv420ToRgb32),
            6 => Some(Self::DrawBorderRect),
            _ => None,
        }
    }
}

/// Self-contained 52-byte command item serialized inside `submit_commands` batch buffer.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiBufferCommand {
    pub struct_size: u32,
    pub op: u32,
    pub target: BufferHandle,
    pub rect: GdiRect,
    pub primary_color: u32,
    pub secondary_color: u32,
    pub alpha: u8,
    pub flags: u8,
    pub _pad: u16,
    pub data_offset: u32,
    pub data_len: u32,
}

impl GdiBufferCommand {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        op: GdiBatchOp::Nop as u32,
        target: BufferHandle::INVALID,
        rect: GdiRect::ZERO,
        primary_color: 0,
        secondary_color: 0,
        alpha: 255,
        flags: 0,
        _pad: 0,
        data_offset: 0,
        data_len: 0,
    };
}

const _: () = assert!(size_of::<GdiBufferCommand>() == 52);

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiSubmitCommandsReq {
    pub struct_size: u32,
    pub command_count: u32,
    pub target: BufferHandle,
    pub batch_byte_len: u32,
    pub _pad: u32,
    pub out_fence: FenceHandle,
}

impl GdiSubmitCommandsReq {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        command_count: 0,
        target: BufferHandle::INVALID,
        batch_byte_len: 0,
        _pad: 0,
        out_fence: FenceHandle::INVALID,
    };
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiPresentReq {
    pub struct_size: u32,
    pub sync_flags: u32,
    pub buffer: BufferHandle,
    pub dirty_rect: GdiRect,
    pub out_fence: FenceHandle,
}

impl GdiPresentReq {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        sync_flags: 0,
        buffer: BufferHandle::INVALID,
        dirty_rect: GdiRect::ZERO,
        out_fence: FenceHandle::INVALID,
    };
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiSetCursorReq {
    pub struct_size: u32,
    pub visible: u8,
    pub update_bitmap: u8,
    pub _pad: [u8; 2],
    pub cursor_buffer: BufferHandle,
    pub hot_x: i32,
    pub hot_y: i32,
    pub pos_x: i32,
    pub pos_y: i32,
}

impl GdiSetCursorReq {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        visible: 0,
        update_bitmap: 0,
        _pad: [0; 2],
        cursor_buffer: BufferHandle::INVALID,
        hot_x: 0,
        hot_y: 0,
        pos_x: 0,
        pos_y: 0,
    };
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiWaitFenceReq {
    pub struct_size: u32,
    pub out_signaled: u32,
    pub fence: FenceHandle,
    pub timeout_ticks: u64,
}

impl GdiWaitFenceReq {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        out_signaled: 0,
        fence: FenceHandle::INVALID,
        timeout_ticks: 0,
    };
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GdiSubscribeEventsReq {
    pub struct_size: u32,
    pub event_mask: u32,
    pub max_events: u32,
    pub out_event_count: u32,
}

impl GdiSubscribeEventsReq {
    pub const SIZE: u32 = size_of::<Self>() as u32;
    pub const EMPTY: Self = Self {
        struct_size: Self::SIZE,
        event_mask: 0,
        max_events: 0,
        out_event_count: 0,
    };
}

/// Unified C-ABI request envelope passed across `SyscallNumber::GdiDispatch`.
/// Contains zero raw pointers; sideband data is transported separately via validated syscall slices.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct GdiRequest {
    pub magic: u32,
    pub struct_size: u32,
    pub version: GdiVersion,
    pub op: u32,
    pub status: i32,
    pub caller_domain_id: u32,
    pub data_len: u32,
    pub data_cap: u32,
    pub bytes_transferred: u32,
    pub version_resp: GdiVersionResp,
    pub caps_resp: GdiCapabilitiesResp,
    pub create_buf: GdiCreateBufferReq,
    pub import_buf: GdiImportBufferReq,
    pub destroy_buf: GdiDestroyBufferReq,
    pub submit_cmds: GdiSubmitCommandsReq,
    pub present: GdiPresentReq,
    pub set_cursor: GdiSetCursorReq,
    pub wait_fence: GdiWaitFenceReq,
    pub subscribe_events: GdiSubscribeEventsReq,
}

impl GdiRequest {
    pub const SIZE: u32 = size_of::<Self>() as u32;

    pub const EMPTY: Self = Self {
        magic: GDI_MAGIC,
        struct_size: Self::SIZE,
        version: GdiVersion {
            major: GDI_ABI_MAJOR,
            minor: GDI_ABI_MINOR,
        },
        op: 0,
        status: GdiStatus::Ok as i32,
        caller_domain_id: 0,
        data_len: 0,
        data_cap: 0,
        bytes_transferred: 0,
        version_resp: GdiVersionResp::V1_0,
        caps_resp: GdiCapabilitiesResp::EMPTY,
        create_buf: GdiCreateBufferReq::EMPTY,
        import_buf: GdiImportBufferReq::EMPTY,
        destroy_buf: GdiDestroyBufferReq::EMPTY,
        submit_cmds: GdiSubmitCommandsReq::EMPTY,
        present: GdiPresentReq::EMPTY,
        set_cursor: GdiSetCursorReq::EMPTY,
        wait_fence: GdiWaitFenceReq::EMPTY,
        subscribe_events: GdiSubscribeEventsReq::EMPTY,
    };

    #[inline]
    pub const fn new(op: GdiOp) -> Self {
        let mut req = Self::EMPTY;
        req.op = op as u32;
        req
    }
}
