//! ABANTO-KERNEL v8.1 Versioned Graphics Driver Interface (GDI) v1.0 Contract

pub mod commands;
pub mod events;
pub mod types;
pub mod validation;

pub use commands::{
    GdiBatchOp, GdiBufferCommand, GdiCapabilitiesResp, GdiCreateBufferReq, GdiDestroyBufferReq,
    GdiImportBufferReq, GdiOp, GdiPresentReq, GdiRequest, GdiSetCursorReq, GdiSubmitCommandsReq,
    GdiSubscribeEventsReq, GdiVersionResp, GdiWaitFenceReq,
};
pub use events::{
    GdiEvent, GdiEventKind, GDI_EVENT_MASK_CAPS, GDI_EVENT_MASK_ERROR, GDI_EVENT_MASK_FENCE,
    GDI_EVENT_MASK_MODE, GDI_EVENT_MASK_REVOKED, GDI_EVENT_MASK_VSYNC,
};
pub use types::{
    BufferHandle, FenceHandle, GdiBackendKind, GdiCapabilities, GdiPixelFormat, GdiRect, GdiStatus,
    GdiVersion, ADM_GDI_DATA_MAX, ADM_GDI_DATA_VA, ADM_GDI_REQ_VA, ADM_GPU_BACKING_BASE_VA,
    ADM_GPU_BACKING_STRIDE, ADM_GPU_BAR4_VA, ADM_GPU_GOP_VA, ADM_ID_ASUTRA_GPU, GDI_ABI_MAJOR,
    GDI_ABI_MINOR, GDI_MAGIC, GDI_MAX_BATCH_COMMANDS, GDI_MAX_BPP_BYTES, GDI_MAX_BUFFER_BYTES,
    GDI_MAX_HEIGHT, GDI_MAX_WIDTH, GDI_PRESENT_IMMEDIATE, GDI_PRESENT_VSYNC, GDI_USAGE_CURSOR,
    GDI_USAGE_RENDER_TARGET, GDI_USAGE_SCANOUT, GDI_USAGE_TRANSFER_SRC,
};
pub use validation::{
    checked_buffer_bytes, validate_batch_command, validate_buffer_handle, validate_fence_handle,
    validate_gdi_request, validate_rect_bounds, validate_struct_size, validate_version,
};
