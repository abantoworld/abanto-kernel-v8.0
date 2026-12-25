//! Strict `#![no_std]` GDI v1.0 Validation Helpers
//!
//! Validates struct sizes, ABI version, handle generation/validity, integer overflow on
//! framebuffer dimensions/strides/byte sizes, rectangle bounds, and known command opcodes.

use crate::gdi::commands::{
    GdiBatchOp, GdiBufferCommand, GdiCreateBufferReq, GdiDestroyBufferReq, GdiImportBufferReq,
    GdiOp, GdiPresentReq, GdiRequest, GdiSetCursorReq, GdiSubmitCommandsReq, GdiSubscribeEventsReq,
    GdiWaitFenceReq,
};
use crate::gdi::types::{
    BufferHandle, FenceHandle, GdiPixelFormat, GdiRect, GdiStatus, GdiVersion, GDI_ABI_MAJOR,
    GDI_MAGIC, GDI_MAX_BATCH_COMMANDS, GDI_MAX_BUFFER_BYTES, GDI_MAX_HEIGHT, GDI_MAX_WIDTH,
};

#[inline]
pub const fn validate_version(ver: GdiVersion) -> Result<(), GdiStatus> {
    if ver.major == GDI_ABI_MAJOR {
        Ok(())
    } else {
        Err(GdiStatus::ErrInvalidVersion)
    }
}

#[inline]
pub const fn validate_struct_size(reported: u32, expected: usize) -> Result<(), GdiStatus> {
    if (reported as usize) == expected {
        Ok(())
    } else {
        Err(GdiStatus::ErrInvalidStructSize)
    }
}

#[inline]
pub const fn validate_buffer_handle(
    req_handle: BufferHandle,
    expected_gen: u32,
) -> Result<(), GdiStatus> {
    if !req_handle.is_valid() || expected_gen == 0 {
        return Err(GdiStatus::ErrInvalidHandle);
    }
    if req_handle.generation != expected_gen {
        return Err(GdiStatus::ErrInvalidHandle);
    }
    Ok(())
}

#[inline]
pub const fn validate_fence_handle(
    req_handle: FenceHandle,
    expected_gen: u32,
) -> Result<(), GdiStatus> {
    if !req_handle.is_valid() || expected_gen == 0 {
        return Err(GdiStatus::ErrInvalidHandle);
    }
    if req_handle.generation != expected_gen {
        return Err(GdiStatus::ErrInvalidHandle);
    }
    Ok(())
}

#[inline]
pub fn checked_buffer_bytes(
    width: u32,
    height: u32,
    stride_bytes: u32,
    format: GdiPixelFormat,
) -> Result<(u32, u64), GdiStatus> {
    if width == 0 || height == 0 || width > GDI_MAX_WIDTH || height > GDI_MAX_HEIGHT {
        return Err(GdiStatus::ErrOverflow);
    }
    let bpp = format.bytes_per_pixel();
    if bpp == 0 {
        return Err(GdiStatus::ErrInvalidArg);
    }
    let min_stride = width.checked_mul(bpp).ok_or(GdiStatus::ErrOverflow)?;
    let effective_stride = if stride_bytes == 0 {
        min_stride
    } else if stride_bytes < min_stride {
        return Err(GdiStatus::ErrInvalidArg);
    } else {
        stride_bytes
    };
    let total_bytes = if format == GdiPixelFormat::Yuv420p {
        let y_bytes = (effective_stride as u64)
            .checked_mul(height as u64)
            .ok_or(GdiStatus::ErrOverflow)?;
        let uv_bytes = y_bytes / 2;
        y_bytes.checked_add(uv_bytes).ok_or(GdiStatus::ErrOverflow)?
    } else {
        (effective_stride as u64)
            .checked_mul(height as u64)
            .ok_or(GdiStatus::ErrOverflow)?
    };
    if total_bytes == 0 || total_bytes > GDI_MAX_BUFFER_BYTES {
        return Err(GdiStatus::ErrOverflow);
    }
    Ok((effective_stride, total_bytes))
}

#[inline]
pub fn validate_rect_bounds(rect: GdiRect, surf_w: u32, surf_h: u32) -> Result<(), GdiStatus> {
    if rect.width == 0 || rect.height == 0 {
        return Ok(());
    }
    if rect.x < 0 || rect.y < 0 {
        return Err(GdiStatus::ErrInvalidArg);
    }
    let x1 = (rect.x as u32)
        .checked_add(rect.width)
        .ok_or(GdiStatus::ErrOverflow)?;
    let y1 = (rect.y as u32)
        .checked_add(rect.height)
        .ok_or(GdiStatus::ErrOverflow)?;
    if x1 > surf_w || y1 > surf_h {
        return Err(GdiStatus::ErrInvalidArg);
    }
    Ok(())
}

/// Validates a full `GdiRequest` header + op-specific sub-struct size and overflow invariants.
pub fn validate_gdi_request(req: &GdiRequest) -> Result<GdiOp, GdiStatus> {
    if req.magic != GDI_MAGIC {
        return Err(GdiStatus::ErrInvalidArg);
    }
    validate_struct_size(req.struct_size, core::mem::size_of::<GdiRequest>())?;
    validate_version(req.version)?;
    let op = GdiOp::from_u32(req.op).ok_or(GdiStatus::ErrUnknownCommand)?;

    match op {
        GdiOp::QueryVersion | GdiOp::QueryCapabilities => {}
        GdiOp::CreateBuffer => {
            validate_struct_size(
                req.create_buf.struct_size,
                core::mem::size_of::<GdiCreateBufferReq>(),
            )?;
            let fmt = GdiPixelFormat::from_u32(req.create_buf.format)
                .ok_or(GdiStatus::ErrInvalidArg)?;
            let _ = checked_buffer_bytes(
                req.create_buf.width,
                req.create_buf.height,
                req.create_buf.stride_bytes,
                fmt,
            )?;
        }
        GdiOp::ImportBuffer => {
            validate_struct_size(
                req.import_buf.struct_size,
                core::mem::size_of::<GdiImportBufferReq>(),
            )?;
            let fmt = GdiPixelFormat::from_u32(req.import_buf.format)
                .ok_or(GdiStatus::ErrInvalidArg)?;
            let (_, needed) = checked_buffer_bytes(
                req.import_buf.width,
                req.import_buf.height,
                req.import_buf.stride_bytes,
                fmt,
            )?;
            if req.import_buf.aima_phys_addr == 0
                || (req.import_buf.aima_phys_addr & 0xFFF) != 0
                || req.import_buf.byte_size < needed
                || req.import_buf.byte_size > GDI_MAX_BUFFER_BYTES
            {
                return Err(GdiStatus::ErrInvalidArg);
            }
        }
        GdiOp::DestroyBuffer => {
            validate_struct_size(
                req.destroy_buf.struct_size,
                core::mem::size_of::<GdiDestroyBufferReq>(),
            )?;
            if !req.destroy_buf.handle.is_valid() {
                return Err(GdiStatus::ErrInvalidHandle);
            }
        }
        GdiOp::SubmitCommands => {
            validate_struct_size(
                req.submit_cmds.struct_size,
                core::mem::size_of::<GdiSubmitCommandsReq>(),
            )?;
            if !req.submit_cmds.target.is_valid() {
                return Err(GdiStatus::ErrInvalidHandle);
            }
            let cnt = req.submit_cmds.command_count as usize;
            if cnt > GDI_MAX_BATCH_COMMANDS {
                return Err(GdiStatus::ErrOverflow);
            }
            let needed = cnt
                .checked_mul(core::mem::size_of::<GdiBufferCommand>())
                .ok_or(GdiStatus::ErrOverflow)?;
            if (req.submit_cmds.batch_byte_len as usize) < needed
                || (req.data_len as usize) < (req.submit_cmds.batch_byte_len as usize)
            {
                return Err(GdiStatus::ErrInvalidArg);
            }
        }
        GdiOp::Present => {
            validate_struct_size(req.present.struct_size, core::mem::size_of::<GdiPresentReq>())?;
            if !req.present.buffer.is_valid() {
                return Err(GdiStatus::ErrInvalidHandle);
            }
        }
        GdiOp::SetCursor => {
            validate_struct_size(
                req.set_cursor.struct_size,
                core::mem::size_of::<GdiSetCursorReq>(),
            )?;
        }
        GdiOp::WaitFence => {
            validate_struct_size(
                req.wait_fence.struct_size,
                core::mem::size_of::<GdiWaitFenceReq>(),
            )?;
            if !req.wait_fence.fence.is_valid() {
                return Err(GdiStatus::ErrInvalidHandle);
            }
        }
        GdiOp::SubscribeEvents => {
            validate_struct_size(
                req.subscribe_events.struct_size,
                core::mem::size_of::<GdiSubscribeEventsReq>(),
            )?;
        }
    }

    Ok(op)
}

#[inline]
pub fn validate_batch_command(cmd: &GdiBufferCommand, batch_payload_len: usize) -> Result<GdiBatchOp, GdiStatus> {
    validate_struct_size(cmd.struct_size, core::mem::size_of::<GdiBufferCommand>())?;
    let op = GdiBatchOp::from_u32(cmd.op).ok_or(GdiStatus::ErrUnknownCommand)?;
    let end = (cmd.data_offset as usize)
        .checked_add(cmd.data_len as usize)
        .ok_or(GdiStatus::ErrOverflow)?;
    if end > batch_payload_len {
        return Err(GdiStatus::ErrInvalidArg);
    }
    Ok(op)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_gdi_checked_buffer_bytes_never_overflows() {
        let w: u32 = kani::any();
        let h: u32 = kani::any();
        let stride: u32 = kani::any();
        if let Ok((eff_stride, bytes)) = checked_buffer_bytes(w, h, stride, GdiPixelFormat::Bgra8888) {
            assert!(w >= 1 && w <= GDI_MAX_WIDTH);
            assert!(h >= 1 && h <= GDI_MAX_HEIGHT);
            assert!(eff_stride >= w * 4);
            assert!(bytes > 0 && bytes <= GDI_MAX_BUFFER_BYTES);
        }
    }

    #[kani::proof]
    fn proof_unknown_gdi_op_rejected() {
        let raw_op: u32 = kani::any();
        kani::assume(raw_op == 0 || raw_op > 10);
        let mut req = GdiRequest::EMPTY;
        req.op = raw_op;
        assert_eq!(validate_gdi_request(&req), Err(GdiStatus::ErrUnknownCommand));
    }
}
