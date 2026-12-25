//! Kernel-Authoritative GDI v1.0 Ownership, Bounds Validation & Fallback Engine
//!
//! Pure `#![no_std]`, zero heap allocations (`static mut` tables + physical frame arena).
//! Enforces generational handle ownership, physical AIMA bounds checks, integer overflow
//! validation, clean per-domain resource revocation on crash/exit, and early-boot GOP fallback
//! until `asutra_gpu.adm` is hot-loaded.

use crate::hw::gpu;
use crate::mm::frame::{alloc_contiguous_frames, free_frame, hhdm_offset, is_valid_ram_range};
use abanto_abi::gdi::{
    checked_buffer_bytes, validate_batch_command, validate_buffer_handle, validate_fence_handle,
    validate_gdi_request, validate_rect_bounds, BufferHandle, FenceHandle, GdiBackendKind,
    GdiBatchOp, GdiBufferCommand, GdiCapabilities, GdiEvent, GdiEventKind, GdiOp, GdiPixelFormat,
    GdiRequest, GdiStatus, GdiVersionResp, GDI_ABI_MAJOR, GDI_ABI_MINOR, GDI_EVENT_MASK_CAPS,
    GDI_EVENT_MASK_ERROR, GDI_EVENT_MASK_FENCE, GDI_EVENT_MASK_MODE, GDI_EVENT_MASK_REVOKED,
    GDI_EVENT_MASK_VSYNC,
};
use abanto_abi::PAGE_SIZE_4K;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

pub const MAX_GDI_BUFFERS: usize = 64;
pub const MAX_GDI_FENCES: usize = 64;
pub const MAX_GDI_EVENTS: usize = 64;

/// Canonical virtual aperture in `asutra_gpu.adm`'s CR3 for zero-copy buffer mapping (16 MiB stride per slot).
pub const ADM_GPU_BACKING_BASE_VA: u64 = 0x0000_0100_0000_0000;
pub const ADM_GPU_BACKING_STRIDE: u64 = 0x0100_0000; // 16 MiB per buffer slot

#[derive(Copy, Clone)]
pub struct KernelGdiBuffer {
    pub in_use: bool,
    pub id: u32,
    pub generation: u32,
    pub owner_domain_id: u64,
    pub imported_aima: bool,
    pub phys_addr: u64,
    pub page_count: usize,
    pub byte_size: u64,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: u32,
    pub format: GdiPixelFormat,
    pub usage_flags: u32,
    pub mapped_in_gpu_drv: bool,
}

impl KernelGdiBuffer {
    pub const EMPTY: Self = Self {
        in_use: false,
        id: 0,
        generation: 1,
        owner_domain_id: 0,
        imported_aima: false,
        phys_addr: 0,
        page_count: 0,
        byte_size: 0,
        width: 0,
        height: 0,
        stride_bytes: 0,
        format: GdiPixelFormat::Unknown,
        usage_flags: 0,
        mapped_in_gpu_drv: false,
    };
}

#[derive(Copy, Clone)]
pub struct KernelGdiFence {
    pub in_use: bool,
    pub id: u32,
    pub generation: u32,
    pub owner_domain_id: u64,
    pub signaled: bool,
    pub seq: u64,
}

impl KernelGdiFence {
    pub const EMPTY: Self = Self {
        in_use: false,
        id: 0,
        generation: 1,
        owner_domain_id: 0,
        signaled: false,
        seq: 0,
    };
}

static mut GDI_BUFFERS: [KernelGdiBuffer; MAX_GDI_BUFFERS] =
    [const { KernelGdiBuffer::EMPTY }; MAX_GDI_BUFFERS];
static mut GDI_FENCES: [KernelGdiFence; MAX_GDI_FENCES] =
    [const { KernelGdiFence::EMPTY }; MAX_GDI_FENCES];
static mut GDI_EVENTS: [GdiEvent; MAX_GDI_EVENTS] = [const { GdiEvent::EMPTY }; MAX_GDI_EVENTS];
static mut GDI_EVENT_HEAD: usize = 0;
static mut GDI_EVENT_TAIL: usize = 0;
static mut GDI_EVENT_COUNT: usize = 0;
static GDI_FENCE_SEQ: AtomicU64 = AtomicU64::new(1);
static GDI_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

#[inline]
fn push_event(kind: GdiEventKind, resource_id: u64, fence: FenceHandle, value0: u64, _value1: u64) {
    unsafe {
        let seq = GDI_EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let ev = GdiEvent::make(kind, seq, fence, resource_id, value0);
        if GDI_EVENT_COUNT >= MAX_GDI_EVENTS {
            GDI_EVENT_HEAD = (GDI_EVENT_HEAD + 1) % MAX_GDI_EVENTS;
            GDI_EVENT_COUNT -= 1;
        }
        GDI_EVENTS[GDI_EVENT_TAIL] = ev;
        GDI_EVENT_TAIL = (GDI_EVENT_TAIL + 1) % MAX_GDI_EVENTS;
        GDI_EVENT_COUNT += 1;
    }
}

#[inline]
pub fn on_gpu_driver_status_changed(active: bool) {
    push_event(
        GdiEventKind::DeviceCapabilitiesChanged,
        0,
        FenceHandle::INVALID,
        if active { 1 } else { 0 },
        0,
    );
}

#[inline]
pub fn clear_driver_mappings_flag() {
    unsafe {
        for buf in GDI_BUFFERS.iter_mut() {
            buf.mapped_in_gpu_drv = false;
        }
    }
}

pub fn get_buffer_snapshot(slot_idx: usize) -> Option<KernelGdiBuffer> {
    if slot_idx >= MAX_GDI_BUFFERS {
        return None;
    }
    unsafe {
        let b = GDI_BUFFERS[slot_idx];
        if b.in_use {
            Some(b)
        } else {
            None
        }
    }
}

pub fn mark_buffer_mapped_in_gpu_drv(slot_idx: usize, mapped: bool) {
    if slot_idx < MAX_GDI_BUFFERS {
        unsafe {
            GDI_BUFFERS[slot_idx].mapped_in_gpu_drv = mapped;
        }
    }
}

fn validate_owned_buffer(handle: BufferHandle, caller_dom_id: u64) -> Result<usize, GdiStatus> {
    if !handle.is_valid() {
        return Err(GdiStatus::ErrInvalidHandle);
    }
    let idx = (handle.id as usize).wrapping_sub(1);
    if idx >= MAX_GDI_BUFFERS {
        return Err(GdiStatus::ErrInvalidHandle);
    }
    unsafe {
        let entry = &GDI_BUFFERS[idx];
        if !entry.in_use {
            return Err(GdiStatus::ErrInvalidHandle);
        }
        validate_buffer_handle(handle, entry.generation)?;
        if entry.owner_domain_id != caller_dom_id {
            return Err(GdiStatus::ErrInvalidOwnership);
        }
    }
    Ok(idx)
}

fn validate_owned_fence(handle: FenceHandle, caller_dom_id: u64) -> Result<usize, GdiStatus> {
    if !handle.is_valid() {
        return Err(GdiStatus::ErrInvalidHandle);
    }
    let idx = (handle.id as usize).wrapping_sub(1);
    if idx >= MAX_GDI_FENCES {
        return Err(GdiStatus::ErrInvalidHandle);
    }
    unsafe {
        let entry = &GDI_FENCES[idx];
        if !entry.in_use {
            return Err(GdiStatus::ErrInvalidHandle);
        }
        validate_fence_handle(handle, entry.generation)?;
        if entry.owner_domain_id != caller_dom_id {
            return Err(GdiStatus::ErrInvalidOwnership);
        }
    }
    Ok(idx)
}

fn alloc_buffer_slot(
    caller_dom_id: u64,
    width: u32,
    height: u32,
    stride_bytes: u32,
    format: GdiPixelFormat,
    usage_flags: u32,
    byte_size: u64,
    phys_addr: u64,
    page_count: usize,
    imported_aima: bool,
) -> Result<BufferHandle, GdiStatus> {
    unsafe {
        for (idx, slot) in GDI_BUFFERS.iter_mut().enumerate() {
            if !slot.in_use {
                let gen = slot.generation.max(1);
                let id = (idx + 1) as u32;
                *slot = KernelGdiBuffer {
                    in_use: true,
                    id,
                    generation: gen,
                    owner_domain_id: caller_dom_id,
                    imported_aima,
                    phys_addr,
                    page_count,
                    byte_size,
                    width,
                    height,
                    stride_bytes,
                    format,
                    usage_flags,
                    mapped_in_gpu_drv: false,
                };
                return Ok(BufferHandle {
                    id,
                    generation: gen,
                });
            }
        }
    }
    Err(GdiStatus::ErrNoMemory)
}

fn free_buffer_slot(idx: usize) {
    if idx >= MAX_GDI_BUFFERS {
        return;
    }
    unsafe {
        let slot = &mut GDI_BUFFERS[idx];
        if !slot.in_use {
            return;
        }
        if !slot.imported_aima && slot.phys_addr != 0 && slot.page_count > 0 {
            for p in 0..slot.page_count {
                free_frame(slot.phys_addr + (p * PAGE_SIZE_4K) as u64);
            }
        }
        let next_gen = slot.generation.wrapping_add(1).max(1);
        *slot = KernelGdiBuffer::EMPTY;
        slot.generation = next_gen;
    }
}

fn alloc_fence_slot(caller_dom_id: u64, signaled: bool) -> FenceHandle {
    unsafe {
        // Reclaim oldest signaled fence if table is full
        let mut free_idx: Option<usize> = None;
        let mut oldest_seq = u64::MAX;
        let mut oldest_idx = 0usize;
        for (idx, f) in GDI_FENCES.iter().enumerate() {
            if !f.in_use {
                free_idx = Some(idx);
                break;
            }
            if f.signaled && f.seq < oldest_seq {
                oldest_seq = f.seq;
                oldest_idx = idx;
            }
        }
        let idx = free_idx.unwrap_or(oldest_idx);
        let slot = &mut GDI_FENCES[idx];
        if slot.in_use {
            slot.generation = slot.generation.wrapping_add(1).max(1);
        }
        let gen = slot.generation.max(1);
        let id = (idx + 1) as u32;
        let seq = GDI_FENCE_SEQ.fetch_add(1, Ordering::Relaxed);
        *slot = KernelGdiFence {
            in_use: true,
            id,
            generation: gen,
            owner_domain_id: caller_dom_id,
            signaled,
            seq,
        };
        FenceHandle { id, generation: gen }
    }
}

/// Authoritative kernel validation + resource provisioning BEFORE invoking `asutra_gpu.adm`
/// (or GOP fallback). Prevents domain spoofing, integer overflows, and physical RAM leaks.
pub fn pre_prepare_request(
    caller_dom_id: u64,
    req: &mut GdiRequest,
    data: &[u8],
) -> Result<(GdiOp, Option<usize>), GdiStatus> {
    let op = validate_gdi_request(req)?;
    req.caller_domain_id = caller_dom_id as u32;
    req.status = GdiStatus::Ok as i32;

    match op {
        GdiOp::QueryVersion | GdiOp::QueryCapabilities | GdiOp::SubscribeEvents => Ok((op, None)),
        GdiOp::CreateBuffer => {
            let fmt = GdiPixelFormat::from_u32(req.create_buf.format).ok_or(GdiStatus::ErrInvalidArg)?;
            let (stride, byte_size) = checked_buffer_bytes(
                req.create_buf.width,
                req.create_buf.height,
                req.create_buf.stride_bytes,
                fmt,
            )?;
            let pages = ((byte_size as usize) + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K;
            let phys = alloc_contiguous_frames(pages).ok_or(GdiStatus::ErrNoMemory)?;
            match alloc_buffer_slot(
                caller_dom_id,
                req.create_buf.width,
                req.create_buf.height,
                stride,
                fmt,
                req.create_buf.usage_flags,
                byte_size,
                phys,
                pages,
                false,
            ) {
                Ok(handle) => {
                    req.create_buf.stride_bytes = stride;
                    req.create_buf.out_handle = handle;
                    req.create_buf.out_byte_size = byte_size;
                    req.create_buf.out_phys_hint = phys;
                    Ok((op, Some((handle.id as usize) - 1)))
                }
                Err(e) => {
                    for p in 0..pages {
                        free_frame(phys + (p * PAGE_SIZE_4K) as u64);
                    }
                    Err(e)
                }
            }
        }
        GdiOp::ImportBuffer => {
            let fmt = GdiPixelFormat::from_u32(req.import_buf.format).ok_or(GdiStatus::ErrInvalidArg)?;
            let (stride, needed) = checked_buffer_bytes(
                req.import_buf.width,
                req.import_buf.height,
                req.import_buf.stride_bytes,
                fmt,
            )?;
            if req.import_buf.byte_size < needed
                || !is_valid_ram_range(req.import_buf.aima_phys_addr, req.import_buf.byte_size)
            {
                return Err(GdiStatus::ErrInvalidArg);
            }
            let pages = ((req.import_buf.byte_size as usize) + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K;
            let handle = alloc_buffer_slot(
                caller_dom_id,
                req.import_buf.width,
                req.import_buf.height,
                stride,
                fmt,
                0,
                req.import_buf.byte_size,
                req.import_buf.aima_phys_addr,
                pages,
                true,
            )?;
            req.import_buf.stride_bytes = stride;
            req.import_buf.out_handle = handle;
            Ok((op, Some((handle.id as usize) - 1)))
        }
        GdiOp::DestroyBuffer => {
            let idx = validate_owned_buffer(req.destroy_buf.handle, caller_dom_id)?;
            Ok((op, Some(idx)))
        }
        GdiOp::SubmitCommands => {
            let idx = validate_owned_buffer(req.submit_cmds.target, caller_dom_id)?;
            let (buf_w, buf_h) = unsafe { (GDI_BUFFERS[idx].width, GDI_BUFFERS[idx].height) };
            let cmd_cnt = req.submit_cmds.command_count as usize;
            let cmd_stride = size_of::<GdiBufferCommand>();
            let table_bytes = cmd_cnt * cmd_stride;
            if data.len() < table_bytes {
                return Err(GdiStatus::ErrInvalidArg);
            }
            let payload_len = data.len() - table_bytes;
            for c in 0..cmd_cnt {
                let off = c * cmd_stride;
                let cmd = unsafe {
                    core::ptr::read_unaligned(data.as_ptr().add(off) as *const GdiBufferCommand)
                };
                let _ = validate_batch_command(&cmd, payload_len)?;
                if cmd.target.is_valid() {
                    let _ = validate_owned_buffer(cmd.target, caller_dom_id)?;
                }
                validate_rect_bounds(cmd.rect, buf_w, buf_h)?;
            }
            let fence = alloc_fence_slot(caller_dom_id, false);
            req.submit_cmds.out_fence = fence;
            Ok((op, Some(idx)))
        }
        GdiOp::Present => {
            let idx = validate_owned_buffer(req.present.buffer, caller_dom_id)?;
            let (buf_w, buf_h) = unsafe { (GDI_BUFFERS[idx].width, GDI_BUFFERS[idx].height) };
            validate_rect_bounds(req.present.dirty_rect, buf_w, buf_h)?;
            let fence = alloc_fence_slot(caller_dom_id, false);
            req.present.out_fence = fence;
            Ok((op, Some(idx)))
        }
        GdiOp::SetCursor => {
            if req.set_cursor.update_bitmap != 0 && req.set_cursor.cursor_buffer.is_valid() {
                let idx = validate_owned_buffer(req.set_cursor.cursor_buffer, caller_dom_id)?;
                return Ok((op, Some(idx)));
            }
            Ok((op, None))
        }
        GdiOp::WaitFence => {
            let idx = validate_owned_fence(req.wait_fence.fence, caller_dom_id)?;
            unsafe {
                if GDI_FENCES[idx].signaled {
                    req.wait_fence.out_signaled = 1;
                }
            }
            Ok((op, None))
        }
    }
}

/// Cleans up or commits kernel bookkeeping after `asutra_gpu.adm` returns.
pub fn post_commit_driver_result(
    op: GdiOp,
    slot_hint: Option<usize>,
    req: &mut GdiRequest,
    out_data: &mut [u8],
    driver_ok: bool,
) {
    match op {
        GdiOp::CreateBuffer | GdiOp::ImportBuffer => {
            if !driver_ok || req.status != GdiStatus::Ok as i32 {
                if let Some(idx) = slot_hint {
                    free_buffer_slot(idx);
                }
                if op == GdiOp::CreateBuffer {
                    req.create_buf.out_handle = BufferHandle::INVALID;
                    req.create_buf.out_byte_size = 0;
                    req.create_buf.out_phys_hint = 0;
                } else {
                    req.import_buf.out_handle = BufferHandle::INVALID;
                }
            }
        }
        GdiOp::DestroyBuffer => {
            if let Some(idx) = slot_hint {
                free_buffer_slot(idx);
            }
        }
        GdiOp::SubmitCommands => {
            let fence = req.submit_cmds.out_fence;
            if driver_ok && req.status == GdiStatus::Ok as i32 {
                mark_fence_signaled(fence);
            }
        }
        GdiOp::Present => {
            let fence = req.present.out_fence;
            if driver_ok && req.status == GdiStatus::Ok as i32 {
                mark_fence_signaled(fence);
            }
        }
        GdiOp::WaitFence => {
            if driver_ok && req.status == GdiStatus::Ok as i32 {
                let idx = (req.wait_fence.fence.id as usize).wrapping_sub(1);
                if idx < MAX_GDI_FENCES {
                    unsafe {
                        if GDI_FENCES[idx].signaled {
                            req.wait_fence.out_signaled = 1;
                        }
                    }
                }
            }
        }
        GdiOp::SubscribeEvents => {
            // Merge any kernel-side revocation / hot-plug events if driver returned 0 events
            if req.subscribe_events.out_event_count == 0 {
                drain_events(req, out_data);
            }
        }
        GdiOp::QueryVersion | GdiOp::QueryCapabilities | GdiOp::SetCursor => {}
    }
}

fn mark_fence_signaled(fence: FenceHandle) {
    if !fence.is_valid() {
        return;
    }
    let idx = (fence.id as usize).wrapping_sub(1);
    if idx < MAX_GDI_FENCES {
        unsafe {
            let f = &mut GDI_FENCES[idx];
            if f.in_use && f.generation == fence.generation {
                f.signaled = true;
                push_event(
                    GdiEventKind::FenceCompleted,
                    fence.id as u64,
                    fence,
                    f.seq,
                    0,
                );
            }
        }
    }
}

fn drain_events(req: &mut GdiRequest, out_data: &mut [u8]) -> usize {
    let ev_sz = size_of::<GdiEvent>();
    let max_by_buf = out_data.len() / ev_sz;
    let max_req = (req.subscribe_events.max_events as usize).min(max_by_buf);
    let mask = req.subscribe_events.event_mask;
    let mut written = 0usize;

    unsafe {
        let count = GDI_EVENT_COUNT;
        for _ in 0..count {
            if written >= max_req || GDI_EVENT_COUNT == 0 {
                break;
            }
            let ev = GDI_EVENTS[GDI_EVENT_HEAD];
            let bit = match GdiEventKind::from_u32(ev.kind) {
                Some(GdiEventKind::FenceCompleted) => GDI_EVENT_MASK_FENCE,
                Some(GdiEventKind::VsyncTick) => GDI_EVENT_MASK_VSYNC,
                Some(GdiEventKind::ModeChanged) => GDI_EVENT_MASK_MODE,
                Some(GdiEventKind::DeviceLost) => GDI_EVENT_MASK_ERROR,
                Some(GdiEventKind::DeviceCapabilitiesChanged) => GDI_EVENT_MASK_CAPS,
                Some(GdiEventKind::BufferRevoked) => GDI_EVENT_MASK_REVOKED,
                _ => 0xFFFF_FFFF,
            };
            GDI_EVENT_HEAD = (GDI_EVENT_HEAD + 1) % MAX_GDI_EVENTS;
            GDI_EVENT_COUNT -= 1;
            if mask != 0 && (mask & bit) == 0 {
                continue;
            }
            let off = written * ev_sz;
            let raw = core::slice::from_raw_parts(&ev as *const GdiEvent as *const u8, ev_sz);
            out_data[off..off + ev_sz].copy_from_slice(raw);
            written += 1;
        }
    }
    req.subscribe_events.out_event_count = written as u32;
    req.bytes_transferred = (written * ev_sz) as u32;
    written
}

/// Kernel GOP fallback handler used before `asutra_gpu.adm` loads (or during hot-swap).
pub fn dispatch_gdi_fallback(
    op: GdiOp,
    slot_hint: Option<usize>,
    req: &mut GdiRequest,
    data: &mut [u8],
) -> i64 {
    match op {
        GdiOp::QueryVersion => {
            req.version_resp = GdiVersionResp::V1_0;
            req.version.major = GDI_ABI_MAJOR;
            req.version.minor = GDI_ABI_MINOR;
            req.status = GdiStatus::Ok as i32;
            0
        }
        GdiOp::QueryCapabilities => {
            let (w, h) = if let Some((_, gw, gh, _, _)) = gpu::gop_fb_info() {
                (gw, gh)
            } else {
                (1280, 800)
            };
            req.caps_resp.struct_size = abanto_abi::gdi::GdiCapabilitiesResp::SIZE;
            req.caps_resp.flags = GdiCapabilities(
                GdiCapabilities::DIRECT_SCANOUT.0 | GdiCapabilities::ZERO_COPY_IMPORT.0,
            );
            req.caps_resp.max_width = w;
            req.caps_resp.max_height = h;
            req.caps_resp.vendor_id = 0xAB70;
            req.caps_resp.device_id = 0x0001;
            req.caps_resp.revision_id = 1;
            req.caps_resp.backend_kind = GdiBackendKind::GopFallback as u8;
            let name = b"kernel-gop-fallback";
            let n = name.len().min(32);
            req.caps_resp.driver_name = [0; 32];
            req.caps_resp.driver_name[..n].copy_from_slice(&name[..n]);
            req.status = GdiStatus::Ok as i32;
            0
        }
        GdiOp::CreateBuffer | GdiOp::ImportBuffer => {
            req.status = GdiStatus::Ok as i32;
            0
        }
        GdiOp::DestroyBuffer => {
            if let Some(idx) = slot_hint {
                free_buffer_slot(idx);
            }
            req.status = GdiStatus::Ok as i32;
            0
        }
        GdiOp::SubmitCommands => {
            let Some(idx) = slot_hint else {
                req.status = GdiStatus::ErrInvalidHandle as i32;
                return GdiStatus::ErrInvalidHandle as i32 as i64;
            };
            let buf = unsafe { GDI_BUFFERS[idx] };
            let hhdm = hhdm_offset();
            let dst_base = (hhdm + buf.phys_addr) as *mut u32;
            let stride_px = (buf.stride_bytes / 4).max(buf.width);
            let cmd_cnt = req.submit_cmds.command_count as usize;
            let cmd_stride = size_of::<GdiBufferCommand>();
            let table_bytes = cmd_cnt * cmd_stride;
            let payload = &data[table_bytes..];

            for c in 0..cmd_cnt {
                let off = c * cmd_stride;
                let cmd = unsafe {
                    core::ptr::read_unaligned(data.as_ptr().add(off) as *const GdiBufferCommand)
                };
                match GdiBatchOp::from_u32(cmd.op) {
                    Some(GdiBatchOp::Nop) | Some(GdiBatchOp::FlushDirty) => {}
                    Some(GdiBatchOp::Clear) => {
                        let color = cmd.primary_color;
                        let total = (stride_px as usize) * (buf.height as usize);
                        unsafe {
                            for i in 0..total {
                                core::ptr::write(dst_base.add(i), color);
                            }
                        }
                    }
                    Some(GdiBatchOp::FillRect) => {
                        let x0 = cmd.rect.x.max(0) as u32;
                        let y0 = cmd.rect.y.max(0) as u32;
                        let x1 = x0.saturating_add(cmd.rect.width).min(buf.width);
                        let y1 = y0.saturating_add(cmd.rect.height).min(buf.height);
                        let color = cmd.primary_color;
                        let alpha = cmd.alpha as u32;
                        unsafe {
                            for py in y0..y1 {
                                let row = (py * stride_px) as usize;
                                for px in x0..x1 {
                                    let p = dst_base.add(row + px as usize);
                                    if alpha >= 255 {
                                        core::ptr::write(p, color);
                                    } else {
                                        let bg = core::ptr::read(p);
                                        core::ptr::write(p, blend_argb(bg, color, alpha));
                                    }
                                }
                            }
                        }
                    }
                    Some(GdiBatchOp::DrawBorderRect) => {
                        let x0 = cmd.rect.x.max(0) as u32;
                        let y0 = cmd.rect.y.max(0) as u32;
                        let x1 = x0.saturating_add(cmd.rect.width).min(buf.width);
                        let y1 = y0.saturating_add(cmd.rect.height).min(buf.height);
                        let fill = cmd.primary_color;
                        let border = cmd.secondary_color;
                        let alpha = cmd.alpha as u32;
                        unsafe {
                            for py in y0..y1 {
                                let row = (py * stride_px) as usize;
                                for px in x0..x1 {
                                    let is_edge = py == y0 || py + 1 == y1 || px == x0 || px + 1 == x1;
                                    let fg = if is_edge { border } else { fill };
                                    let p = dst_base.add(row + px as usize);
                                    if alpha >= 255 || is_edge {
                                        core::ptr::write(p, fg);
                                    } else {
                                        let bg = core::ptr::read(p);
                                        core::ptr::write(p, blend_argb(bg, fg, alpha));
                                    }
                                }
                            }
                        }
                    }
                    Some(GdiBatchOp::BlitPixels) => {
                        let d_off = cmd.data_offset as usize;
                        let d_len = cmd.data_len as usize;
                        if d_off.checked_add(d_len).map(|e| e <= payload.len()).unwrap_or(false) {
                            let pixels = &payload[d_off..d_off + d_len];
                            let x0 = cmd.rect.x.max(0) as u32;
                            let y0 = cmd.rect.y.max(0) as u32;
                            let w = cmd.rect.width.min(buf.width.saturating_sub(x0));
                            let h = cmd.rect.height.min(buf.height.saturating_sub(y0));
                            for ry in 0..h {
                                let dst_row = ((y0 + ry) * stride_px + x0) as usize;
                                for rx in 0..w {
                                    let src_byte = ((ry * w + rx) * 4) as usize;
                                    if src_byte + 4 <= pixels.len() {
                                        let px = u32::from_le_bytes([
                                            pixels[src_byte],
                                            pixels[src_byte + 1],
                                            pixels[src_byte + 2],
                                            pixels[src_byte + 3],
                                        ]);
                                        unsafe {
                                            core::ptr::write(dst_base.add(dst_row + rx as usize), px);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Some(GdiBatchOp::Yuv420ToRgb32) => {
                        let d_off = cmd.data_offset as usize;
                        let d_len = cmd.data_len as usize;
                        if d_off.checked_add(d_len).map(|e| e <= payload.len()).unwrap_or(false) {
                            let src = &payload[d_off..d_off + d_len];
                            let x0 = cmd.rect.x.max(0) as u32;
                            let y0 = cmd.rect.y.max(0) as u32;
                            let w = cmd.rect.width.min(buf.width.saturating_sub(x0));
                            let h = cmd.rect.height.min(buf.height.saturating_sub(y0));
                            yuv420p_to_rgb32_scalar(src, dst_base, stride_px, x0, y0, w, h);
                        }
                    }
                    None => {}
                }
            }
            mark_fence_signaled(req.submit_cmds.out_fence);
            req.status = GdiStatus::Ok as i32;
            0
        }
        GdiOp::Present => {
            if let Some(idx) = slot_hint {
                let buf = unsafe { GDI_BUFFERS[idx] };
                let hhdm = hhdm_offset();
                let src = (hhdm + buf.phys_addr) as *const u32;
                let stride_px = (buf.stride_bytes / 4).max(buf.width);
                unsafe {
                    gpu::gop_present_argb32(
                        src,
                        buf.width,
                        buf.height,
                        stride_px,
                        req.present.dirty_rect.x.max(0) as u32,
                        req.present.dirty_rect.y.max(0) as u32,
                        req.present.dirty_rect.width,
                        req.present.dirty_rect.height,
                    );
                }
            }
            mark_fence_signaled(req.present.out_fence);
            req.status = GdiStatus::Ok as i32;
            0
        }
        GdiOp::SetCursor => {
            if req.set_cursor.visible != 0 {
                gpu::gop_draw_cursor_fallback(req.set_cursor.pos_x, req.set_cursor.pos_y);
            }
            req.status = GdiStatus::Ok as i32;
            0
        }
        GdiOp::WaitFence => {
            req.wait_fence.out_signaled = 1;
            req.status = GdiStatus::Ok as i32;
            0
        }
        GdiOp::SubscribeEvents => {
            drain_events(req, data);
            req.status = GdiStatus::Ok as i32;
            0
        }
    }
}

#[inline]
fn blend_argb(bg: u32, fg: u32, alpha: u32) -> u32 {
    let inv = 255 - alpha;
    let r = ((((fg >> 16) & 0xFF) * alpha) + (((bg >> 16) & 0xFF) * inv)) >> 8;
    let g = ((((fg >> 8) & 0xFF) * alpha) + (((bg >> 8) & 0xFF) * inv)) >> 8;
    let b = (((fg & 0xFF) * alpha) + ((bg & 0xFF) * inv)) >> 8;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

fn yuv420p_to_rgb32_scalar(
    yuv: &[u8],
    dst: *mut u32,
    dst_stride_px: u32,
    x0: u32,
    y0: u32,
    w: u32,
    h: u32,
) {
    let y_plane_len = (w as usize) * (h as usize);
    let uv_w = ((w + 1) / 2) as usize;
    let uv_h = ((h + 1) / 2) as usize;
    let uv_plane_len = uv_w * uv_h;
    if yuv.len() < y_plane_len + 2 * uv_plane_len {
        return;
    }
    let y_plane = &yuv[..y_plane_len];
    let u_plane = &yuv[y_plane_len..y_plane_len + uv_plane_len];
    let v_plane = &yuv[y_plane_len + uv_plane_len..y_plane_len + 2 * uv_plane_len];

    for py in 0..h {
        let uv_y = (py / 2) as usize;
        for px in 0..w {
            let y_val = y_plane[(py * w + px) as usize] as i32;
            let uv_idx = uv_y * uv_w + ((px / 2) as usize);
            let u_val = u_plane[uv_idx] as i32 - 128;
            let v_val = v_plane[uv_idx] as i32 - 128;

            let c = y_val - 16;
            let r = ((298 * c + 409 * v_val + 128) >> 8).clamp(0, 255) as u32;
            let g = ((298 * c - 100 * u_val - 208 * v_val + 128) >> 8).clamp(0, 255) as u32;
            let b = ((298 * c + 516 * u_val + 128) >> 8).clamp(0, 255) as u32;
            unsafe {
                core::ptr::write(
                    dst.add(((y0 + py) * dst_stride_px + (x0 + px)) as usize),
                    0xFF00_0000 | (r << 16) | (g << 8) | b,
                );
            }
        }
    }
}

/// Revokes all GDI buffers and fences owned by `domain_id` when that domain exits,
/// restarts, or is quarantined by AI-Shield.
pub fn revoke_domain_gdi_resources(domain_id: u64) -> usize {
    let mut reclaimed = 0usize;
    unsafe {
        for idx in 0..MAX_GDI_BUFFERS {
            let b = GDI_BUFFERS[idx];
            if b.in_use && b.owner_domain_id == domain_id {
                let id = b.id;
                let gen = b.generation;
                free_buffer_slot(idx);
                push_event(
                    GdiEventKind::BufferRevoked,
                    ((gen as u64) << 32) | (id as u64),
                    FenceHandle::INVALID,
                    domain_id,
                    0,
                );
                reclaimed += 1;
            }
        }
        for f in GDI_FENCES.iter_mut() {
            if f.in_use && f.owner_domain_id == domain_id {
                let next_gen = f.generation.wrapping_add(1).max(1);
                *f = KernelGdiFence::EMPTY;
                f.generation = next_gen;
                reclaimed += 1;
            }
        }
    }
    if reclaimed > 0 {
        crate::kprintln!(
            "[GDI] Reclaimed {} GDI handles/buffers owned by terminated domain {}",
            reclaimed,
            domain_id
        );
    }
    reclaimed
}
