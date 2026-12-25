//! Unified `asutra_gpu.adm` Device State & GDI v1.0 Dispatcher (`#![no_std]`, zero heap)
//!
//! Coordinates PCIe probing, VirtIO-GPU hardware acceleration (`0x1AF4:0x1050`),
//! verified Intel/AMD/NVIDIA probes, CPUID-gated AVX2/Scalar SIMD blitting, and
//! strict GDI v1.0 command execution in static `.bss`.

use crate::amd::probe_amd_gpu;
use crate::display::{
    blit_window_surface_clipped, clip_rect_with_src_offset, coalesce_bounding_box, DamageTracker,
    DisplayModeState, MAX_DAMAGE_RECTS,
};
use crate::intel::probe_intel_gpu;
use crate::nvidia::probe_nvidia_gpu;
use crate::pcie::{probe_pci_device, PciProbeSummary};
use crate::simd::{
    blend_argb_swar, blend_scanline_swar, blit_scanline_bytes, fill_scanline_swar,
    probe_simd_capabilities, yuv420p_to_rgb32, SimdCapabilities,
};
use crate::virtio::{
    VirtioGpuController, VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
};
use abanto_abi::gdi::{
    validate_batch_command, validate_gdi_request, validate_rect_bounds, BufferHandle, FenceHandle,
    GdiBackendKind, GdiBatchOp, GdiBufferCommand, GdiCapabilities, GdiCapabilitiesResp, GdiEvent,
    GdiEventKind, GdiOp, GdiPixelFormat, GdiRect, GdiRequest, GdiStatus, GdiVersionResp,
    ADM_GPU_BACKING_BASE_VA, ADM_GPU_BACKING_STRIDE, GDI_ABI_MAJOR, GDI_ABI_MINOR,
    GDI_EVENT_MASK_CAPS, GDI_EVENT_MASK_ERROR, GDI_EVENT_MASK_FENCE, GDI_EVENT_MASK_MODE,
    GDI_EVENT_MASK_REVOKED, GDI_EVENT_MASK_VSYNC, GDI_USAGE_SCANOUT,
};
use abanto_abi::module_lifecycle::{DriverContext, ADM_DMA_VA, ADM_MMIO_VA};
use core::mem::size_of;

const MAX_DRV_BUFFERS: usize = 64;
const MAX_DRV_FENCES: usize = 64;
const MAX_DRV_EVENTS: usize = 64;

#[derive(Copy, Clone)]
struct DriverBufferSlot {
    in_use: bool,
    id: u32,
    generation: u32,
    owner_domain_id: u32,
    width: u32,
    height: u32,
    stride_bytes: u32,
    format: GdiPixelFormat,
    usage_flags: u32,
    byte_size: u64,
    phys_addr: u64,
    mapped_va: u64,
    virtio_res_id: u32,
}

impl DriverBufferSlot {
    const EMPTY: Self = Self {
        in_use: false,
        id: 0,
        generation: 1,
        owner_domain_id: 0,
        width: 0,
        height: 0,
        stride_bytes: 0,
        format: GdiPixelFormat::Unknown,
        usage_flags: 0,
        byte_size: 0,
        phys_addr: 0,
        mapped_va: 0,
        virtio_res_id: 0,
    };
}

#[derive(Copy, Clone)]
struct DriverFenceSlot {
    in_use: bool,
    id: u32,
    generation: u32,
    owner_domain_id: u32,
    signaled: bool,
    hw_seq: u64,
}

impl DriverFenceSlot {
    const EMPTY: Self = Self {
        in_use: false,
        id: 0,
        generation: 1,
        owner_domain_id: 0,
        signaled: false,
        hw_seq: 0,
    };
}

pub struct GdiDeviceState {
    pub initialized: bool,
    pub backend: GdiBackendKind,
    pub pci: PciProbeSummary,
    pub simd: SimdCapabilities,
    pub caps: GdiCapabilities,
    pub display: DisplayModeState,
    pub damage: DamageTracker,
    pub virtio: VirtioGpuController,
    buffers: [DriverBufferSlot; MAX_DRV_BUFFERS],
    fences: [DriverFenceSlot; MAX_DRV_FENCES],
    events: [GdiEvent; MAX_DRV_EVENTS],
    ev_head: usize,
    ev_tail: usize,
    ev_count: usize,
    ev_seq: u64,
    next_hw_fence: u64,
    active_scanout_res: u32,
}

impl GdiDeviceState {
    pub const EMPTY: Self = Self {
        initialized: false,
        backend: GdiBackendKind::GopFallback,
        pci: PciProbeSummary::EMPTY,
        simd: SimdCapabilities::NONE,
        caps: GdiCapabilities::NONE,
        display: DisplayModeState::EMPTY,
        damage: DamageTracker::EMPTY,
        virtio: VirtioGpuController::EMPTY,
        buffers: [DriverBufferSlot::EMPTY; MAX_DRV_BUFFERS],
        fences: [DriverFenceSlot::EMPTY; MAX_DRV_FENCES],
        events: [GdiEvent::EMPTY; MAX_DRV_EVENTS],
        ev_head: 0,
        ev_tail: 0,
        ev_count: 0,
        ev_seq: 1,
        next_hw_fence: 1,
        active_scanout_res: 0,
    };

    pub fn init(&mut self, ctx: &DriverContext) {
        *self = Self::EMPTY;
        self.simd = probe_simd_capabilities();
        self.display.init(
            ctx.screen_width.max(320),
            ctx.screen_height.max(200),
            ctx.gop_fb_pitch,
            ctx.gop_fb_phys,
        );

        self.pci = probe_pci_device(ctx.pci_bus, ctx.pci_device, ctx.pci_function);
        let mmio_va = if ctx.mmio_cap.is_valid() {
            ctx.mmio_cap.base_vaddr
        } else {
            ADM_MMIO_VA
        };
        let dma_va = if ctx.dma_cap.is_valid() {
            ctx.dma_cap.base_vaddr
        } else {
            ADM_DMA_VA
        };

        let mut base_caps = GdiCapabilities::ZERO_COPY_IMPORT.0;
        if ctx.gop_fb_phys != 0 {
            base_caps |= GdiCapabilities::DIRECT_SCANOUT.0;
        }
        if self.simd.avx2_usable() {
            base_caps |= GdiCapabilities::AVX2_BLIT.0;
        }

        if self.pci.vendor_id == 0x1AF4
            && self.pci.device_id == 0x1050
            && self.virtio.init(
                &self.pci,
                mmio_va,
                abanto_abi::gdi::ADM_GPU_BAR4_VA,
                dma_va,
                ctx.dma_phys,
                ctx.dma_bytes,
                self.display.width,
                self.display.height,
            )
        {
            self.backend = GdiBackendKind::VirtioGpu;
            base_caps |= GdiCapabilities::VIRTUAL_GPU.0
                | GdiCapabilities::DIRECT_SCANOUT.0
                | GdiCapabilities::HARDWARE_CURSOR.0;
        } else {
            let intel = probe_intel_gpu(&self.pci, if ctx.mmio_phys != 0 { mmio_va } else { 0 });
            if intel.matched {
                self.backend = GdiBackendKind::IntelProbe;
                if intel.verified {
                    base_caps |= intel.caps.0;
                }
            } else {
                let amd = probe_amd_gpu(&self.pci, if ctx.mmio_phys != 0 { mmio_va } else { 0 });
                if amd.matched {
                    self.backend = GdiBackendKind::AmdProbe;
                    if amd.verified {
                        base_caps |= amd.caps.0;
                    }
                } else {
                    let nv = probe_nvidia_gpu(&self.pci, if ctx.mmio_phys != 0 { mmio_va } else { 0 });
                    if nv.matched {
                        self.backend = GdiBackendKind::NvidiaProbe;
                        if nv.verified {
                            base_caps |= nv.caps.0;
                        }
                    } else {
                        self.backend = GdiBackendKind::GopFallback;
                    }
                }
            }
        }

        self.caps = GdiCapabilities(base_caps);
        self.push_event(GdiEventKind::DeviceCapabilitiesChanged, 0, FenceHandle::INVALID, self.caps.0 as u64, 0);
        self.initialized = true;
    }

    pub fn shutdown(&mut self) {
        self.virtio.shutdown();
        self.initialized = false;
    }

    #[inline]
    fn push_event(&mut self, kind: GdiEventKind, resource_id: u64, fence: FenceHandle, v0: u64, _v1: u64) {
        if self.ev_count >= MAX_DRV_EVENTS {
            self.ev_head = (self.ev_head + 1) % MAX_DRV_EVENTS;
            self.ev_count -= 1;
        }
        let seq = self.ev_seq;
        self.ev_seq = self.ev_seq.wrapping_add(1).max(1);
        self.events[self.ev_tail] = GdiEvent::make(kind, seq, fence, resource_id, v0);
        self.ev_tail = (self.ev_tail + 1) % MAX_DRV_EVENTS;
        self.ev_count += 1;
    }

    #[inline]
    fn next_fence_seq(&mut self) -> u64 {
        let s = self.next_hw_fence;
        self.next_hw_fence = self.next_hw_fence.wrapping_add(1).max(1);
        s
    }

    fn slot_idx_for_buffer(&self, h: BufferHandle, dom_id: u32) -> Result<usize, GdiStatus> {
        if !h.is_valid() {
            return Err(GdiStatus::ErrInvalidHandle);
        }
        let idx = (h.id as usize).wrapping_sub(1);
        if idx >= MAX_DRV_BUFFERS {
            return Err(GdiStatus::ErrInvalidHandle);
        }
        let slot = &self.buffers[idx];
        if !slot.in_use || slot.generation != h.generation {
            return Err(GdiStatus::ErrInvalidHandle);
        }
        if slot.owner_domain_id != dom_id {
            return Err(GdiStatus::ErrInvalidOwnership);
        }
        Ok(idx)
    }

    pub fn dispatch(&mut self, req: &mut GdiRequest, data: &mut [u8]) -> i64 {
        let op = match validate_gdi_request(req) {
            Ok(op) => op,
            Err(status) => {
                req.status = status as i32;
                return (status as i32) as i64;
            }
        };

        let status = match op {
            GdiOp::QueryVersion => {
                req.version = GdiVersionResp::V1_0.version;
                req.version.major = GDI_ABI_MAJOR;
                req.version.minor = GDI_ABI_MINOR;
                req.version_resp = GdiVersionResp::V1_0;
                GdiStatus::Ok
            }
            GdiOp::QueryCapabilities => {
                req.caps_resp = GdiCapabilitiesResp {
                    struct_size: GdiCapabilitiesResp::SIZE,
                    flags: self.caps,
                    max_width: self.display.width,
                    max_height: self.display.height,
                    vendor_id: self.pci.vendor_id,
                    device_id: self.pci.device_id,
                    revision_id: self.pci.revision_id,
                    backend_kind: self.backend as u8,
                    _pad: 0,
                    driver_name: [0; 32],
                };
                let label: &[u8] = match self.backend {
                    GdiBackendKind::VirtioGpu => b"asutra_gpu-virtio2d",
                    GdiBackendKind::IntelProbe => b"asutra_gpu-intel",
                    GdiBackendKind::AmdProbe => b"asutra_gpu-amd",
                    GdiBackendKind::NvidiaProbe => b"asutra_gpu-nvidia",
                    GdiBackendKind::GopFallback => b"asutra_gpu-gop-simd",
                };
                let n = label.len().min(32);
                req.caps_resp.driver_name[..n].copy_from_slice(&label[..n]);
                GdiStatus::Ok
            }
            GdiOp::CreateBuffer => self.handle_create_buffer(req),
            GdiOp::ImportBuffer => self.handle_import_buffer(req),
            GdiOp::DestroyBuffer => self.handle_destroy_buffer(req),
            GdiOp::SubmitCommands => self.handle_submit_commands(req, data),
            GdiOp::Present => self.handle_present(req),
            GdiOp::SetCursor => self.handle_set_cursor(req),
            GdiOp::WaitFence => self.handle_wait_fence(req),
            GdiOp::SubscribeEvents => self.handle_subscribe_events(req, data),
        };

        req.status = status as i32;
        if status == GdiStatus::Ok {
            0
        } else {
            (status as i32) as i64
        }
    }

    fn register_buffer_slot(
        &mut self,
        handle: BufferHandle,
        dom_id: u32,
        w: u32,
        h: u32,
        stride: u32,
        fmt: GdiPixelFormat,
        usage: u32,
        byte_size: u64,
        phys_addr: u64,
    ) -> Result<usize, GdiStatus> {
        let idx = (handle.id as usize).wrapping_sub(1);
        if idx >= MAX_DRV_BUFFERS || !handle.is_valid() {
            return Err(GdiStatus::ErrInvalidHandle);
        }
        let va = ADM_GPU_BACKING_BASE_VA + (idx as u64) * ADM_GPU_BACKING_STRIDE;
        let res_id = if self.virtio.active {
            let vfmt = match fmt {
                GdiPixelFormat::Bgra8888 => VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
                GdiPixelFormat::Argb8888 => VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM,
                _ => VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            };
            let rid = handle.id;
            let f1 = self.next_fence_seq();
            let _ = self.virtio.resource_create_2d(rid, vfmt, w, h, f1);
            if phys_addr != 0 && byte_len_fits_u32(byte_size) {
                let f2 = self.next_fence_seq();
                let _ = self
                    .virtio
                    .resource_attach_backing(rid, phys_addr, byte_size as u32, f2);
            }
            rid
        } else {
            0
        };
        self.buffers[idx] = DriverBufferSlot {
            in_use: true,
            id: handle.id,
            generation: handle.generation,
            owner_domain_id: dom_id,
            width: w,
            height: h,
            stride_bytes: stride,
            format: fmt,
            usage_flags: usage,
            byte_size,
            phys_addr,
            mapped_va: va,
            virtio_res_id: res_id,
        };
        Ok(idx)
    }

    fn handle_create_buffer(&mut self, req: &GdiRequest) -> GdiStatus {
        let Some(fmt) = GdiPixelFormat::from_u32(req.create_buf.format) else {
            return GdiStatus::ErrInvalidArg;
        };
        let handle = req.create_buf.out_handle;
        match self.register_buffer_slot(
            handle,
            req.caller_domain_id,
            req.create_buf.width,
            req.create_buf.height,
            req.create_buf.stride_bytes,
            fmt,
            req.create_buf.usage_flags,
            req.create_buf.out_byte_size,
            req.create_buf.out_phys_hint,
        ) {
            Ok(_) => GdiStatus::Ok,
            Err(e) => e,
        }
    }

    fn handle_import_buffer(&mut self, req: &GdiRequest) -> GdiStatus {
        let Some(fmt) = GdiPixelFormat::from_u32(req.import_buf.format) else {
            return GdiStatus::ErrInvalidArg;
        };
        let handle = req.import_buf.out_handle;
        match self.register_buffer_slot(
            handle,
            req.caller_domain_id,
            req.import_buf.width,
            req.import_buf.height,
            req.import_buf.stride_bytes,
            fmt,
            GDI_USAGE_SCANOUT,
            req.import_buf.byte_size,
            req.import_buf.aima_phys_addr,
        ) {
            Ok(_) => GdiStatus::Ok,
            Err(e) => e,
        }
    }

    fn handle_destroy_buffer(&mut self, req: &GdiRequest) -> GdiStatus {
        let idx = match self.slot_idx_for_buffer(req.destroy_buf.handle, req.caller_domain_id) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let res_id = self.buffers[idx].virtio_res_id;
        if self.virtio.active && res_id != 0 {
            let f = self.next_fence_seq();
            if self.active_scanout_res == res_id {
                let _ = self.virtio.set_scanout(0, 0, 0, 0, f);
                self.active_scanout_res = 0;
            }
            let f2 = self.next_fence_seq();
            let _ = self.virtio.resource_unref(res_id, f2);
        }
        let next_gen = self.buffers[idx].generation.wrapping_add(1).max(1);
        self.buffers[idx] = DriverBufferSlot::EMPTY;
        self.buffers[idx].generation = next_gen;
        GdiStatus::Ok
    }

    fn handle_submit_commands(&mut self, req: &mut GdiRequest, data: &[u8]) -> GdiStatus {
        let idx = match self.slot_idx_for_buffer(req.submit_cmds.target, req.caller_domain_id) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let buf = self.buffers[idx];
        let dst_base = buf.mapped_va as *mut u32;
        if dst_base.is_null() {
            return GdiStatus::ErrDeviceLost;
        }
        let stride_px = (buf.stride_bytes / 4).max(buf.width);
        let cmd_cnt = req.submit_cmds.command_count as usize;
        let cmd_stride = size_of::<GdiBufferCommand>();
        let table_bytes = cmd_cnt * cmd_stride;
        if data.len() < table_bytes {
            return GdiStatus::ErrInvalidArg;
        }
        let payload = &data[table_bytes..];

        for c in 0..cmd_cnt {
            let off = c * cmd_stride;
            let cmd = unsafe {
                core::ptr::read_unaligned(data.as_ptr().add(off) as *const GdiBufferCommand)
            };
            let op = match validate_batch_command(&cmd, payload.len()) {
                Ok(o) => o,
                Err(e) => return e,
            };
            if cmd.rect.width > (i32::MAX as u32) || cmd.rect.height > (i32::MAX as u32) {
                return GdiStatus::ErrOverflow;
            }
            let clipped = clip_rect_with_src_offset(
                cmd.rect.x,
                cmd.rect.y,
                cmd.rect.width as i32,
                cmd.rect.height as i32,
                buf.width as i32,
                buf.height as i32,
            );
            match op {
                GdiBatchOp::Nop => {}
                GdiBatchOp::FlushDirty => {
                    if let Some(c) = clipped {
                        self.damage.mark_dirty(GdiRect {
                            x: c.clip_x0,
                            y: c.clip_y0,
                            width: c.copy_w,
                            height: c.copy_h,
                        });
                    }
                }
                GdiBatchOp::Clear => {
                    let total = (stride_px as usize) * (buf.height as usize);
                    let col = cmd.primary_color;
                    unsafe {
                        fill_scanline_swar(dst_base, total, col);
                    }
                    self.damage.mark_full();
                }
                GdiBatchOp::FillRect => {
                    let Some(c) = clipped else {
                        continue;
                    };
                    let x0 = c.clip_x0 as u32;
                    let y0 = c.clip_y0 as u32;
                    let y1 = c.clip_y1 as u32;
                    let span_w = c.copy_w as usize;
                    let col = cmd.primary_color;
                    let alpha = cmd.alpha as u32;
                    if span_w > 0 {
                        unsafe {
                            for py in y0..y1 {
                                let row = (py * stride_px + x0) as usize;
                                blend_scanline_swar(dst_base.add(row), span_w, col, alpha);
                            }
                        }
                    }
                }
                GdiBatchOp::DrawBorderRect => {
                    let Some(c) = clipped else {
                        continue;
                    };
                    let x0 = c.clip_x0 as u32;
                    let y0 = c.clip_y0 as u32;
                    let y1 = c.clip_y1 as u32;
                    let fill = cmd.primary_color;
                    let border = cmd.secondary_color;
                    let alpha = cmd.alpha as u32;
                    let span_w = c.copy_w as usize;
                    let draw_top = c.src_y == 0;
                    let draw_bottom = c.src_y.saturating_add(c.copy_h) == cmd.rect.height;
                    let draw_left = c.src_x == 0;
                    let draw_right = c.src_x.saturating_add(c.copy_w) == cmd.rect.width;
                    if span_w > 0 {
                        unsafe {
                            for py in y0..y1 {
                                let row = (py * stride_px + x0) as usize;
                                if (draw_top && py == y0) || (draw_bottom && py + 1 == y1) {
                                    fill_scanline_swar(dst_base.add(row), span_w, border);
                                } else {
                                    let inner_start = if draw_left {
                                        core::ptr::write(dst_base.add(row), border);
                                        1usize
                                    } else {
                                        0usize
                                    };
                                    let inner_end = if draw_right && span_w > inner_start {
                                        core::ptr::write(dst_base.add(row + span_w - 1), border);
                                        span_w - 1
                                    } else {
                                        span_w
                                    };
                                    if inner_end > inner_start {
                                        blend_scanline_swar(
                                            dst_base.add(row + inner_start),
                                            inner_end - inner_start,
                                            fill,
                                            alpha,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                GdiBatchOp::BlitPixels => {
                    let d_off = cmd.data_offset as usize;
                    let d_len = cmd.data_len as usize;
                    let pixels = &payload[d_off..d_off + d_len];
                    let src_w = cmd.rect.width as i32;
                    let src_h = cmd.rect.height as i32;
                    let src_pitch_bytes = (cmd.rect.width as usize).saturating_mul(4);
                    let need_bytes = src_pitch_bytes.saturating_mul(cmd.rect.height as usize);
                    if src_pitch_bytes > 0 && pixels.len() >= need_bytes {
                        unsafe {
                            let _ = blit_window_surface_clipped(
                                dst_base as *mut u8,
                                buf.width as i32,
                                buf.height as i32,
                                (stride_px as usize) * 4,
                                pixels.as_ptr(),
                                src_w,
                                src_h,
                                src_pitch_bytes,
                                cmd.rect.x,
                                cmd.rect.y,
                                self.simd,
                            );
                        }
                    } else if let Some(c) = clipped {
                        // Partial payload fallback: preserve fixed win_w source pitch & (src_x, src_y) offset
                        let copy_bytes = (c.copy_w as usize) * 4;
                        let src_x_bytes = (c.src_x as usize) * 4;
                        for ry in 0..c.copy_h {
                            let dst_row = (((c.clip_y0 as u32) + ry) * stride_px + (c.clip_x0 as u32)) as usize;
                            let src_row_off = ((c.src_y + ry) as usize)
                                .saturating_mul(src_pitch_bytes)
                                .saturating_add(src_x_bytes);
                            if src_row_off < pixels.len() {
                                let avail = pixels.len() - src_row_off;
                                let n = copy_bytes.min(avail) & !3usize;
                                if n > 0 {
                                    unsafe {
                                        blit_scanline_bytes(
                                            dst_base.add(dst_row) as *mut u8,
                                            pixels.as_ptr().add(src_row_off),
                                            n,
                                            self.simd,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                GdiBatchOp::Yuv420ToRgb32 => {
                    let Some(c) = clipped else {
                        continue;
                    };
                    let d_off = cmd.data_offset as usize;
                    let d_len = cmd.data_len as usize;
                    let src = &payload[d_off..d_off + d_len];
                    unsafe {
                        yuv420p_to_rgb32(
                            src,
                            dst_base,
                            stride_px,
                            c.clip_x0 as u32,
                            c.clip_y0 as u32,
                            c.copy_w,
                            c.copy_h,
                            self.simd,
                        );
                    }
                }
            }
            if !matches!(op, GdiBatchOp::Nop | GdiBatchOp::Clear | GdiBatchOp::FlushDirty) {
                if let Some(c) = clipped {
                    self.damage.mark_dirty(GdiRect {
                        x: c.clip_x0,
                        y: c.clip_y0,
                        width: c.copy_w,
                        height: c.copy_h,
                    });
                }
            }
        }

        let seq = self.next_fence_seq();
        self.record_fence(req.submit_cmds.out_fence, req.caller_domain_id, true, seq);
        GdiStatus::Ok
    }

    fn handle_present(&mut self, req: &mut GdiRequest) -> GdiStatus {
        let idx = match self.slot_idx_for_buffer(req.present.buffer, req.caller_domain_id) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let buf = self.buffers[idx];
        let req_dirty = req.present.dirty_rect;
        if req_dirty.width == 0 || req_dirty.height == 0 {
            if !self.damage.is_dirty() {
                self.damage.mark_full();
            }
        } else {
            if let Err(e) = validate_rect_bounds(req_dirty, buf.width, buf.height) {
                return e;
            }
            self.damage.mark_dirty(req_dirty);
        }

        let mut batch = [GdiRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }; MAX_DAMAGE_RECTS];
        let (batch_count, full_dirty) = self.damage.drain_into(&mut batch);
        let full_rect = GdiRect {
            x: 0,
            y: 0,
            width: buf.width,
            height: buf.height,
        };
        let flush_count = if full_dirty || batch_count == 0 {
            batch[0] = full_rect;
            1usize
        } else {
            batch_count
        };

        let seq = self.next_fence_seq();
        if self.virtio.active && buf.virtio_res_id != 0 {
            if self.active_scanout_res != buf.virtio_res_id {
                let f0 = self.next_fence_seq();
                if self.virtio.set_scanout(0, buf.virtio_res_id, buf.width, buf.height, f0) {
                    self.active_scanout_res = buf.virtio_res_id;
                }
            }
            if let Some(dirty) = if full_dirty || batch_count == 0 {
                Some(full_rect)
            } else {
                coalesce_bounding_box(&batch, flush_count, buf.width, buf.height)
            } {
                if validate_rect_bounds(dirty, buf.width, buf.height).is_ok() {
                    let x0 = dirty.x.max(0) as u32;
                    let y0 = dirty.y.max(0) as u32;
                    let byte_offset = (y0 as u64) * (buf.stride_bytes as u64) + (x0 as u64) * 4;
                    let _ = self
                        .virtio
                        .transfer_to_host_2d(buf.virtio_res_id, dirty, byte_offset, seq);
                    let _ = self.virtio.resource_flush(buf.virtio_res_id, dirty, seq);
                }
            }
        } else {
            if let Some(dirty) = if full_dirty || batch_count == 0 {
                Some(full_rect)
            } else {
                coalesce_bounding_box(&batch, flush_count, buf.width, buf.height)
            } {
                if validate_rect_bounds(dirty, buf.width, buf.height).is_ok() {
                    unsafe {
                        let _ = self.display.present_to_gop(
                            buf.mapped_va,
                            buf.width,
                            buf.height,
                            buf.stride_bytes,
                            dirty,
                            self.simd,
                        );
                    }
                }
            }
        }
        self.record_fence(req.present.out_fence, req.caller_domain_id, true, seq);
        GdiStatus::Ok
    }

    fn handle_set_cursor(&mut self, req: &GdiRequest) -> GdiStatus {
        self.display.cursor_visible = req.set_cursor.visible != 0;
        self.display.cursor_x = req.set_cursor.pos_x;
        self.display.cursor_y = req.set_cursor.pos_y;

        if self.virtio.active {
            let mut res_id = 0u32;
            if req.set_cursor.update_bitmap != 0 && req.set_cursor.cursor_buffer.is_valid() {
                if let Ok(idx) = self.slot_idx_for_buffer(req.set_cursor.cursor_buffer, req.caller_domain_id) {
                    res_id = self.buffers[idx].virtio_res_id;
                    if res_id != 0 {
                        let f = self.next_fence_seq();
                        let _ = self.virtio.transfer_to_host_2d(
                            res_id,
                            GdiRect {
                                x: 0,
                                y: 0,
                                width: self.buffers[idx].width.min(64),
                                height: self.buffers[idx].height.min(64),
                            },
                            0,
                            f,
                        );
                    }
                }
            }
            let _ = self.virtio.update_cursor(
                res_id,
                req.set_cursor.pos_x,
                req.set_cursor.pos_y,
                req.set_cursor.hot_x,
                req.set_cursor.hot_y,
                req.set_cursor.update_bitmap == 0,
            );
        } else {
            unsafe {
                if req.set_cursor.visible != 0 {
                    let _ = self.display.draw_cursor_fast_gop(
                        req.set_cursor.pos_x,
                        req.set_cursor.pos_y,
                        0xFFFF_FFFF,
                        0xFF10_1828,
                        self.display.cursor_shape,
                    );
                } else {
                    self.display.restore_cursor_patch_gop();
                }
            }
        }
        GdiStatus::Ok
    }

    fn handle_wait_fence(&mut self, req: &mut GdiRequest) -> GdiStatus {
        let fh = req.wait_fence.fence;
        if !fh.is_valid() {
            return GdiStatus::ErrInvalidHandle;
        }
        let idx = (fh.id as usize).wrapping_sub(1);
        if idx >= MAX_DRV_FENCES {
            return GdiStatus::ErrInvalidHandle;
        }
        let slot = &self.fences[idx];
        if !slot.in_use || slot.generation != fh.generation {
            return GdiStatus::ErrInvalidHandle;
        }
        if slot.owner_domain_id != req.caller_domain_id {
            return GdiStatus::ErrInvalidOwnership;
        }
        req.wait_fence.out_signaled = if slot.signaled { 1 } else { 0 };
        GdiStatus::Ok
    }

    fn handle_subscribe_events(&mut self, req: &mut GdiRequest, data: &mut [u8]) -> GdiStatus {
        let ev_sz = size_of::<GdiEvent>();
        let max_by_buf = data.len() / ev_sz;
        let max_req = (req.subscribe_events.max_events as usize).min(max_by_buf);
        let mask = req.subscribe_events.event_mask;
        let mut written = 0usize;

        let cnt = self.ev_count;
        for _ in 0..cnt {
            if written >= max_req || self.ev_count == 0 {
                break;
            }
            let ev = self.events[self.ev_head];
            self.ev_head = (self.ev_head + 1) % MAX_DRV_EVENTS;
            self.ev_count -= 1;
            let bit = match GdiEventKind::from_u32(ev.kind) {
                Some(GdiEventKind::FenceCompleted) => GDI_EVENT_MASK_FENCE,
                Some(GdiEventKind::VsyncTick) => GDI_EVENT_MASK_VSYNC,
                Some(GdiEventKind::ModeChanged) => GDI_EVENT_MASK_MODE,
                Some(GdiEventKind::DeviceLost) => GDI_EVENT_MASK_ERROR,
                Some(GdiEventKind::DeviceCapabilitiesChanged) => GDI_EVENT_MASK_CAPS,
                Some(GdiEventKind::BufferRevoked) => GDI_EVENT_MASK_REVOKED,
                _ => 0xFFFF_FFFF,
            };
            if mask != 0 && (mask & bit) == 0 {
                continue;
            }
            let off = written * ev_sz;
            unsafe {
                let raw = core::slice::from_raw_parts(&ev as *const GdiEvent as *const u8, ev_sz);
                data[off..off + ev_sz].copy_from_slice(raw);
            }
            written += 1;
        }

        req.subscribe_events.out_event_count = written as u32;
        req.bytes_transferred = (written * ev_sz) as u32;
        GdiStatus::Ok
    }

    fn record_fence(&mut self, fence: FenceHandle, dom_id: u32, signaled: bool, hw_seq: u64) {
        if !fence.is_valid() {
            return;
        }
        let idx = (fence.id as usize).wrapping_sub(1);
        if idx < MAX_DRV_FENCES {
            self.fences[idx] = DriverFenceSlot {
                in_use: true,
                id: fence.id,
                generation: fence.generation,
                owner_domain_id: dom_id,
                signaled,
                hw_seq,
            };
            if signaled {
                self.push_event(GdiEventKind::FenceCompleted, fence.id as u64, fence, hw_seq, 0);
            }
        }
    }
}

#[inline]
const fn byte_len_fits_u32(val: u64) -> bool {
    val > 0 && val <= (u32::MAX as u64)
}

#[inline]
const fn blend_argb(bg: u32, fg: u32, alpha: u32) -> u32 {
    blend_argb_swar(bg, fg, alpha)
}
