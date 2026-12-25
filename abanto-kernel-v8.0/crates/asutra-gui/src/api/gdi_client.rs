//! Pure Handle-Based GDI v1.0 Client (`#![no_std]`, zero heap, zero direct hardware access)
//!
//! Routes all graphics buffer allocation, AIMA import, dirty-region command batching,
//! scanout presentation, hardware cursor updates, fence waits, and asynchronous driver
//! event subscriptions exclusively through `CapabilityKind::GdiDevice` (`sys_gdi_dispatch`).

use abanto_abi::gdi::{
    BufferHandle, FenceHandle, GdiBackendKind, GdiBatchOp, GdiBufferCommand, GdiCapabilities,
    GdiCapabilitiesResp, GdiEvent, GdiEventKind, GdiOp, GdiPixelFormat, GdiRect, GdiRequest,
    GdiStatus, GdiVersion, ADM_GDI_DATA_MAX, GDI_ABI_MAJOR, GDI_ABI_MINOR, GDI_EVENT_MASK_CAPS,
    GDI_EVENT_MASK_FENCE, GDI_EVENT_MASK_MODE, GDI_EVENT_MASK_REVOKED, GDI_USAGE_CURSOR,
    GDI_USAGE_RENDER_TARGET, GDI_USAGE_SCANOUT,
};
use abanto_abi::syscall::sys_gdi_dispatch;
use core::mem::size_of;

const MAX_CLIENT_BATCH_CMDS: usize = 128;

static mut GDI_SIDEBAND_BUF: [u8; ADM_GDI_DATA_MAX] = [0; ADM_GDI_DATA_MAX];

pub struct GdiClient {
    pub gdi_cap: Option<u64>,
    pub negotiated_version: GdiVersion,
    pub caps: GdiCapabilitiesResp,
    pub surface: BufferHandle,
    pub surface_w: u32,
    pub surface_h: u32,
    pub cursor_buf: BufferHandle,
    pub last_fence: FenceHandle,
    pub cursor_pos_x: i32,
    pub cursor_pos_y: i32,
    pub cursor_init_sent: bool,
    pub needs_caps_refresh: bool,
    pub needs_surface_recreate: bool,
    batch: [GdiBufferCommand; MAX_CLIENT_BATCH_CMDS],
    batch_len: usize,
}

impl GdiClient {
    pub const fn new(gdi_cap: Option<u64>) -> Self {
        Self {
            gdi_cap,
            negotiated_version: GdiVersion {
                major: GDI_ABI_MAJOR,
                minor: GDI_ABI_MINOR,
            },
            caps: GdiCapabilitiesResp::EMPTY,
            surface: BufferHandle::INVALID,
            surface_w: 0,
            surface_h: 0,
            cursor_buf: BufferHandle::INVALID,
            last_fence: FenceHandle::INVALID,
            cursor_pos_x: -1,
            cursor_pos_y: -1,
            cursor_init_sent: false,
            needs_caps_refresh: false,
            needs_surface_recreate: false,
            batch: [GdiBufferCommand::EMPTY; MAX_CLIENT_BATCH_CMDS],
            batch_len: 0,
        }
    }

    #[inline]
    pub fn is_available(&self) -> bool {
        self.gdi_cap.is_some()
    }

    #[inline]
    pub fn is_virtio_gpu(&self) -> bool {
        self.caps.backend_kind == GdiBackendKind::VirtioGpu as u8
            || self.caps.flags.contains(GdiCapabilities::VIRTUAL_GPU)
    }

    #[inline]
    pub fn has_hw_cursor(&self) -> bool {
        self.caps.flags.contains(GdiCapabilities::HARDWARE_CURSOR)
    }

    pub fn init_session(&mut self, width: u32, height: u32) -> bool {
        if self.gdi_cap.is_none() {
            return false;
        }
        let _ = self.query_version();
        let _ = self.query_capabilities();
        self.ensure_surface(width, height)
    }

    pub fn ensure_surface(&mut self, width: u32, height: u32) -> bool {
        if self.surface.is_valid()
            && self.surface_w == width
            && self.surface_h == height
            && !self.needs_surface_recreate
        {
            return true;
        }
        if self.surface.is_valid() {
            let old = self.surface;
            self.surface = BufferHandle::INVALID;
            let _ = self.destroy_buffer(old);
        }
        self.needs_surface_recreate = false;
        if let Ok(h) = self.create_buffer(
            width,
            height,
            GdiPixelFormat::Bgra8888,
            GDI_USAGE_SCANOUT | GDI_USAGE_RENDER_TARGET,
        ) {
            self.surface = h;
            self.surface_w = width;
            self.surface_h = height;
            if self.has_hw_cursor() && !self.cursor_buf.is_valid() {
                if let Ok(ch) = self.create_buffer(
                    64,
                    64,
                    GdiPixelFormat::Bgra8888,
                    GDI_USAGE_CURSOR,
                ) {
                    self.cursor_buf = ch;
                }
            }
            true
        } else {
            false
        }
    }

    pub fn query_version(&mut self) -> Result<GdiVersion, GdiStatus> {
        let Some(cap) = self.gdi_cap else {
            return Err(GdiStatus::ErrNotSupported);
        };
        let mut req = GdiRequest::new(GdiOp::QueryVersion);
        let mut empty = [0u8; 0];
        let rc = sys_gdi_dispatch(cap, &mut req, &mut empty);
        if rc < 0 || req.status != GdiStatus::Ok as i32 {
            return Err(GdiStatus::ErrInvalidVersion);
        }
        self.negotiated_version = req.version_resp.version;
        Ok(self.negotiated_version)
    }

    pub fn query_capabilities(&mut self) -> Result<GdiCapabilitiesResp, GdiStatus> {
        let Some(cap) = self.gdi_cap else {
            return Err(GdiStatus::ErrNotSupported);
        };
        let mut req = GdiRequest::new(GdiOp::QueryCapabilities);
        let mut empty = [0u8; 0];
        let rc = sys_gdi_dispatch(cap, &mut req, &mut empty);
        if rc < 0 || req.status != GdiStatus::Ok as i32 {
            return Err(GdiStatus::ErrDeviceLost);
        }
        self.caps = req.caps_resp;
        self.needs_caps_refresh = false;
        Ok(self.caps)
    }

    pub fn create_buffer(
        &mut self,
        width: u32,
        height: u32,
        format: GdiPixelFormat,
        usage_flags: u32,
    ) -> Result<BufferHandle, GdiStatus> {
        let Some(cap) = self.gdi_cap else {
            return Err(GdiStatus::ErrNotSupported);
        };
        let mut req = GdiRequest::new(GdiOp::CreateBuffer);
        req.create_buf.width = width;
        req.create_buf.height = height;
        req.create_buf.stride_bytes = width.saturating_mul(format.bytes_per_pixel().max(1));
        req.create_buf.format = format as u32;
        req.create_buf.usage_flags = usage_flags;
        let mut empty = [0u8; 0];
        let rc = sys_gdi_dispatch(cap, &mut req, &mut empty);
        if rc < 0 || req.status != GdiStatus::Ok as i32 || !req.create_buf.out_handle.is_valid() {
            return Err(GdiStatus::ErrNoMemory);
        }
        Ok(req.create_buf.out_handle)
    }

    #[allow(dead_code)]
    pub fn import_buffer(
        &mut self,
        aima_phys_addr: u64,
        byte_size: u64,
        width: u32,
        height: u32,
        stride_bytes: u32,
        format: GdiPixelFormat,
    ) -> Result<BufferHandle, GdiStatus> {
        let Some(cap) = self.gdi_cap else {
            return Err(GdiStatus::ErrNotSupported);
        };
        let mut req = GdiRequest::new(GdiOp::ImportBuffer);
        req.import_buf.aima_phys_addr = aima_phys_addr;
        req.import_buf.byte_size = byte_size;
        req.import_buf.width = width;
        req.import_buf.height = height;
        req.import_buf.stride_bytes = stride_bytes;
        req.import_buf.format = format as u32;
        let mut empty = [0u8; 0];
        let rc = sys_gdi_dispatch(cap, &mut req, &mut empty);
        if rc < 0 || req.status != GdiStatus::Ok as i32 || !req.import_buf.out_handle.is_valid() {
            return Err(GdiStatus::ErrInvalidArg);
        }
        Ok(req.import_buf.out_handle)
    }

    pub fn destroy_buffer(&mut self, handle: BufferHandle) -> Result<(), GdiStatus> {
        let Some(cap) = self.gdi_cap else {
            return Err(GdiStatus::ErrNotSupported);
        };
        if !handle.is_valid() {
            return Ok(());
        }
        let mut req = GdiRequest::new(GdiOp::DestroyBuffer);
        req.destroy_buf.handle = handle;
        let mut empty = [0u8; 0];
        let rc = sys_gdi_dispatch(cap, &mut req, &mut empty);
        if rc < 0 || req.status != GdiStatus::Ok as i32 {
            return Err(GdiStatus::ErrInvalidHandle);
        }
        Ok(())
    }

    #[inline]
    pub fn begin_batch(&mut self) {
        self.batch_len = 0;
    }

    #[inline]
    pub fn push_clear(&mut self, color: u32) {
        let mut cmd = GdiBufferCommand::EMPTY;
        cmd.op = GdiBatchOp::Clear as u32;
        cmd.target = self.surface;
        cmd.primary_color = color;
        cmd.rect = GdiRect {
            x: 0,
            y: 0,
            width: self.surface_w,
            height: self.surface_h,
        };
        self.push_cmd(cmd);
    }

    #[inline]
    pub fn push_fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32, alpha: u8) {
        if let Some(rect) = self.clamp_rect(x, y, w, h) {
            let mut cmd = GdiBufferCommand::EMPTY;
            cmd.op = GdiBatchOp::FillRect as u32;
            cmd.target = self.surface;
            cmd.rect = rect;
            cmd.primary_color = color;
            cmd.alpha = alpha;
            self.push_cmd(cmd);
        }
    }

    #[inline]
    pub fn push_border_rect(
        &mut self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        fill: u32,
        border: u32,
        alpha: u8,
    ) {
        if let Some(rect) = self.clamp_rect(x, y, w, h) {
            let mut cmd = GdiBufferCommand::EMPTY;
            cmd.op = GdiBatchOp::DrawBorderRect as u32;
            cmd.target = self.surface;
            cmd.rect = rect;
            cmd.primary_color = fill;
            cmd.secondary_color = border;
            cmd.alpha = alpha;
            self.push_cmd(cmd);
        }
    }

    fn clamp_rect(&self, x: i32, y: i32, w: i32, h: i32) -> Option<GdiRect> {
        if w <= 0 || h <= 0 || self.surface_w == 0 || self.surface_h == 0 {
            return None;
        }
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = x.saturating_add(w).min(self.surface_w as i32);
        let y1 = y.saturating_add(h).min(self.surface_h as i32);
        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        Some(GdiRect {
            x: x0,
            y: y0,
            width: (x1 - x0) as u32,
            height: (y1 - y0) as u32,
        })
    }

    #[inline]
    fn push_cmd(&mut self, cmd: GdiBufferCommand) {
        if self.batch_len < MAX_CLIENT_BATCH_CMDS {
            self.batch[self.batch_len] = cmd;
            self.batch_len += 1;
        }
    }

    pub fn submit_commands(&mut self) -> Result<FenceHandle, GdiStatus> {
        let Some(cap) = self.gdi_cap else {
            return Err(GdiStatus::ErrNotSupported);
        };
        if !self.surface.is_valid() || self.batch_len == 0 {
            return Ok(FenceHandle::INVALID);
        }
        let cmd_sz = size_of::<GdiBufferCommand>();
        let max_fit = ADM_GDI_DATA_MAX / cmd_sz;
        let count = self.batch_len.min(max_fit);
        let byte_len = count * cmd_sz;

        let buf = unsafe { &mut *core::ptr::addr_of_mut!(GDI_SIDEBAND_BUF) };
        for i in 0..count {
            let off = i * cmd_sz;
            let raw = unsafe {
                core::slice::from_raw_parts(
                    &self.batch[i] as *const GdiBufferCommand as *const u8,
                    cmd_sz,
                )
            };
            buf[off..off + cmd_sz].copy_from_slice(raw);
        }

        let mut req = GdiRequest::new(GdiOp::SubmitCommands);
        req.submit_cmds.target = self.surface;
        req.submit_cmds.command_count = count as u32;
        req.submit_cmds.batch_byte_len = byte_len as u32;
        req.data_len = byte_len as u32;

        let rc = sys_gdi_dispatch(cap, &mut req, &mut buf[..byte_len]);
        self.batch_len = 0;
        if rc < 0 || req.status != GdiStatus::Ok as i32 {
            if req.status == GdiStatus::ErrInvalidHandle as i32 {
                self.surface = BufferHandle::INVALID;
                self.needs_surface_recreate = true;
            }
            return Err(GdiStatus::ErrInvalidHandle);
        }
        self.last_fence = req.submit_cmds.out_fence;
        Ok(req.submit_cmds.out_fence)
    }

    pub fn present(&mut self, dirty: GdiRect, sync_flags: u32) -> Result<FenceHandle, GdiStatus> {
        let Some(cap) = self.gdi_cap else {
            return Err(GdiStatus::ErrNotSupported);
        };
        if !self.surface.is_valid() {
            return Err(GdiStatus::ErrInvalidHandle);
        }
        let mut req = GdiRequest::new(GdiOp::Present);
        req.present.buffer = self.surface;
        req.present.dirty_rect = dirty;
        req.present.sync_flags = sync_flags;
        let mut empty = [0u8; 0];
        let rc = sys_gdi_dispatch(cap, &mut req, &mut empty);
        if rc < 0 || req.status != GdiStatus::Ok as i32 {
            if req.status == GdiStatus::ErrInvalidHandle as i32 {
                self.surface = BufferHandle::INVALID;
                self.needs_surface_recreate = true;
            }
            return Err(GdiStatus::ErrDeviceLost);
        }
        self.last_fence = req.present.out_fence;
        Ok(req.present.out_fence)
    }

    pub fn set_cursor(&mut self, visible: bool, pos_x: i32, pos_y: i32) {
        let Some(cap) = self.gdi_cap else {
            return;
        };
        if self.cursor_init_sent && self.cursor_pos_x == pos_x && self.cursor_pos_y == pos_y {
            return;
        }
        let mut req = GdiRequest::new(GdiOp::SetCursor);
        req.set_cursor.visible = if visible { 1 } else { 0 };
        req.set_cursor.update_bitmap = if !self.cursor_init_sent { 1 } else { 0 };
        req.set_cursor.cursor_buffer = BufferHandle::INVALID;
        req.set_cursor.hot_x = 0;
        req.set_cursor.hot_y = 0;
        req.set_cursor.pos_x = pos_x;
        req.set_cursor.pos_y = pos_y;
        let mut empty = [0u8; 0];
        if sys_gdi_dispatch(cap, &mut req, &mut empty) >= 0 {
            self.cursor_init_sent = true;
            self.cursor_pos_x = pos_x;
            self.cursor_pos_y = pos_y;
        }
    }

    pub fn wait_fence(&mut self, fence: FenceHandle, timeout_ticks: u64) -> bool {
        if !fence.is_valid() {
            return true;
        }
        let Some(cap) = self.gdi_cap else {
            return false;
        };
        let mut req = GdiRequest::new(GdiOp::WaitFence);
        req.wait_fence.fence = fence;
        req.wait_fence.timeout_ticks = timeout_ticks;
        let mut empty = [0u8; 0];
        sys_gdi_dispatch(cap, &mut req, &mut empty) >= 0 && req.wait_fence.out_signaled != 0
    }

    pub fn subscribe_events(&mut self) {
        let Some(cap) = self.gdi_cap else {
            return;
        };
        let ev_sz = size_of::<GdiEvent>();
        let buf = unsafe { &mut *core::ptr::addr_of_mut!(GDI_SIDEBAND_BUF) };
        let max_evs = (buf.len() / ev_sz).min(16);
        let mut req = GdiRequest::new(GdiOp::SubscribeEvents);
        req.subscribe_events.event_mask = GDI_EVENT_MASK_FENCE
            | GDI_EVENT_MASK_MODE
            | GDI_EVENT_MASK_CAPS
            | GDI_EVENT_MASK_REVOKED;
        req.subscribe_events.max_events = max_evs as u32;
        let work_len = max_evs * ev_sz;

        if sys_gdi_dispatch(cap, &mut req, &mut buf[..work_len]) < 0 {
            return;
        }
        let cnt = (req.subscribe_events.out_event_count as usize).min(max_evs);
        for i in 0..cnt {
            let off = i * ev_sz;
            let ev = unsafe {
                core::ptr::read_unaligned(buf.as_ptr().add(off) as *const GdiEvent)
            };
            match GdiEventKind::from_u32(ev.kind) {
                Some(GdiEventKind::DeviceCapabilitiesChanged) | Some(GdiEventKind::ModeChanged) => {
                    self.needs_caps_refresh = true;
                }
                Some(GdiEventKind::BufferRevoked) | Some(GdiEventKind::DeviceLost) => {
                    self.surface = BufferHandle::INVALID;
                    self.needs_surface_recreate = true;
                    self.cursor_init_sent = false;
                }
                _ => {}
            }
        }
        if self.needs_caps_refresh {
            let _ = self.query_capabilities();
            self.cursor_init_sent = false;
        }
    }
}
