//! QEMU VirtIO-GPU (`0x1AF4:0x1050`) Modern Split-Virtqueue Driver (`#![no_std]`, zero heap)
//!
//! Drives `controlq` (queue 0) and `cursorq` (queue 1) over PCIe BAR4/BAR0 MMIO capabilities
//! to execute real 2D commands (`RESOURCE_CREATE_2D`, `RESOURCE_ATTACH_BACKING`,
//! `SET_SCANOUT`, `TRANSFER_TO_HOST_2D`, `RESOURCE_FLUSH`, `UPDATE_CURSOR`, `MOVE_CURSOR`).

use crate::pcie::{PciProbeSummary, VirtioCapRegion};
use abanto_abi::gdi::{GdiRect, ADM_GPU_BAR4_VA, GDI_MAX_HEIGHT, GDI_MAX_WIDTH};
use abanto_abi::module_lifecycle::ADM_MMIO_VA;
use core::mem::size_of;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};

const QSIZE: usize = 16;

const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

const VIRTIO_GPU_FLAG_FENCE: u32 = 1 << 0;

// Control queue command IDs (VirtIO 1.1 Spec 5.7.6.7)
const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
const VIRTIO_GPU_CMD_UPDATE_CURSOR: u32 = 0x0300;
const VIRTIO_GPU_CMD_MOVE_CURSOR: u32 = 0x0301;

const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;

pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM: u32 = 3;

#[repr(C)]
#[derive(Copy, Clone)]
struct VringDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VringAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QSIZE],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VringUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VringUsed {
    flags: u16,
    idx: u16,
    ring: [VringUsedElem; QSIZE],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtioGpuCtrlHdr {
    kind: u32,
    flags: u32,
    fence_id: u64,
    ctx_id: u32,
    padding: u32,
}

impl VirtioGpuCtrlHdr {
    #[inline]
    const fn new(kind: u32, fence_id: u64) -> Self {
        Self {
            kind,
            flags: if fence_id != 0 { VIRTIO_GPU_FLAG_FENCE } else { 0 },
            fence_id,
            ctx_id: 0,
            padding: 0,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtioGpuRect {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CmdResourceCreate2d {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CmdResourceUnref {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CmdSetScanout {
    hdr: VirtioGpuCtrlHdr,
    r: VirtioGpuRect,
    scanout_id: u32,
    resource_id: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CmdTransferToHost2d {
    hdr: VirtioGpuCtrlHdr,
    r: VirtioGpuRect,
    offset: u64,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CmdResourceFlush {
    hdr: VirtioGpuCtrlHdr,
    r: VirtioGpuRect,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MemEntry {
    addr: u64,
    length: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CmdAttachBacking1 {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    nr_entries: u32,
    entry: MemEntry,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtioGpuCursorPos {
    scanout_id: u32,
    x: u32,
    y: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CmdUpdateCursor {
    hdr: VirtioGpuCtrlHdr,
    pos: VirtioGpuCursorPos,
    resource_id: u32,
    hot_x: u32,
    hot_y: u32,
    padding: u32,
}

#[derive(Copy, Clone)]
struct QueueHandle {
    desc_va: u64,
    avail_va: u64,
    used_va: u64,
    notify_va: u64,
    size: u16,
    avail_idx: u16,
    last_used_idx: u16,
}

impl QueueHandle {
    const EMPTY: Self = Self {
        desc_va: 0,
        avail_va: 0,
        used_va: 0,
        notify_va: 0,
        size: 0,
        avail_idx: 0,
        last_used_idx: 0,
    };
}

#[derive(Copy, Clone)]
pub struct VirtioGpuController {
    pub active: bool,
    pub common_va: u64,
    pub notify_base_va: u64,
    pub notify_mult: u32,
    pub dma_va: u64,
    pub dma_phys: u64,
    pub scanout_w: u32,
    pub scanout_h: u32,
    pub completed_fence: u64,
    pub cursor_res_id: u32,
    pub cursor_attached: bool,
    controlq: QueueHandle,
    cursorq: QueueHandle,
}

impl VirtioGpuController {
    pub const EMPTY: Self = Self {
        active: false,
        common_va: 0,
        notify_base_va: 0,
        notify_mult: 0,
        dma_va: 0,
        dma_phys: 0,
        scanout_w: 1280,
        scanout_h: 800,
        completed_fence: 0,
        cursor_res_id: 0x00FF_0001,
        cursor_attached: false,
        controlq: QueueHandle::EMPTY,
        cursorq: QueueHandle::EMPTY,
    };

    #[inline]
    fn bar_vaddr(region: VirtioCapRegion, mmio_va: u64, bar4_va: u64) -> Option<u64> {
        if !region.valid {
            return None;
        }
        let base = match region.bar {
            0 => mmio_va,
            4 => bar4_va,
            _ => return None,
        };
        if base == 0 || region.offset >= 0x8000 {
            return None;
        }
        Some(base + region.offset as u64)
    }

    pub fn init(
        &mut self,
        pci: &PciProbeSummary,
        mmio_va: u64,
        bar4_va: u64,
        dma_va: u64,
        dma_phys: u64,
        dma_bytes: u64,
        default_w: u32,
        default_h: u32,
    ) -> bool {
        *self = Self::EMPTY;
        if pci.vendor_id != 0x1AF4 || pci.device_id != 0x1050 || dma_va == 0 || dma_phys == 0 || dma_bytes < 0x10000 {
            return false;
        }
        let Some(common_va) = Self::bar_vaddr(
            pci.virtio_common,
            if mmio_va != 0 { mmio_va } else { ADM_MMIO_VA },
            if bar4_va != 0 { bar4_va } else { ADM_GPU_BAR4_VA },
        ) else {
            return false;
        };
        let Some(notify_base_va) = Self::bar_vaddr(
            pci.virtio_notify,
            if mmio_va != 0 { mmio_va } else { ADM_MMIO_VA },
            if bar4_va != 0 { bar4_va } else { ADM_GPU_BAR4_VA },
        ) else {
            return false;
        };

        self.common_va = common_va;
        self.notify_base_va = notify_base_va;
        self.notify_mult = pci.virtio_notify.notify_off_multiplier;
        self.dma_va = dma_va;
        self.dma_phys = dma_phys;
        self.scanout_w = default_w.clamp(320, GDI_MAX_WIDTH);
        self.scanout_h = default_h.clamp(200, GDI_MAX_HEIGHT);

        unsafe {
            // Zero first 64 KiB DMA region for virtqueues & command staging
            core::ptr::write_bytes(dma_va as *mut u8, 0, 0x10000);

            // 1. Reset VirtIO device
            write_volatile((common_va + 0x14) as *mut u8, 0);
            for _ in 0..1000 {
                if read_volatile((common_va + 0x14) as *const u8) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }

            // 2. Acknowledge + Driver status
            write_volatile(
                (common_va + 0x14) as *mut u8,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            );

            // 3. Negotiate VirtIO 1.0 VERSION_1 feature (word 1 bit 0 = feature bit 32)
            write_volatile((common_va + 0x00) as *mut u32, 1);
            let hi_feats = read_volatile((common_va + 0x04) as *const u32);
            write_volatile((common_va + 0x08) as *mut u32, 0);
            write_volatile((common_va + 0x0C) as *mut u32, 0);
            write_volatile((common_va + 0x08) as *mut u32, 1);
            write_volatile((common_va + 0x0C) as *mut u32, hi_feats & 1);

            write_volatile(
                (common_va + 0x14) as *mut u8,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK,
            );
            let status_after = read_volatile((common_va + 0x14) as *const u8);
            if (status_after & VIRTIO_STATUS_FEATURES_OK) == 0 {
                write_volatile((common_va + 0x14) as *mut u8, 0x80);
                return false;
            }

            // 4. Configure controlq (0) and cursorq (1)
            if !self.setup_queue(0, 0x0000, 0x0100, 0x1000) {
                return false;
            }
            let _ = self.setup_queue(1, 0x2000, 0x2100, 0x3000);

            // 5. Set DRIVER_OK
            write_volatile(
                (common_va + 0x14) as *mut u8,
                VIRTIO_STATUS_ACKNOWLEDGE
                    | VIRTIO_STATUS_DRIVER
                    | VIRTIO_STATUS_FEATURES_OK
                    | VIRTIO_STATUS_DRIVER_OK,
            );
        }

        self.active = true;
        true
    }

    unsafe fn setup_queue(
        &mut self,
        q_idx: u16,
        desc_off: u64,
        avail_off: u64,
        used_off: u64,
    ) -> bool {
        let common = self.common_va;
        unsafe {
            write_volatile((common + 0x16) as *mut u16, q_idx);
            let hw_size = read_volatile((common + 0x18) as *const u16);
            if hw_size == 0 {
                return false;
            }
            let use_size = hw_size.min(QSIZE as u16);
            write_volatile((common + 0x18) as *mut u16, use_size);

            write_volatile((common + 0x20) as *mut u64, self.dma_phys + desc_off);
            write_volatile((common + 0x28) as *mut u64, self.dma_phys + avail_off);
            write_volatile((common + 0x30) as *mut u64, self.dma_phys + used_off);
            write_volatile((common + 0x1C) as *mut u16, 1);

            let notify_off = read_volatile((common + 0x1E) as *const u16) as u64;
            let notify_va = self.notify_base_va + notify_off * (self.notify_mult as u64);

            let q = QueueHandle {
                desc_va: self.dma_va + desc_off,
                avail_va: self.dma_va + avail_off,
                used_va: self.dma_va + used_off,
                notify_va,
                size: use_size,
                avail_idx: 0,
                last_used_idx: 0,
            };
            if q_idx == 0 {
                self.controlq = q;
            } else {
                self.cursorq = q;
            }
        }
        true
    }

    fn submit_sync_pair(
        &mut self,
        use_cursorq: bool,
        req_off: u64,
        req_len: u32,
        resp_off: u64,
        resp_len: u32,
        fence_id: u64,
    ) -> bool {
        if !self.active {
            return false;
        }
        let q = if use_cursorq {
            &mut self.cursorq
        } else {
            &mut self.controlq
        };
        if q.desc_va == 0 || q.size < 2 {
            return false;
        }

        let pair_cap = (q.size as usize) / 2;
        if pair_cap == 0 {
            return false;
        }
        let head = ((q.avail_idx as usize) % pair_cap) * 2;
        let next = head + 1;

        unsafe {
            let d0 = &mut *((q.desc_va as *mut VringDesc).add(head));
            let d1 = &mut *((q.desc_va as *mut VringDesc).add(next));
            d0.addr = self.dma_phys + req_off;
            d0.len = req_len;
            d0.flags = VRING_DESC_F_NEXT;
            d0.next = next as u16;

            d1.addr = self.dma_phys + resp_off;
            d1.len = resp_len;
            d1.flags = VRING_DESC_F_WRITE;
            d1.next = 0;

            let avail = &mut *(q.avail_va as *mut VringAvail);
            let ring_slot = (q.avail_idx as usize) % (q.size as usize);
            write_volatile(&mut avail.ring[ring_slot], head as u16);
            fence(Ordering::SeqCst);
            q.avail_idx = q.avail_idx.wrapping_add(1);
            write_volatile(&mut avail.idx, q.avail_idx);
            fence(Ordering::SeqCst);

            let q_num: u16 = if use_cursorq { 1 } else { 0 };
            write_volatile(q.notify_va as *mut u16, q_num);

            let used = &*(q.used_va as *const VringUsed);
            for _ in 0..100_000 {
                fence(Ordering::Acquire);
                let cur_used = read_volatile(&used.idx);
                if cur_used != q.last_used_idx {
                    q.last_used_idx = cur_used;
                    if fence_id > self.completed_fence {
                        self.completed_fence = fence_id;
                    }
                    let hdr = read_volatile((self.dma_va + resp_off) as *const VirtioGpuCtrlHdr);
                    return hdr.kind == VIRTIO_GPU_RESP_OK_NODATA
                        || hdr.kind == VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
                }
                core::hint::spin_loop();
            }
        }
        false
    }

    #[inline]
    fn drain_cursorq_used(&mut self) {
        if self.cursorq.used_va == 0 {
            return;
        }
        unsafe {
            fence(Ordering::Acquire);
            let used = &*(self.cursorq.used_va as *const VringUsed);
            self.cursorq.last_used_idx = read_volatile(&used.idx);
        }
    }

    /// Posts a hardware cursor command directly to `cursorq` (queue 1) without
    /// blocking on a 250k spin loop or touching `controlq`.
    fn submit_cursor_nonblocking(
        &mut self,
        req_off: u64,
        req_len: u32,
        resp_off: u64,
        resp_len: u32,
    ) -> bool {
        if !self.active || self.cursorq.desc_va == 0 || self.cursorq.size < 2 {
            return false;
        }
        self.drain_cursorq_used();
        let q = &mut self.cursorq;
        let pair_cap = (q.size as usize) / 2;
        if pair_cap == 0 {
            return false;
        }
        // Ensure at least one descriptor pair slot is free without long stalls
        let mut in_flight = q.avail_idx.wrapping_sub(q.last_used_idx) as usize;
        if in_flight >= pair_cap {
            unsafe {
                let used = &*(q.used_va as *const VringUsed);
                for _ in 0..4_096 {
                    fence(Ordering::Acquire);
                    let cur_used = read_volatile(&used.idx);
                    if cur_used != q.last_used_idx {
                        q.last_used_idx = cur_used;
                        in_flight = q.avail_idx.wrapping_sub(q.last_used_idx) as usize;
                        if in_flight < pair_cap {
                            break;
                        }
                    }
                    core::hint::spin_loop();
                }
            }
            if in_flight >= pair_cap {
                return false;
            }
        }

        let head = ((q.avail_idx as usize) % pair_cap) * 2;
        let next = head + 1;
        unsafe {
            let d0 = &mut *((q.desc_va as *mut VringDesc).add(head));
            let d1 = &mut *((q.desc_va as *mut VringDesc).add(next));
            d0.addr = self.dma_phys + req_off;
            d0.len = req_len;
            d0.flags = VRING_DESC_F_NEXT;
            d0.next = next as u16;

            d1.addr = self.dma_phys + resp_off;
            d1.len = resp_len;
            d1.flags = VRING_DESC_F_WRITE;
            d1.next = 0;

            let avail = &mut *(q.avail_va as *mut VringAvail);
            let ring_slot = (q.avail_idx as usize) % (q.size as usize);
            write_volatile(&mut avail.ring[ring_slot], head as u16);
            fence(Ordering::SeqCst);
            q.avail_idx = q.avail_idx.wrapping_add(1);
            write_volatile(&mut avail.idx, q.avail_idx);
            fence(Ordering::SeqCst);
            write_volatile(q.notify_va as *mut u16, 1u16);
        }
        true
    }

    pub fn resource_create_2d(
        &mut self,
        resource_id: u32,
        format: u32,
        width: u32,
        height: u32,
        fence_id: u64,
    ) -> bool {
        if !self.active {
            return false;
        }
        let cmd = CmdResourceCreate2d {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, fence_id),
            resource_id,
            format,
            width,
            height,
        };
        unsafe {
            write_volatile((self.dma_va + 0x4000) as *mut CmdResourceCreate2d, cmd);
            write_volatile((self.dma_va + 0x5000) as *mut VirtioGpuCtrlHdr, VirtioGpuCtrlHdr::new(0, 0));
        }
        self.submit_sync_pair(
            false,
            0x4000,
            size_of::<CmdResourceCreate2d>() as u32,
            0x5000,
            size_of::<VirtioGpuCtrlHdr>() as u32,
            fence_id,
        )
    }

    pub fn resource_attach_backing(
        &mut self,
        resource_id: u32,
        phys_addr: u64,
        byte_len: u32,
        fence_id: u64,
    ) -> bool {
        if !self.active {
            return false;
        }
        let cmd = CmdAttachBacking1 {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, fence_id),
            resource_id,
            nr_entries: 1,
            entry: MemEntry {
                addr: phys_addr,
                length: byte_len,
                padding: 0,
            },
        };
        unsafe {
            write_volatile((self.dma_va + 0x4000) as *mut CmdAttachBacking1, cmd);
            write_volatile((self.dma_va + 0x5000) as *mut VirtioGpuCtrlHdr, VirtioGpuCtrlHdr::new(0, 0));
        }
        self.submit_sync_pair(
            false,
            0x4000,
            size_of::<CmdAttachBacking1>() as u32,
            0x5000,
            size_of::<VirtioGpuCtrlHdr>() as u32,
            fence_id,
        )
    }

    pub fn resource_unref(&mut self, resource_id: u32, fence_id: u64) -> bool {
        if !self.active {
            return false;
        }
        let cmd = CmdResourceUnref {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_UNREF, fence_id),
            resource_id,
            padding: 0,
        };
        unsafe {
            write_volatile((self.dma_va + 0x4000) as *mut CmdResourceUnref, cmd);
            write_volatile((self.dma_va + 0x5000) as *mut VirtioGpuCtrlHdr, VirtioGpuCtrlHdr::new(0, 0));
        }
        self.submit_sync_pair(
            false,
            0x4000,
            size_of::<CmdResourceUnref>() as u32,
            0x5000,
            size_of::<VirtioGpuCtrlHdr>() as u32,
            fence_id,
        )
    }

    pub fn set_scanout(
        &mut self,
        scanout_id: u32,
        resource_id: u32,
        width: u32,
        height: u32,
        fence_id: u64,
    ) -> bool {
        if !self.active {
            return false;
        }
        let cmd = CmdSetScanout {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_SET_SCANOUT, fence_id),
            r: VirtioGpuRect {
                x: 0,
                y: 0,
                width,
                height,
            },
            scanout_id,
            resource_id,
        };
        unsafe {
            write_volatile((self.dma_va + 0x4000) as *mut CmdSetScanout, cmd);
            write_volatile((self.dma_va + 0x5000) as *mut VirtioGpuCtrlHdr, VirtioGpuCtrlHdr::new(0, 0));
        }
        self.submit_sync_pair(
            false,
            0x4000,
            size_of::<CmdSetScanout>() as u32,
            0x5000,
            size_of::<VirtioGpuCtrlHdr>() as u32,
            fence_id,
        )
    }

    pub fn transfer_to_host_2d(
        &mut self,
        resource_id: u32,
        rect: GdiRect,
        offset_bytes: u64,
        fence_id: u64,
    ) -> bool {
        if !self.active {
            return false;
        }
        let cmd = CmdTransferToHost2d {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, fence_id),
            r: VirtioGpuRect {
                x: rect.x.max(0) as u32,
                y: rect.y.max(0) as u32,
                width: rect.width,
                height: rect.height,
            },
            offset: offset_bytes,
            resource_id,
            padding: 0,
        };
        unsafe {
            write_volatile((self.dma_va + 0x4000) as *mut CmdTransferToHost2d, cmd);
            write_volatile((self.dma_va + 0x5000) as *mut VirtioGpuCtrlHdr, VirtioGpuCtrlHdr::new(0, 0));
        }
        self.submit_sync_pair(
            false,
            0x4000,
            size_of::<CmdTransferToHost2d>() as u32,
            0x5000,
            size_of::<VirtioGpuCtrlHdr>() as u32,
            fence_id,
        )
    }

    pub fn resource_flush(&mut self, resource_id: u32, rect: GdiRect, fence_id: u64) -> bool {
        if !self.active {
            return false;
        }
        let cmd = CmdResourceFlush {
            hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_FLUSH, fence_id),
            r: VirtioGpuRect {
                x: rect.x.max(0) as u32,
                y: rect.y.max(0) as u32,
                width: rect.width,
                height: rect.height,
            },
            resource_id,
            padding: 0,
        };
        unsafe {
            write_volatile((self.dma_va + 0x4000) as *mut CmdResourceFlush, cmd);
            write_volatile((self.dma_va + 0x5000) as *mut VirtioGpuCtrlHdr, VirtioGpuCtrlHdr::new(0, 0));
        }
        self.submit_sync_pair(
            false,
            0x4000,
            size_of::<CmdResourceFlush>() as u32,
            0x5000,
            size_of::<VirtioGpuCtrlHdr>() as u32,
            fence_id,
        )
    }

    pub fn ensure_default_cursor_resource(&mut self) -> bool {
        if !self.active {
            return false;
        }
        if self.cursor_attached {
            return true;
        }
        // Populate 64x64 hardware pointer bitmap into DMA offset 0x8000 (first 12x16 arrow)
        const CURSOR: [[u8; 12]; 16] = [
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            [1, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0],
            [1, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0],
            [1, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0],
            [1, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0],
            [1, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0],
            [1, 2, 2, 2, 2, 2, 1, 1, 1, 1, 0, 0],
            [1, 2, 2, 1, 2, 2, 1, 0, 0, 0, 0, 0],
            [1, 2, 1, 0, 1, 2, 2, 1, 0, 0, 0, 0],
            [1, 1, 0, 0, 1, 2, 2, 1, 0, 0, 0, 0],
            [1, 0, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0],
            [0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ];
        let base = (self.dma_va + 0x8000) as *mut u32;
        unsafe {
            core::ptr::write_bytes(base as *mut u8, 0, 64 * 64 * 4);
            for (dy, row) in CURSOR.iter().enumerate() {
                for (dx, &px) in row.iter().enumerate() {
                    if px != 0 {
                        let color = if px == 1 { 0xFF0F_172Au32 } else { 0xFFFF_FFFFu32 };
                        write_volatile(base.add(dy * 64 + dx), color);
                    }
                }
            }
        }
        let ok1 = self.resource_create_2d(self.cursor_res_id, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, 64, 64, 1);
        let ok2 = self.resource_attach_backing(self.cursor_res_id, self.dma_phys + 0x8000, 64 * 64 * 4, 2);
        let ok3 = self.transfer_to_host_2d(
            self.cursor_res_id,
            GdiRect {
                x: 0,
                y: 0,
                width: 64,
                height: 64,
            },
            0,
            3,
        );
        self.cursor_attached = ok1 && ok2 && ok3;
        self.cursor_attached
    }

    pub fn update_cursor(
        &mut self,
        resource_id: u32,
        pos_x: i32,
        pos_y: i32,
        hot_x: i32,
        hot_y: i32,
        move_only: bool,
    ) -> bool {
        if !self.active || self.cursorq.desc_va == 0 {
            return false;
        }
        let use_res = if resource_id != 0 {
            resource_id
        } else {
            if !self.cursor_attached && !self.ensure_default_cursor_resource() {
                return false;
            }
            self.cursor_res_id
        };
        let cmd_kind = if move_only {
            VIRTIO_GPU_CMD_MOVE_CURSOR
        } else {
            VIRTIO_GPU_CMD_UPDATE_CURSOR
        };
        let cmd = CmdUpdateCursor {
            hdr: VirtioGpuCtrlHdr::new(cmd_kind, 0),
            pos: VirtioGpuCursorPos {
                scanout_id: 0,
                x: pos_x.max(0) as u32,
                y: pos_y.max(0) as u32,
                padding: 0,
            },
            resource_id: use_res,
            hot_x: hot_x.max(0) as u32,
            hot_y: hot_y.max(0) as u32,
            padding: 0,
        };
        unsafe {
            write_volatile((self.dma_va + 0x6000) as *mut CmdUpdateCursor, cmd);
            write_volatile((self.dma_va + 0x6100) as *mut VirtioGpuCtrlHdr, VirtioGpuCtrlHdr::new(0, 0));
        }
        self.submit_cursor_nonblocking(
            0x6000,
            size_of::<CmdUpdateCursor>() as u32,
            0x6100,
            size_of::<VirtioGpuCtrlHdr>() as u32,
        )
    }

    pub fn shutdown(&mut self) {
        if self.active && self.common_va != 0 {
            unsafe {
                write_volatile((self.common_va + 0x14) as *mut u8, 0);
            }
        }
        self.active = false;
    }
}
