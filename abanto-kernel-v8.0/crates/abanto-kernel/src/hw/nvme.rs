//! Real NVMe Controller Driver (PCIe BAR0 MMIO + Admin/IO SQ+CQ + 4Kn/512B Read & Write)

use crate::hw::pcie::{enable_pci_bus_master_mmio, PciDeviceInfo};
use crate::mm::frame::{alloc_frame, hhdm_offset};
use core::sync::atomic::{fence, Ordering};

const NVME_REG_CAP: usize = 0x00;
const NVME_REG_VS: usize = 0x08;
const NVME_REG_CC: usize = 0x14;
const NVME_REG_CSTS: usize = 0x1C;
const NVME_REG_AQA: usize = 0x24;
const NVME_REG_ASQ: usize = 0x28;
const NVME_REG_ACQ: usize = 0x30;

const QUEUE_DEPTH: u16 = 64;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct NvmeSqEntry {
    pub cdw0: u32,
    pub nsid: u32,
    pub rsvd2: [u32; 2],
    pub mptr: u64,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

impl NvmeSqEntry {
    pub const ZERO: Self = Self {
        cdw0: 0,
        nsid: 0,
        rsvd2: [0; 2],
        mptr: 0,
        prp1: 0,
        prp2: 0,
        cdw10: 0,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct NvmeCqEntry {
    pub dw0: u32,
    pub dw1: u32,
    pub sq_head_id: u32,
    pub cid_status: u32,
}

pub struct NvmeController {
    pub mmio_virt: u64,
    pub doorbell_stride_bytes: usize,
    pub version: u32,
    pub sector_bytes: usize,
    pub ns_size_lbas: u64,
    pub admin_sq_phys: u64,
    pub admin_cq_phys: u64,
    pub io_sq_phys: u64,
    pub io_cq_phys: u64,
    pub admin_sq_tail: u16,
    pub admin_cq_head: u16,
    pub admin_cq_phase: u16,
    pub io_sq_tail: u16,
    pub io_cq_head: u16,
    pub io_cq_phase: u16,
    pub next_cid: u16,
    pub ready: bool,
}

static mut PRIMARY_NVME: Option<NvmeController> = None;

impl NvmeController {
    #[inline]
    unsafe fn read32(&self, offset: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.mmio_virt + offset as u64) as *const u32) }
    }

    #[inline]
    unsafe fn write32(&self, offset: usize, val: u32) {
        unsafe { core::ptr::write_volatile((self.mmio_virt + offset as u64) as *mut u32, val) };
    }

    #[inline]
    unsafe fn read64(&self, offset: usize) -> u64 {
        let lo = unsafe { self.read32(offset) } as u64;
        let hi = unsafe { self.read32(offset + 4) } as u64;
        lo | (hi << 32)
    }

    #[inline]
    unsafe fn write64(&self, offset: usize, val: u64) {
        unsafe {
            self.write32(offset, val as u32);
            self.write32(offset + 4, (val >> 32) as u32);
        }
    }

    #[inline]
    unsafe fn ring_sq_doorbell(&self, qid: u16, tail: u16) {
        let offset = 0x1000 + (2 * qid as usize) * self.doorbell_stride_bytes;
        fence(Ordering::SeqCst);
        unsafe { self.write32(offset, tail as u32) };
    }

    #[inline]
    unsafe fn ring_cq_doorbell(&self, qid: u16, head: u16) {
        let offset = 0x1000 + (2 * qid as usize + 1) * self.doorbell_stride_bytes;
        unsafe { self.write32(offset, head as u32) };
    }

    pub fn init_from_pci(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        if dev.bar0 == 0 {
            return Err("NVMe BAR0 is zero");
        }
        enable_pci_bus_master_mmio(dev);

        let hhdm = hhdm_offset();
        let mmio_virt = hhdm + dev.bar0;
        let admin_sq_phys = alloc_frame().ok_or("No frame for NVMe ASQ")?;
        let admin_cq_phys = alloc_frame().ok_or("No frame for NVMe ACQ")?;
        let io_sq_phys = alloc_frame().ok_or("No frame for NVMe IO SQ")?;
        let io_cq_phys = alloc_frame().ok_or("No frame for NVMe IO CQ")?;

        let mut ctrl = Self {
            mmio_virt,
            doorbell_stride_bytes: 4,
            version: 0,
            sector_bytes: 512,
            ns_size_lbas: 0,
            admin_sq_phys,
            admin_cq_phys,
            io_sq_phys,
            io_cq_phys,
            admin_sq_tail: 0,
            admin_cq_head: 0,
            admin_cq_phase: 1,
            io_sq_tail: 0,
            io_cq_head: 0,
            io_cq_phase: 1,
            next_cid: 1,
            ready: false,
        };

        unsafe {
            let cap = ctrl.read64(NVME_REG_CAP);
            let dstrd = ((cap >> 32) & 0xF) as u32;
            ctrl.doorbell_stride_bytes = 4usize << dstrd;
            ctrl.version = ctrl.read32(NVME_REG_VS);

            let mut cc = ctrl.read32(NVME_REG_CC);
            if (cc & 1) != 0 {
                cc &= !1;
                ctrl.write32(NVME_REG_CC, cc);
                for _ in 0..1_000_000 {
                    if (ctrl.read32(NVME_REG_CSTS) & 1) == 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }

            let aqa = (((QUEUE_DEPTH as u32) - 1) << 16) | ((QUEUE_DEPTH as u32) - 1);
            ctrl.write32(NVME_REG_AQA, aqa);
            ctrl.write64(NVME_REG_ASQ, admin_sq_phys);
            ctrl.write64(NVME_REG_ACQ, admin_cq_phys);

            let new_cc: u32 = (4 << 20) | (6 << 16) | 1;
            ctrl.write32(NVME_REG_CC, new_cc);

            let mut ready = false;
            for _ in 0..2_000_000 {
                let csts = ctrl.read32(NVME_REG_CSTS);
                if (csts & (1 << 1)) != 0 {
                    return Err("NVMe CSTS.CFS fatal status");
                }
                if (csts & 1) != 0 {
                    ready = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !ready {
                return Err("NVMe controller enable timeout");
            }
        }

        // 1. Identify Controller (CNS = 1)
        let id_frame = alloc_frame().ok_or("No frame for Identify")?;
        let mut id_cmd = NvmeSqEntry::ZERO;
        id_cmd.cdw0 = 0x06;
        id_cmd.prp1 = id_frame;
        id_cmd.cdw10 = 1;
        ctrl.submit_admin_sync(id_cmd)?;

        // 2. Identify Namespace 1 (CNS = 0) to detect 4Kn (4096B) vs 512B LBA sector geometry
        let ns_frame = alloc_frame().ok_or("No frame for Identify NS")?;
        let mut ns_cmd = NvmeSqEntry::ZERO;
        ns_cmd.cdw0 = 0x06;
        ns_cmd.nsid = 1;
        ns_cmd.prp1 = ns_frame;
        ns_cmd.cdw10 = 0;
        if ctrl.submit_admin_sync(ns_cmd).is_ok() {
            unsafe {
                let ns_ptr = (hhdm + ns_frame) as *const u8;
                ctrl.ns_size_lbas = core::ptr::read_unaligned(ns_ptr as *const u64);
                let flbas = core::ptr::read_volatile(ns_ptr.add(26)) & 0xF;
                let lbaf_offset = 128 + (flbas as usize) * 4;
                let lbaf = core::ptr::read_unaligned(ns_ptr.add(lbaf_offset) as *const u32);
                let lbads = (lbaf >> 16) & 0xFF;
                if (9..=12).contains(&lbads) {
                    ctrl.sector_bytes = 1usize << lbads;
                }
            }
        }

        // 3. Create I/O Completion Queue 1 (opcode 0x05)
        let mut cq_cmd = NvmeSqEntry::ZERO;
        cq_cmd.cdw0 = 0x05;
        cq_cmd.prp1 = ctrl.io_cq_phys;
        cq_cmd.cdw10 = (((QUEUE_DEPTH as u32) - 1) << 16) | 1;
        cq_cmd.cdw11 = 1;
        ctrl.submit_admin_sync(cq_cmd)?;

        // 4. Create I/O Submission Queue 1 (opcode 0x01)
        let mut sq_cmd = NvmeSqEntry::ZERO;
        sq_cmd.cdw0 = 0x01;
        sq_cmd.prp1 = ctrl.io_sq_phys;
        sq_cmd.cdw10 = (((QUEUE_DEPTH as u32) - 1) << 16) | 1;
        sq_cmd.cdw11 = (1 << 16) | 1;
        ctrl.submit_admin_sync(sq_cmd)?;

        ctrl.ready = true;
        Ok(ctrl)
    }

    fn submit_admin_sync(&mut self, mut cmd: NvmeSqEntry) -> Result<u32, &'static str> {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        cmd.cdw0 = (cmd.cdw0 & 0xFFFF) | ((cid as u32) << 16);

        let hhdm = hhdm_offset();
        let sq_virt = (hhdm + self.admin_sq_phys) as *mut NvmeSqEntry;
        let cq_virt = (hhdm + self.admin_cq_phys) as *const NvmeCqEntry;

        unsafe {
            core::ptr::write_volatile(sq_virt.add(self.admin_sq_tail as usize), cmd);
            self.admin_sq_tail = (self.admin_sq_tail + 1) % QUEUE_DEPTH;
            self.ring_sq_doorbell(0, self.admin_sq_tail);

            for _ in 0..5_000_000 {
                let cqe = core::ptr::read_volatile(cq_virt.add(self.admin_cq_head as usize));
                let phase = ((cqe.cid_status >> 16) & 1) as u16;
                if phase == self.admin_cq_phase {
                    let status = (cqe.cid_status >> 17) & 0x7FFF;
                    self.admin_cq_head = (self.admin_cq_head + 1) % QUEUE_DEPTH;
                    if self.admin_cq_head == 0 {
                        self.admin_cq_phase ^= 1;
                    }
                    self.ring_cq_doorbell(0, self.admin_cq_head);
                    if status != 0 {
                        return Err("NVMe admin command failed");
                    }
                    return Ok(cqe.dw0);
                }
                core::hint::spin_loop();
            }
        }
        Err("NVMe admin completion timeout")
    }

    fn submit_io_sync(&mut self, opcode: u32, nsid: u32, lba: u64, sector_count_minus_1: u16, prp1_phys: u64) -> Result<(), &'static str> {
        if !self.ready {
            return Err("NVMe controller not ready");
        }
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);

        let mut cmd = NvmeSqEntry::ZERO;
        cmd.cdw0 = (opcode & 0xFF) | ((cid as u32) << 16);
        cmd.nsid = nsid;
        cmd.prp1 = prp1_phys;
        cmd.cdw10 = lba as u32;
        cmd.cdw11 = (lba >> 32) as u32;
        cmd.cdw12 = sector_count_minus_1 as u32;

        let hhdm = hhdm_offset();
        let sq_virt = (hhdm + self.io_sq_phys) as *mut NvmeSqEntry;
        let cq_virt = (hhdm + self.io_cq_phys) as *const NvmeCqEntry;

        unsafe {
            core::ptr::write_volatile(sq_virt.add(self.io_sq_tail as usize), cmd);
            self.io_sq_tail = (self.io_sq_tail + 1) % QUEUE_DEPTH;
            self.ring_sq_doorbell(1, self.io_sq_tail);

            for _ in 0..5_000_000 {
                let cqe = core::ptr::read_volatile(cq_virt.add(self.io_cq_head as usize));
                let phase = ((cqe.cid_status >> 16) & 1) as u16;
                if phase == self.io_cq_phase {
                    let status = (cqe.cid_status >> 17) & 0x7FFF;
                    self.io_cq_head = (self.io_cq_head + 1) % QUEUE_DEPTH;
                    if self.io_cq_head == 0 {
                        self.io_cq_phase ^= 1;
                    }
                    self.ring_cq_doorbell(1, self.io_cq_head);
                    if status != 0 {
                        return Err("NVMe I/O command error");
                    }
                    return Ok(());
                }
                core::hint::spin_loop();
            }
        }
        Err("NVMe I/O completion timeout")
    }

    pub fn read_lba_dma(&mut self, nsid: u32, lba: u64, sector_count_minus_1: u16, prp1_phys: u64) -> Result<(), &'static str> {
        self.submit_io_sync(0x02, nsid, lba, sector_count_minus_1, prp1_phys)
    }

    pub fn write_lba_dma(&mut self, nsid: u32, lba: u64, sector_count_minus_1: u16, prp1_phys: u64) -> Result<(), &'static str> {
        self.submit_io_sync(0x01, nsid, lba, sector_count_minus_1, prp1_phys)
    }
}

#[derive(Copy, Clone)]
pub struct CustomBlockDevice {
    pub read_lba: abanto_abi::module_lifecycle::BlockReadLbaFn,
    pub write_lba: abanto_abi::module_lifecycle::BlockWriteLbaFn,
    pub sector_count: u64,
    pub driver_pml4_phys: u64,
}

static mut CUSTOM_BLOCK_DEVICE: Option<CustomBlockDevice> = None;

pub fn register_custom_block_device(
    read_lba: abanto_abi::module_lifecycle::BlockReadLbaFn,
    write_lba: abanto_abi::module_lifecycle::BlockWriteLbaFn,
    sector_count: u64,
    driver_pml4_phys: u64,
) {
    unsafe {
        CUSTOM_BLOCK_DEVICE = Some(CustomBlockDevice {
            read_lba,
            write_lba,
            sector_count,
            driver_pml4_phys,
        });
    }
}

pub fn has_custom_block_device() -> bool {
    unsafe { CUSTOM_BLOCK_DEVICE.is_some() }
}

#[inline]
unsafe fn save_flags_cli() -> u64 {
    let rflags: u64;
    unsafe {
        core::arch::asm!("pushfq; pop {}; cli", out(reg) rflags, options(nomem, preserves_flags));
    }
    rflags
}

#[inline]
unsafe fn restore_flags(rflags: u64) {
    if (rflags & 0x200) != 0 {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
}

#[inline]
unsafe fn write_cr3(pml4_phys: u64) {
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    }
    value
}

#[inline]
unsafe fn outb(port: u16, value: u8) {
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inw(port: u16) -> u16 {
    let value: u16;
    unsafe {
        core::arch::asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack, preserves_flags));
    }
    value
}

#[inline]
unsafe fn outw(port: u16, value: u16) {
    unsafe {
        core::arch::asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn io_wait() {
    unsafe {
        outb(0x80, 0);
    }
}

pub unsafe fn fallback_ata_pio_read(lba: u64, count: u16, dst: *mut u8) -> i32 {
    let cnt = count as u64;
    unsafe {
        for i in 0..cnt {
            let cur_lba = lba + i;
            let cur_buf = dst.add((i as usize) * 512);
            let mut timeout = 200_000;
            while (inb(0x1F7) & 0x80) != 0 {
                timeout -= 1;
                if timeout == 0 {
                    return -1;
                }
            }
            outb(0x1F6, 0xE0 | (((cur_lba >> 24) & 0x0F) as u8));
            io_wait();
            outb(0x1F2, 1);
            outb(0x1F3, (cur_lba & 0xFF) as u8);
            outb(0x1F4, ((cur_lba >> 8) & 0xFF) as u8);
            outb(0x1F5, ((cur_lba >> 16) & 0xFF) as u8);
            outb(0x1F7, 0x20);

            timeout = 200_000;
            loop {
                let status = inb(0x1F7);
                if (status & 0x01) != 0 {
                    return -2;
                }
                if (status & 0x80) == 0 && (status & 0x08) != 0 {
                    break;
                }
                timeout -= 1;
                if timeout == 0 {
                    return -3;
                }
            }

            let p16 = cur_buf as *mut u16;
            for j in 0..256 {
                let w = inw(0x1F0);
                core::ptr::write(p16.add(j), w);
            }
        }
    }
    0
}

pub unsafe fn fallback_ata_pio_write(lba: u64, count: u16, src: *const u8) -> i32 {
    let cnt = count as u64;
    unsafe {
        for i in 0..cnt {
            let cur_lba = lba + i;
            let cur_buf = src.add((i as usize) * 512);
            let mut timeout = 200_000;
            while (inb(0x1F7) & 0x80) != 0 {
                timeout -= 1;
                if timeout == 0 {
                    return -1;
                }
            }
            outb(0x1F6, 0xE0 | (((cur_lba >> 24) & 0x0F) as u8));
            io_wait();
            outb(0x1F2, 1);
            outb(0x1F3, (cur_lba & 0xFF) as u8);
            outb(0x1F4, ((cur_lba >> 8) & 0xFF) as u8);
            outb(0x1F5, ((cur_lba >> 16) & 0xFF) as u8);
            outb(0x1F7, 0x30);

            timeout = 200_000;
            loop {
                let status = inb(0x1F7);
                if (status & 0x01) != 0 {
                    return -2;
                }
                if (status & 0x80) == 0 && (status & 0x08) != 0 {
                    break;
                }
                timeout -= 1;
                if timeout == 0 {
                    return -3;
                }
            }

            let p16 = cur_buf as *const u16;
            for j in 0..256 {
                let w = core::ptr::read(p16.add(j));
                outw(0x1F0, w);
            }
            outb(0x1F7, 0xE7);
        }
    }
    0
}

pub fn register_primary_nvme(ctrl: NvmeController) {
    unsafe {
        PRIMARY_NVME = Some(ctrl);
    }
}

pub fn read_primary_sectors(lba: u64, sector_count: u16, dst_virt: *mut u8, max_bytes: usize) -> Result<usize, &'static str> {
    unsafe {
        if let Some(dev) = CUSTOM_BLOCK_DEVICE {
            let count = sector_count.clamp(1, 8);
            let bytes_to_copy = ((count as usize) * 512).min(max_bytes);
            let flags = save_flags_cli();
            let saved_cr3 = crate::mm::paging::read_cr3();
            if dev.driver_pml4_phys != 0 && dev.driver_pml4_phys != saved_cr3 {
                write_cr3(dev.driver_pml4_phys);
            }
            let rc = (dev.read_lba)(lba, count, dst_virt);
            if dev.driver_pml4_phys != 0 && dev.driver_pml4_phys != saved_cr3 {
                write_cr3(saved_cr3);
            }
            restore_flags(flags);
            if rc == 0 {
                return Ok(bytes_to_copy);
            } else {
                return Err("Custom block device read error");
            }
        }
        if let Some(ctrl) = (*core::ptr::addr_of_mut!(PRIMARY_NVME)).as_mut() {
            let dma_phys = alloc_frame().ok_or("OOM DMA frame")?;
            let max_sectors_in_4k = (4096 / ctrl.sector_bytes).max(1) as u16;
            let count = sector_count.clamp(1, max_sectors_in_4k);
            ctrl.read_lba_dma(1, lba, count - 1, dma_phys)?;
            let bytes_to_copy = ((count as usize) * ctrl.sector_bytes).min(max_bytes).min(4096);
            let src = (hhdm_offset() + dma_phys) as *const u8;
            core::ptr::copy_nonoverlapping(src, dst_virt, bytes_to_copy);
            return Ok(bytes_to_copy);
        }
        let count = sector_count.clamp(1, 8);
        let bytes_to_copy = ((count as usize) * 512).min(max_bytes);
        if fallback_ata_pio_read(lba, count, dst_virt) == 0 {
            return Ok(bytes_to_copy);
        }
        Err("No NVMe or storage controller bound")
    }
}

pub fn write_primary_sectors(lba: u64, sector_count: u16, src_virt: *const u8, src_bytes: usize) -> Result<usize, &'static str> {
    unsafe {
        if let Some(dev) = CUSTOM_BLOCK_DEVICE {
            let count = sector_count.clamp(1, 8);
            let bytes_to_write = ((count as usize) * 512).min(src_bytes);
            let flags = save_flags_cli();
            let saved_cr3 = crate::mm::paging::read_cr3();
            if dev.driver_pml4_phys != 0 && dev.driver_pml4_phys != saved_cr3 {
                write_cr3(dev.driver_pml4_phys);
            }
            let rc = (dev.write_lba)(lba, count, src_virt);
            if dev.driver_pml4_phys != 0 && dev.driver_pml4_phys != saved_cr3 {
                write_cr3(saved_cr3);
            }
            restore_flags(flags);
            if rc == 0 {
                return Ok(bytes_to_write);
            } else {
                return Err("Custom block device write error");
            }
        }
        if let Some(ctrl) = (*core::ptr::addr_of_mut!(PRIMARY_NVME)).as_mut() {
            let dma_phys = alloc_frame().ok_or("OOM DMA frame")?;
            let max_sectors_in_4k = (4096 / ctrl.sector_bytes).max(1) as u16;
            let count = sector_count.clamp(1, max_sectors_in_4k);
            let bytes_to_write = ((count as usize) * ctrl.sector_bytes).min(4096);
            let copy_len = src_bytes.min(bytes_to_write);
            let dma_virt = (hhdm_offset() + dma_phys) as *mut u8;
            core::ptr::write_bytes(dma_virt, 0, 4096);
            core::ptr::copy_nonoverlapping(src_virt, dma_virt, copy_len);
            ctrl.write_lba_dma(1, lba, count - 1, dma_phys)?;
            return Ok(bytes_to_write);
        }
        let count = sector_count.clamp(1, 8);
        let bytes_to_write = ((count as usize) * 512).min(src_bytes);
        if fallback_ata_pio_write(lba, count, src_virt) == 0 {
            return Ok(bytes_to_write);
        }
        Err("No NVMe or storage controller bound")
    }
}

/// Scans the primary NVMe disk's GPT partition table (LBA 1 header + entries)
/// for the `ABANTO-AFS24` data partition, returning `(first_lba, sector_count)`.
pub fn detect_afs24_gpt_partition() -> Option<(u64, u64)> {
    const TARGET_NAME: [u8; 12] = *b"ABANTO-AFS24";
    let mut hdr = [0u8; 512];
    if read_primary_sectors(1, 1, hdr.as_mut_ptr(), 512).is_err() {
        return None;
    }
    if &hdr[0..8] != b"EFI PART" {
        return None;
    }
    let entries_lba = u64::from_le_bytes([
        hdr[72], hdr[73], hdr[74], hdr[75], hdr[76], hdr[77], hdr[78], hdr[79],
    ]);
    let num_entries = u32::from_le_bytes([hdr[80], hdr[81], hdr[82], hdr[83]]) as usize;
    let entry_size = u32::from_le_bytes([hdr[84], hdr[85], hdr[86], hdr[87]]) as usize;
    if entry_size < 128 || entry_size > 512 || num_entries == 0 {
        return None;
    }
    let max_entries = num_entries.min(128);
    let entries_per_sector = 512 / entry_size;
    let mut sector = [0u8; 512];
    let mut cached_lba = u64::MAX;

    for idx in 0..max_entries {
        let lba = entries_lba + (idx / entries_per_sector) as u64;
        if lba != cached_lba {
            if read_primary_sectors(lba, 1, sector.as_mut_ptr(), 512).is_err() {
                return None;
            }
            cached_lba = lba;
        }
        let off = (idx % entries_per_sector) * entry_size;
        let ent = &sector[off..off + entry_size];
        // Skip unused entries (zero type GUID)
        if ent[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        // Match UTF-16LE partition name prefix at offset 56 (72 bytes = 36 UTF-16 chars)
        let mut matched = true;
        for (i, &ascii) in TARGET_NAME.iter().enumerate() {
            let lo = ent[56 + i * 2];
            let hi = ent[56 + i * 2 + 1];
            if lo != ascii || hi != 0 {
                matched = false;
                break;
            }
        }
        if matched && ent[56 + TARGET_NAME.len() * 2] == 0 {
            let first_lba = u64::from_le_bytes([
                ent[32], ent[33], ent[34], ent[35], ent[36], ent[37], ent[38], ent[39],
            ]);
            let last_lba = u64::from_le_bytes([
                ent[40], ent[41], ent[42], ent[43], ent[44], ent[45], ent[46], ent[47],
            ]);
            if last_lba > first_lba {
                return Some((first_lba, last_lba - first_lba + 1));
            }
        }
    }
    None
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Identifies common non-AbantoFS filesystem signatures (FAT32/NTFS/ext4) so the
/// strict AFS-only installer/boot gate can emit accurate diagnostics.
pub fn detect_non_afs_fs_kind(part_base_lba: u64) -> Option<&'static str> {
    let mut sec0 = [0u8; 512];
    if read_primary_sectors(part_base_lba, 1, sec0.as_mut_ptr(), 512).is_err() {
        return None;
    }
    if &sec0[3..11] == b"NTFS    " {
        return Some("NTFS");
    }
    if sec0[510] == 0x55 && sec0[511] == 0xAA {
        if &sec0[82..87] == b"FAT32" || &sec0[54..57] == b"FAT" {
            return Some("FAT32");
        }
    }
    // ext2/ext3/ext4 superblock lives at byte offset 1024 (relative LBA 2), magic 0xEF53 at +0x38.
    let mut sec2 = [0u8; 512];
    if read_primary_sectors(part_base_lba + 2, 1, sec2.as_mut_ptr(), 512).is_ok() {
        let ext_magic = u16::from_le_bytes([sec2[0x38], sec2[0x39]]);
        if ext_magic == 0xEF53 {
            return Some("ext4");
        }
    }
    None
}

/// Strictly verifies that the target storage partition contains:
/// - At least one valid `0xAF24_0001` Superblock in the 3x mirror set `[0, 16384, 32766]`
/// - At least one valid `0xCE24_0000` `UltimaDescriptor` in `[32000, 32001, 32767]`
///   with `eternity_horizon_year == 2426`
///
/// Returns `Ok((valid_sb_mirrors, valid_desc_mirrors))` when strictly compliant.
pub fn verify_afs24_signature(part_base_lba: u64, part_sectors: u64) -> Result<(u8, u8), &'static str> {
    const AFS_SB_MAGIC: u32 = 0xAF24_0001;
    const AFS_ULTIMA_MAGIC: u32 = 0xCE24_0000;
    const AFS_HORIZON: u32 = 2426;
    const SB_MIRRORS: [u64; 3] = [0, 16_384, 32_766];
    const DESC_MIRRORS: [u64; 3] = [32_000, 32_001, 32_767];

    if part_sectors <= 32_768 {
        return Err("[ERROR] AbantoFS v24 format required! Use 'afs format <disk>' first.");
    }

    let mut good_sb: u8 = 0;
    for &rel in &SB_MIRRORS {
        let mut buf = [0u8; 512];
        if read_primary_sectors(part_base_lba + rel, 1, buf.as_mut_ptr(), 512).is_ok() {
            let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            if magic == AFS_SB_MAGIC {
                let stored = u32::from_le_bytes([buf[112], buf[113], buf[114], buf[115]]);
                let mut check = buf;
                check[112..116].copy_from_slice(&0u32.to_le_bytes());
                if crc32_ieee(&check) == stored {
                    good_sb += 1;
                }
            }
        }
    }

    let mut good_desc: u8 = 0;
    for &rel in &DESC_MIRRORS {
        let mut buf = [0u8; 512];
        if read_primary_sectors(part_base_lba + rel, 1, buf.as_mut_ptr(), 512).is_ok() {
            let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let horizon = u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]);
            if magic == AFS_ULTIMA_MAGIC && horizon == AFS_HORIZON {
                let stored = u32::from_le_bytes([buf[508], buf[509], buf[510], buf[511]]);
                if crc32_ieee(&buf[0..508]) == stored {
                    good_desc += 1;
                }
            }
        }
    }

    if good_sb == 0 || good_desc == 0 {
        return Err("[ERROR] AbantoFS v24 format required! Use 'afs format <disk>' first.");
    }
    Ok((good_sb, good_desc))
}

