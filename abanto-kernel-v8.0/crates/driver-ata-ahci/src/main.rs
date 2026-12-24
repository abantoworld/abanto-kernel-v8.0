//! ABANTO ATA / AHCI Storage Driver Module (`ata_ahci.adm`, module_id = 210)
//!
//! 100% `#![no_std]` Ring-3 `.adm` storage driver implementing PCI detection and
//! sector Read/Write for:
//! - PCI class 01:01 (Legacy ATA PIO IDE Controller on I/O ports 0x1F0..0x1F7)
//! - PCI class 01:06 (SATA AHCI Controller via ABAR BAR5 MMIO + DMA PRDT)
//! Registers `ata_read_lba` and `ata_write_lba` with the kernel via
//! `DriverContext::register_block_device(read_lba_fn, write_lba_fn, sector_count)`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::module_lifecycle::{BlockReadLbaFn, BlockWriteLbaFn, DriverContext};
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;
use core::sync::atomic::{fence, Ordering};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

type AdmFn = extern "C" fn(*mut DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmFn; 2] = [module_init, module_unload];

const PCI_CFG_ADDR: u16 = 0xCF8;
const PCI_CFG_DATA: u16 = 0xCFC;

const ATA_IO_BASE: u16 = 0x1F0;
const ATA_REG_DATA: u16 = ATA_IO_BASE;
const ATA_REG_SECCOUNT: u16 = ATA_IO_BASE + 2;
const ATA_REG_LBA0: u16 = ATA_IO_BASE + 3;
const ATA_REG_LBA1: u16 = ATA_IO_BASE + 4;
const ATA_REG_LBA2: u16 = ATA_IO_BASE + 5;
const ATA_REG_DRIVE: u16 = ATA_IO_BASE + 6;
const ATA_REG_CMD_STATUS: u16 = ATA_IO_BASE + 7;

const AHCI_GHC: usize = 0x04;
const AHCI_PI: usize = 0x0C;
const AHCI_PORT_BASE: usize = 0x100;
const AHCI_PORT_STRIDE: usize = 0x80;
const AHCI_PxCLB: usize = 0x00;
const AHCI_PxCLBU: usize = 0x04;
const AHCI_PxFB: usize = 0x08;
const AHCI_PxFBU: usize = 0x0C;
const AHCI_PxIS: usize = 0x10;
const AHCI_PxCMD: usize = 0x18;
const AHCI_PxTFD: usize = 0x20;
const AHCI_PxSIG: usize = 0x24;
const AHCI_PxSSTS: usize = 0x28;
const AHCI_PxSERR: usize = 0x30;
const AHCI_PxCI: usize = 0x38;

const DRIVER_MODE_ATA_PIO: u8 = 1;
const DRIVER_MODE_AHCI_DMA: u8 = 2;

#[repr(C)]
struct StorageDriverState {
    mode: u8,
    ahci_port: u8,
    mmio_va: u64,
    dma_va: u64,
    dma_phys: u64,
    total_sectors: u64,
    pci_bus: u8,
    pci_dev: u8,
    pci_func: u8,
}

static mut STORAGE_STATE: StorageDriverState = StorageDriverState {
    mode: DRIVER_MODE_ATA_PIO,
    ahci_port: 0,
    mmio_va: 0,
    dma_va: 0,
    dma_phys: 0,
    total_sectors: 393_216,
    pci_bus: 0,
    pci_dev: 0,
    pci_func: 0,
};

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
unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    unsafe {
        core::arch::asm!("in eax, dx", in("dx") port, out("eax") value, options(nomem, nostack, preserves_flags));
    }
    value
}

#[inline]
unsafe fn outl(port: u16, value: u32) {
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn io_wait() {
    unsafe {
        outb(0x80, 0);
    }
}

unsafe fn pci_read32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let addr: u32 = 0x8000_0000
        | ((bus as u32) << 16)
        | (((dev as u32) & 0x1F) << 11)
        | (((func as u32) & 0x07) << 8)
        | ((offset as u32) & 0xFC);
    unsafe {
        outl(PCI_CFG_ADDR, addr);
        inl(PCI_CFG_DATA)
    }
}

unsafe fn detect_pci_storage_controller() -> Option<(u8, u8, u8, u8)> {
    // Returns (bus, dev, func, subclass: 0x01=IDE/ATA, 0x06=AHCI)
    let mut ide_fallback: Option<(u8, u8, u8, u8)> = None;
    for bus in 0..=15u8 {
        for dev in 0..32u8 {
            for func in 0..8u8 {
                let id = unsafe { pci_read32(bus, dev, func, 0x00) };
                if (id & 0xFFFF) == 0xFFFF {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                let class_reg = unsafe { pci_read32(bus, dev, func, 0x08) };
                let class_code = ((class_reg >> 24) & 0xFF) as u8;
                let subclass = ((class_reg >> 16) & 0xFF) as u8;
                if class_code == 0x01 && subclass == 0x06 {
                    return Some((bus, dev, func, subclass));
                }
                if class_code == 0x01 && subclass == 0x01 && ide_fallback.is_none() {
                    ide_fallback = Some((bus, dev, func, subclass));
                }
                if func == 0 {
                    let hdr = ((unsafe { pci_read32(bus, dev, func, 0x0C) } >> 16) & 0xFF) as u8;
                    if (hdr & 0x80) == 0 {
                        break;
                    }
                }
            }
        }
    }
    ide_fallback
}

#[inline]
unsafe fn mmio_read32(base: u64, off: usize) -> u32 {
    unsafe { core::ptr::read_volatile((base + off as u64) as *const u32) }
}

#[inline]
unsafe fn mmio_write32(base: u64, off: usize, val: u32) {
    unsafe { core::ptr::write_volatile((base + off as u64) as *mut u32, val) }
}

unsafe fn ahci_stop_port(mmio: u64, port_off: usize) {
    unsafe {
        let mut cmd = mmio_read32(mmio, port_off + AHCI_PxCMD);
        cmd &= !((1 << 0) | (1 << 4)); // Clear ST & FRE
        mmio_write32(mmio, port_off + AHCI_PxCMD, cmd);
        for _ in 0..100_000 {
            let cur = mmio_read32(mmio, port_off + AHCI_PxCMD);
            if (cur & ((1 << 14) | (1 << 15))) == 0 {
                break;
            }
        }
    }
}

unsafe fn ahci_start_port(mmio: u64, port_off: usize) {
    unsafe {
        for _ in 0..100_000 {
            if (mmio_read32(mmio, port_off + AHCI_PxCMD) & (1 << 15)) == 0 {
                break;
            }
        }
        let mut cmd = mmio_read32(mmio, port_off + AHCI_PxCMD);
        cmd |= (1 << 4) | (1 << 0); // Set FRE & ST
        mmio_write32(mmio, port_off + AHCI_PxCMD, cmd);
    }
}

unsafe fn ahci_issue_cmd(
    st: &StorageDriverState,
    ata_cmd: u8,
    lba: u64,
    sectors: u16,
    is_write: bool,
) -> i32 {
    let mmio = st.mmio_va;
    let port_off = AHCI_PORT_BASE + (st.ahci_port as usize) * AHCI_PORT_STRIDE;
    unsafe {
        // Wait for BSY/DRQ clear
        let mut spin = 500_000;
        while (mmio_read32(mmio, port_off + AHCI_PxTFD) & 0x88) != 0 {
            spin -= 1;
            if spin == 0 {
                return -10;
            }
        }

        // Clear pending errors/interrupts
        mmio_write32(mmio, port_off + AHCI_PxIS, u32::MAX);
        mmio_write32(mmio, port_off + AHCI_PxSERR, u32::MAX);

        // Command Header slot 0 at dma_va + 0x0000
        let clb = st.dma_va as *mut u32;
        let cfl_flags = 5u32 | (1u32 << 16) | if is_write { 1u32 << 6 } else { 0 };
        core::ptr::write_volatile(clb.add(0), cfl_flags);
        core::ptr::write_volatile(clb.add(1), 0); // PRDBC
        let ctba_phys = st.dma_phys + 0x0800;
        core::ptr::write_volatile(clb.add(2), (ctba_phys & 0xFFFF_FFFF) as u32);
        core::ptr::write_volatile(clb.add(3), (ctba_phys >> 32) as u32);

        // Zero Command Table (256 bytes) at dma_va + 0x0800
        let ctb = (st.dma_va + 0x0800) as *mut u8;
        core::ptr::write_bytes(ctb, 0, 256);

        // H2D Register FIS (20 bytes)
        core::ptr::write_volatile(ctb.add(0), 0x27); // FIS_TYPE_REG_H2D
        core::ptr::write_volatile(ctb.add(1), 0x80); // C bit = 1 (Command)
        core::ptr::write_volatile(ctb.add(2), ata_cmd);
        core::ptr::write_volatile(ctb.add(3), 0); // Feature low
        core::ptr::write_volatile(ctb.add(4), (lba & 0xFF) as u8);
        core::ptr::write_volatile(ctb.add(5), ((lba >> 8) & 0xFF) as u8);
        core::ptr::write_volatile(ctb.add(6), ((lba >> 16) & 0xFF) as u8);
        core::ptr::write_volatile(ctb.add(7), 1 << 6); // LBA mode
        core::ptr::write_volatile(ctb.add(8), ((lba >> 24) & 0xFF) as u8);
        core::ptr::write_volatile(ctb.add(9), ((lba >> 32) & 0xFF) as u8);
        core::ptr::write_volatile(ctb.add(10), ((lba >> 40) & 0xFF) as u8);
        core::ptr::write_volatile(ctb.add(11), 0);
        core::ptr::write_volatile(ctb.add(12), (sectors & 0xFF) as u8);
        core::ptr::write_volatile(ctb.add(13), ((sectors >> 8) & 0xFF) as u8);

        // PRDT[0] at Command Table offset 0x80
        let prdt = (st.dma_va + 0x0880) as *mut u32;
        let data_phys = st.dma_phys + 0x1000;
        let byte_count = (sectors as u32) * 512;
        core::ptr::write_volatile(prdt.add(0), (data_phys & 0xFFFF_FFFF) as u32);
        core::ptr::write_volatile(prdt.add(1), (data_phys >> 32) as u32);
        core::ptr::write_volatile(prdt.add(2), 0);
        core::ptr::write_volatile(prdt.add(3), byte_count.saturating_sub(1));

        fence(Ordering::SeqCst);
        mmio_write32(mmio, port_off + AHCI_PxCI, 1);

        spin = 1_000_000;
        loop {
            if (mmio_read32(mmio, port_off + AHCI_PxCI) & 1) == 0 {
                break;
            }
            if (mmio_read32(mmio, port_off + AHCI_PxIS) & (1 << 30)) != 0 {
                return -11;
            }
            spin -= 1;
            if spin == 0 {
                return -12;
            }
        }
        if (mmio_read32(mmio, port_off + AHCI_PxTFD) & 0x01) != 0 {
            return -13;
        }
        0
    }
}

unsafe fn ahci_try_init(st: &mut StorageDriverState) -> bool {
    if st.mmio_va == 0 || st.dma_va == 0 || st.dma_phys == 0 {
        return false;
    }
    unsafe {
        // Enable AHCI mode in HBA GHC.AE
        let ghc = mmio_read32(st.mmio_va, AHCI_GHC);
        mmio_write32(st.mmio_va, AHCI_GHC, ghc | (1 << 31));
        let pi = mmio_read32(st.mmio_va, AHCI_PI);

        for p in 0..32u8 {
            if (pi & (1u32 << p)) == 0 {
                continue;
            }
            let port_off = AHCI_PORT_BASE + (p as usize) * AHCI_PORT_STRIDE;
            let ssts = mmio_read32(st.mmio_va, port_off + AHCI_PxSSTS);
            let det = ssts & 0x0F;
            let ipm = (ssts >> 8) & 0x0F;
            if det != 3 || ipm != 1 {
                continue;
            }
            let sig = mmio_read32(st.mmio_va, port_off + AHCI_PxSIG);
            if sig != 0x0000_0101 {
                continue; // Only SATA drives (skip ATAPI/SEMB/PM)
            }

            ahci_stop_port(st.mmio_va, port_off);
            core::ptr::write_bytes(st.dma_va as *mut u8, 0, 4096);

            let clb_phys = st.dma_phys;
            let fb_phys = st.dma_phys + 0x0400;
            mmio_write32(st.mmio_va, port_off + AHCI_PxCLB, (clb_phys & 0xFFFF_FFFF) as u32);
            mmio_write32(st.mmio_va, port_off + AHCI_PxCLBU, (clb_phys >> 32) as u32);
            mmio_write32(st.mmio_va, port_off + AHCI_PxFB, (fb_phys & 0xFFFF_FFFF) as u32);
            mmio_write32(st.mmio_va, port_off + AHCI_PxFBU, (fb_phys >> 32) as u32);

            ahci_start_port(st.mmio_va, port_off);
            st.ahci_port = p;
            st.mode = DRIVER_MODE_AHCI_DMA;

            if ahci_issue_cmd(st, 0xEC, 0, 1, false) == 0 {
                let id_words = (st.dma_va + 0x1000) as *const u16;
                let s28 = (core::ptr::read_volatile(id_words.add(60)) as u64)
                    | ((core::ptr::read_volatile(id_words.add(61)) as u64) << 16);
                let s48 = (core::ptr::read_volatile(id_words.add(100)) as u64)
                    | ((core::ptr::read_volatile(id_words.add(101)) as u64) << 16)
                    | ((core::ptr::read_volatile(id_words.add(102)) as u64) << 32)
                    | ((core::ptr::read_volatile(id_words.add(103)) as u64) << 48);
                if s48 > 0 {
                    st.total_sectors = s48;
                } else if s28 > 0 {
                    st.total_sectors = s28;
                }
            }
            return true;
        }
    }
    false
}

pub extern "C" fn ata_read_lba(lba: u64, count: u16, buf: *mut u8) -> i32 {
    if buf.is_null() || count == 0 {
        return -1;
    }
    let st = unsafe { &*core::ptr::addr_of!(STORAGE_STATE) };
    if st.mode == DRIVER_MODE_AHCI_DMA {
        let mut remaining = count;
        let mut cur_lba = lba;
        let mut offset = 0usize;
        while remaining > 0 {
            let chunk = remaining.min(16); // Up to 8 KiB per bounce transfer
            let rc = unsafe { ahci_issue_cmd(st, 0x25, cur_lba, chunk, false) };
            if rc != 0 {
                return rc;
            }
            let bytes = (chunk as usize) * 512;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (st.dma_va + 0x1000) as *const u8,
                    buf.add(offset),
                    bytes,
                );
            }
            remaining -= chunk;
            cur_lba += chunk as u64;
            offset += bytes;
        }
        return 0;
    }

    let cnt = count as u64;
    for i in 0..cnt {
        let cur_lba = lba + i;
        let cur_buf = unsafe { buf.add((i as usize) * 512) };
        let rc = unsafe { ata_pio_read_one(cur_lba, cur_buf) };
        if rc != 0 {
            return rc;
        }
    }
    0
}

pub extern "C" fn ata_write_lba(lba: u64, count: u16, buf: *const u8) -> i32 {
    if buf.is_null() || count == 0 {
        return -1;
    }
    let st = unsafe { &*core::ptr::addr_of!(STORAGE_STATE) };
    if st.mode == DRIVER_MODE_AHCI_DMA {
        let mut remaining = count;
        let mut cur_lba = lba;
        let mut offset = 0usize;
        while remaining > 0 {
            let chunk = remaining.min(16);
            let bytes = (chunk as usize) * 512;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    buf.add(offset),
                    (st.dma_va + 0x1000) as *mut u8,
                    bytes,
                );
            }
            let rc = unsafe { ahci_issue_cmd(st, 0x35, cur_lba, chunk, true) };
            if rc != 0 {
                return rc;
            }
            remaining -= chunk;
            cur_lba += chunk as u64;
            offset += bytes;
        }
        return 0;
    }

    let cnt = count as u64;
    for i in 0..cnt {
        let cur_lba = lba + i;
        let cur_buf = unsafe { buf.add((i as usize) * 512) };
        let rc = unsafe { ata_pio_write_one(cur_lba, cur_buf) };
        if rc != 0 {
            return rc;
        }
    }
    0
}

unsafe fn ata_pio_read_one(lba: u64, buf: *mut u8) -> i32 {
    unsafe {
        let mut timeout = 200_000;
        while (inb(ATA_REG_CMD_STATUS) & 0x80) != 0 {
            timeout -= 1;
            if timeout == 0 {
                return -1;
            }
        }
        outb(ATA_REG_DRIVE, 0xE0 | (((lba >> 24) & 0x0F) as u8));
        io_wait();
        outb(ATA_REG_SECCOUNT, 1);
        outb(ATA_REG_LBA0, (lba & 0xFF) as u8);
        outb(ATA_REG_LBA1, ((lba >> 8) & 0xFF) as u8);
        outb(ATA_REG_LBA2, ((lba >> 16) & 0xFF) as u8);
        outb(ATA_REG_CMD_STATUS, 0x20); // READ SECTORS

        timeout = 200_000;
        loop {
            let status = inb(ATA_REG_CMD_STATUS);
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

        let p16 = buf as *mut u16;
        for j in 0..256 {
            let w = inw(ATA_REG_DATA);
            core::ptr::write(p16.add(j), w);
        }
        0
    }
}

unsafe fn ata_pio_write_one(lba: u64, buf: *const u8) -> i32 {
    unsafe {
        let mut timeout = 200_000;
        while (inb(ATA_REG_CMD_STATUS) & 0x80) != 0 {
            timeout -= 1;
            if timeout == 0 {
                return -1;
            }
        }
        outb(ATA_REG_DRIVE, 0xE0 | (((lba >> 24) & 0x0F) as u8));
        io_wait();
        outb(ATA_REG_SECCOUNT, 1);
        outb(ATA_REG_LBA0, (lba & 0xFF) as u8);
        outb(ATA_REG_LBA1, ((lba >> 8) & 0xFF) as u8);
        outb(ATA_REG_LBA2, ((lba >> 16) & 0xFF) as u8);
        outb(ATA_REG_CMD_STATUS, 0x30); // WRITE SECTORS

        timeout = 200_000;
        loop {
            let status = inb(ATA_REG_CMD_STATUS);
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

        let p16 = buf as *const u16;
        for j in 0..256 {
            let w = core::ptr::read(p16.add(j));
            outw(ATA_REG_DATA, w);
        }
        outb(ATA_REG_CMD_STATUS, 0xE7); // FLUSH CACHE
        0
    }
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx: *mut DriverContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }

    d.driver_rev = 1;
    d.status_flags = 0x1;

    let st = unsafe { &mut *core::ptr::addr_of_mut!(STORAGE_STATE) };
    st.mode = DRIVER_MODE_ATA_PIO;
    st.total_sectors = 393_216;
    st.dma_phys = d.dma_phys;
    st.dma_va = if d.dma_cap.is_valid() { d.dma_cap.base_vaddr } else { 0 };
    st.mmio_va = if d.mmio_cap.is_valid() { d.mmio_cap.base_vaddr } else { 0 };

    if let Some((bus, dev, func, subclass)) = unsafe { detect_pci_storage_controller() } {
        st.pci_bus = bus;
        st.pci_dev = dev;
        st.pci_func = func;
        if subclass == 0x06 && unsafe { ahci_try_init(st) } {
            d.status_flags |= 0x2; // AHCI DMA active
        }
    }

    if st.mode == DRIVER_MODE_ATA_PIO {
        // Legacy ATA PIO IDENTIFY (0xEC) on Primary Master 0x1F0..0x1F7
        unsafe {
            outb(ATA_REG_DRIVE, 0xA0);
            io_wait();
            let status = inb(ATA_REG_CMD_STATUS);
            if status != 0xFF && (status & 0x40) != 0 {
                outb(ATA_REG_SECCOUNT, 0);
                outb(ATA_REG_LBA0, 0);
                outb(ATA_REG_LBA1, 0);
                outb(ATA_REG_LBA2, 0);
                outb(ATA_REG_CMD_STATUS, 0xEC); // IDENTIFY
                let mut wait = 20_000;
                while (inb(ATA_REG_CMD_STATUS) & 0x88) == 0x80 && wait > 0 {
                    wait -= 1;
                }
                let status_now = inb(ATA_REG_CMD_STATUS);
                if (status_now & 0x08) != 0 {
                    let mut id_buf = [0u16; 256];
                    for k in 0..256 {
                        id_buf[k] = inw(ATA_REG_DATA);
                    }
                    let s28 = (id_buf[60] as u64) | ((id_buf[61] as u64) << 16);
                    let s48 = (id_buf[100] as u64)
                        | ((id_buf[101] as u64) << 16)
                        | ((id_buf[102] as u64) << 32)
                        | ((id_buf[103] as u64) << 48);
                    if s48 > 0 {
                        st.total_sectors = s48;
                    } else if s28 > 0 {
                        st.total_sectors = s28;
                    }
                }
            }
        }
    }

    let read_ptr: BlockReadLbaFn = ata_read_lba;
    let write_ptr: BlockWriteLbaFn = ata_write_lba;
    d.register_block_device(Some(read_ptr), Some(write_ptr), st.total_sectors);

    let msg = if st.mode == DRIVER_MODE_AHCI_DMA {
        b"[ADM:ata_ahci] PCI 01:06 SATA AHCI DMA driver online; registered block device.\n".as_slice()
    } else {
        b"[ADM:ata_ahci] PCI 01:01 ATA PIO storage driver online; registered block device.\n".as_slice()
    };
    let _ = sys_console_write(d.console_cap.handle, msg);
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let d = unsafe { &mut *ctx };
    d.status_flags = 0;
    d.block_read_lba = None;
    d.block_write_lba = None;
    let _ = sys_console_write(
        d.console_cap.handle,
        b"[ADM:ata_ahci] ATA/AHCI driver unloaded.\n",
    );
    0
}
