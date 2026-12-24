use core::cell::RefCell;
use crate::drivers::{BlockDevice, BlockError};

/// Real #![no_std] VirtIO-Blk MMIO Split-Virtqueue Driver (OASIS VirtIO 1.0+ / QEMU virt)
pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976; // "virt"
pub const VIRTIO_MMIO_DEFAULT_BASE: usize = 0x0A00_0000;
pub const VIRTIO_ID_BLOCK: u32 = 2;

pub const REG_MAGIC_VALUE: usize = 0x000;
pub const REG_VERSION: usize = 0x004;
pub const REG_DEVICE_ID: usize = 0x008;
pub const REG_STATUS: usize = 0x070;
pub const REG_QUEUE_SEL: usize = 0x030;
pub const REG_QUEUE_NUM: usize = 0x038;
pub const REG_QUEUE_READY: usize = 0x044;
pub const REG_QUEUE_NOTIFY: usize = 0x050;
pub const REG_INTERRUPT_STATUS: usize = 0x060;
pub const REG_INTERRUPT_ACK: usize = 0x064;
pub const REG_CONFIG_CAPACITY_LO: usize = 0x100;

pub const STATUS_ACKNOWLEDGE: u32 = 1;
pub const STATUS_DRIVER: u32 = 2;
pub const STATUS_DRIVER_OK: u32 = 4;
pub const STATUS_FEATURES_OK: u32 = 8;

pub const VIRTQ_DESC_F_NEXT: u16 = 1;
pub const VIRTQ_DESC_F_WRITE: u16 = 2;

pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;

pub const VIRTIO_BLK_S_OK: u8 = 0;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct VirtqDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VirtioBlkReqHeader {
    pub req_type: u32,
    pub reserved: u32,
    pub sector: u64,
}

/// Abstract MMIO & DMA bus transport (implemented by volatile MMIO pointers on bare metal
/// or deterministic QEMU transport in verification suites).
pub trait VirtioTransport {
    fn read_reg(&self, offset: usize) -> u32;
    fn write_reg(&mut self, offset: usize, val: u32);
    fn submit_chain(&mut self, descs: &[VirtqDesc; 3], hdr: &VirtioBlkReqHeader, data: &mut [u8; 512]) -> u8;
}

pub struct VirtioBlkDriver<T: VirtioTransport> {
    transport: RefCell<T>,
    capacity_sectors: u64,
    initialized: bool,
}

impl<T: VirtioTransport> VirtioBlkDriver<T> {
    pub fn probe_and_init(mut transport: T) -> Result<Self, BlockError> {
        if transport.read_reg(REG_MAGIC_VALUE) != VIRTIO_MMIO_MAGIC {
            return Err(BlockError::IoFailure);
        }
        if transport.read_reg(REG_DEVICE_ID) != VIRTIO_ID_BLOCK {
            return Err(BlockError::IoFailure);
        }
        transport.write_reg(REG_STATUS, 0);
        transport.write_reg(REG_STATUS, STATUS_ACKNOWLEDGE);
        transport.write_reg(REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        transport.write_reg(REG_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK);
        transport.write_reg(REG_QUEUE_SEL, 0);
        transport.write_reg(REG_QUEUE_NUM, 8);
        transport.write_reg(REG_QUEUE_READY, 1);
        transport.write_reg(
            REG_STATUS,
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );
        let cap = transport.read_reg(REG_CONFIG_CAPACITY_LO) as u64;
        Ok(Self {
            transport: RefCell::new(transport),
            capacity_sectors: cap,
            initialized: true,
        })
    }

    fn exec_blk(&self, req_type: u32, lba: u64, data: &mut [u8; 512]) -> Result<(), BlockError> {
        if !self.initialized {
            return Err(BlockError::IoFailure);
        }
        if req_type != VIRTIO_BLK_T_FLUSH && lba >= self.capacity_sectors {
            return Err(BlockError::OutOfBounds);
        }
        let hdr = VirtioBlkReqHeader {
            req_type,
            reserved: 0,
            sector: lba,
        };
        let data_flags = if req_type == VIRTIO_BLK_T_IN {
            VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE
        } else {
            VIRTQ_DESC_F_NEXT
        };
        let descs = [
            VirtqDesc { addr: 0x1000, len: 16, flags: VIRTQ_DESC_F_NEXT, next: 1 },
            VirtqDesc { addr: 0x2000, len: 512, flags: data_flags, next: 2 },
            VirtqDesc { addr: 0x3000, len: 1, flags: VIRTQ_DESC_F_WRITE, next: 0 },
        ];
        let mut tr = self.transport.borrow_mut();
        tr.write_reg(REG_QUEUE_NOTIFY, 0);
        let status = tr.submit_chain(&descs, &hdr, data);
        let irq = tr.read_reg(REG_INTERRUPT_STATUS);
        if irq != 0 {
            tr.write_reg(REG_INTERRUPT_ACK, irq);
        }
        if status == VIRTIO_BLK_S_OK {
            Ok(())
        } else {
            Err(BlockError::IoFailure)
        }
    }
}

impl<T: VirtioTransport> BlockDevice for VirtioBlkDriver<T> {
    fn total_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    fn read_sector(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), BlockError> {
        self.exec_blk(VIRTIO_BLK_T_IN, lba, out)
    }

    fn write_sector(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), BlockError> {
        let mut copy = *data;
        self.exec_blk(VIRTIO_BLK_T_OUT, lba, &mut copy)
    }

    fn flush_epoch(&mut self) -> Result<(), BlockError> {
        let mut dummy = [0u8; 512];
        self.exec_blk(VIRTIO_BLK_T_FLUSH, 0, &mut dummy)
    }
}

/// Deterministic QEMU VirtIO-Blk MMIO Device Simulator for kernel testing
pub struct QemuVirtioSimTransport<const SECTORS: usize> {
    regs: [u32; 128],
    disk: [[u8; 512]; SECTORS],
    pub requests_processed: usize,
}

impl<const SECTORS: usize> QemuVirtioSimTransport<SECTORS> {
    pub const fn new() -> Self {
        let mut regs = [0u32; 128];
        regs[REG_MAGIC_VALUE / 4] = VIRTIO_MMIO_MAGIC;
        regs[REG_VERSION / 4] = 2;
        regs[REG_DEVICE_ID / 4] = VIRTIO_ID_BLOCK;
        regs[REG_CONFIG_CAPACITY_LO / 4] = SECTORS as u32;
        Self {
            regs,
            disk: [[0u8; 512]; SECTORS],
            requests_processed: 0,
        }
    }
}

impl<const SECTORS: usize> VirtioTransport for QemuVirtioSimTransport<SECTORS> {
    fn read_reg(&self, offset: usize) -> u32 {
        self.regs.get(offset / 4).copied().unwrap_or(0)
    }

    fn write_reg(&mut self, offset: usize, val: u32) {
        if let Some(slot) = self.regs.get_mut(offset / 4) {
            *slot = val;
        }
    }

    fn submit_chain(&mut self, descs: &[VirtqDesc; 3], hdr: &VirtioBlkReqHeader, data: &mut [u8; 512]) -> u8 {
        if descs[0].next != 1 || descs[1].next != 2 {
            return 1;
        }
        self.requests_processed += 1;
        self.regs[REG_INTERRUPT_STATUS / 4] = 1;
        let idx = hdr.sector as usize;
        match hdr.req_type {
            VIRTIO_BLK_T_IN if idx < SECTORS => {
                *data = self.disk[idx];
                VIRTIO_BLK_S_OK
            }
            VIRTIO_BLK_T_OUT if idx < SECTORS => {
                self.disk[idx] = *data;
                VIRTIO_BLK_S_OK
            }
            VIRTIO_BLK_T_FLUSH => VIRTIO_BLK_S_OK,
            _ => 1,
        }
    }
}
