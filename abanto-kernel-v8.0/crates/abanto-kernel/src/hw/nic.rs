//! Real Hardware PCIe NIC Driver (Intel e1000/e1000e, Realtek RTL8169/8168, VirtIO-Net)
//!
//! Binds hardware TX/RX DMA descriptor rings directly to the zero-copy `AsutraNetRing`
//! shared with `abanto-os.aos` for Distributed Kernel Mesh networking.

use crate::arch::serial::{inb, inl, outb, outl};
use crate::hw::pcie::{enable_pci_bus_master_mmio, PciDeviceInfo};
use crate::mm::frame::{alloc_contiguous_frames, alloc_frame, hhdm_offset};
use abanto_abi::net_ring::{AsutraNetRing, NicDriverKind, MAX_ETH_FRAME_BYTES};
use core::mem::size_of;
use core::sync::atomic::{fence, AtomicBool, Ordering};

const NIC_DESC_COUNT: usize = 16;

// ---------------- Intel e1000 / e1000e Descriptors & Registers ----------------
#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct E1000RxDesc {
    addr: u64,
    length: u16,
    checksum: u16,
    status: u8,
    errors: u8,
    special: u16,
}

#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct E1000TxDesc {
    addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
}

// ---------------- Realtek RTL8169 Descriptors ----------------
#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct Rtl8169Desc {
    opts1: u32,
    opts2: u32,
    addr: u64,
}

// ---------------- VirtIO-Net Legacy Virtqueue ----------------
#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; NIC_DESC_COUNT],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; NIC_DESC_COUNT],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtioNetHdr {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
}

#[derive(Copy, Clone)]
enum NicBackend {
    IntelE1000e {
        mmio_virt: u64,
        rx_descs_phys: u64,
        tx_descs_phys: u64,
        rx_bufs_phys: [u64; NIC_DESC_COUNT],
        tx_bufs_phys: [u64; NIC_DESC_COUNT],
        rx_cur: usize,
        tx_cur: usize,
    },
    RealtekRtl8169 {
        mmio_virt: u64,
        rx_descs_phys: u64,
        tx_descs_phys: u64,
        rx_bufs_phys: [u64; NIC_DESC_COUNT],
        tx_bufs_phys: [u64; NIC_DESC_COUNT],
        rx_cur: usize,
        tx_cur: usize,
    },
    VirtioNet {
        io_base: u16,
        rx_vq_phys: u64,
        tx_vq_phys: u64,
        rx_bufs_phys: [u64; NIC_DESC_COUNT],
        tx_bufs_phys: [u64; NIC_DESC_COUNT],
        rx_last_used: u16,
        tx_cur: usize,
    },
}

pub struct NicController {
    pub kind: NicDriverKind,
    pub mac: [u8; 6],
    pub link_up: bool,
    backend: NicBackend,
}

static NIC_LOCK: AtomicBool = AtomicBool::new(false);
static mut PRIMARY_NIC: Option<NicController> = None;
static mut NET_RING_PHYS: u64 = 0;
static mut NET_RING_PAGES: usize = 0;

#[inline]
unsafe fn mmio_r32(base: u64, off: usize) -> u32 {
    unsafe { core::ptr::read_volatile((base + off as u64) as *const u32) }
}

#[inline]
unsafe fn mmio_w32(base: u64, off: usize, val: u32) {
    unsafe { core::ptr::write_volatile((base + off as u64) as *mut u32, val) };
}

#[inline]
unsafe fn mmio_r8(base: u64, off: usize) -> u8 {
    unsafe { core::ptr::read_volatile((base + off as u64) as *const u8) }
}

#[inline]
unsafe fn mmio_w8(base: u64, off: usize, val: u8) {
    unsafe { core::ptr::write_volatile((base + off as u64) as *mut u8, val) };
}

#[inline]
unsafe fn outw(port: u16, val: u16) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (port, val);
}

#[inline]
unsafe fn inw(port: u16) -> u16 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let val: u16;
        core::arch::asm!("in ax, dx", out("ax") val, in("dx") port, options(nomem, nostack, preserves_flags));
        val
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = port;
        0
    }
}

pub fn init_net_ring_pages() -> Option<(u64, usize)> {
    let bytes = size_of::<AsutraNetRing>();
    let pages = (bytes + 4095) / 4096;
    let phys = alloc_contiguous_frames(pages)?;
    let hhdm = hhdm_offset();
    unsafe {
        let ring = &mut *((hhdm + phys) as *mut AsutraNetRing);
        ring.init_in_place(NicDriverKind::None, [0; 6], false);
        NET_RING_PHYS = phys;
        NET_RING_PAGES = pages;
    }
    Some((phys, pages))
}

pub fn net_ring_region() -> Option<(u64, usize)> {
    unsafe {
        if NET_RING_PHYS != 0 {
            Some((NET_RING_PHYS, NET_RING_PAGES))
        } else {
            None
        }
    }
}

impl NicController {
    pub fn init_from_pci(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        enable_pci_bus_master_mmio(dev);
        match dev.vendor_id {
            0x8086 => Self::init_e1000e(dev),
            0x10EC => Self::init_rtl8169(dev),
            0x1AF4 => Self::init_virtio_net(dev),
            _ => Err("Unsupported PCIe NIC vendor"),
        }
    }

    fn alloc_desc_buffers() -> Result<([u64; NIC_DESC_COUNT], [u64; NIC_DESC_COUNT]), &'static str> {
        let mut rx_bufs = [0u64; NIC_DESC_COUNT];
        let mut tx_bufs = [0u64; NIC_DESC_COUNT];
        for i in 0..NIC_DESC_COUNT {
            rx_bufs[i] = alloc_frame().ok_or("OOM NIC RX frame")?;
            tx_bufs[i] = alloc_frame().ok_or("OOM NIC TX frame")?;
        }
        Ok((rx_bufs, tx_bufs))
    }

    fn init_e1000e(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        if dev.bar0 == 0 || dev.bar0_is_io {
            return Err("e1000e MMIO BAR0 unavailable");
        }
        let hhdm = hhdm_offset();
        let mmio = hhdm + dev.bar0;
        let rx_descs_phys = alloc_frame().ok_or("OOM e1000 RX ring")?;
        let tx_descs_phys = alloc_frame().ok_or("OOM e1000 TX ring")?;
        let (rx_bufs_phys, tx_bufs_phys) = Self::alloc_desc_buffers()?;

        let mut mac = [0u8; 6];
        unsafe {
            // Reset CTRL.RST (bit 26)
            let ctrl = mmio_r32(mmio, 0x0000);
            mmio_w32(mmio, 0x0000, ctrl | (1 << 26));
            for _ in 0..200_000 {
                if (mmio_r32(mmio, 0x0000) & (1 << 26)) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            mmio_w32(mmio, 0x00D8, 0xFFFF_FFFF); // IMC disable interrupts
            mmio_w32(mmio, 0x0000, mmio_r32(mmio, 0x0000) | (1 << 6)); // SLU (Set Link Up)

            let ral = mmio_r32(mmio, 0x5400);
            let rah = mmio_r32(mmio, 0x5404);
            mac[0] = (ral & 0xFF) as u8;
            mac[1] = ((ral >> 8) & 0xFF) as u8;
            mac[2] = ((ral >> 16) & 0xFF) as u8;
            mac[3] = ((ral >> 24) & 0xFF) as u8;
            mac[4] = (rah & 0xFF) as u8;
            mac[5] = ((rah >> 8) & 0xFF) as u8;

            let rx_ring = (hhdm + rx_descs_phys) as *mut E1000RxDesc;
            let tx_ring = (hhdm + tx_descs_phys) as *mut E1000TxDesc;
            for i in 0..NIC_DESC_COUNT {
                core::ptr::write_volatile(
                    rx_ring.add(i),
                    E1000RxDesc {
                        addr: rx_bufs_phys[i],
                        length: 0,
                        checksum: 0,
                        status: 0,
                        errors: 0,
                        special: 0,
                    },
                );
                core::ptr::write_volatile(
                    tx_ring.add(i),
                    E1000TxDesc {
                        addr: tx_bufs_phys[i],
                        length: 0,
                        cso: 0,
                        cmd: 0,
                        status: 1, // DD
                        css: 0,
                        special: 0,
                    },
                );
            }

            // Program RX Descriptor Ring
            mmio_w32(mmio, 0x2800, rx_descs_phys as u32);
            mmio_w32(mmio, 0x2804, (rx_descs_phys >> 32) as u32);
            mmio_w32(mmio, 0x2808, (NIC_DESC_COUNT * size_of::<E1000RxDesc>()) as u32);
            mmio_w32(mmio, 0x2810, 0);
            mmio_w32(mmio, 0x2818, (NIC_DESC_COUNT - 1) as u32);

            // Program TX Descriptor Ring
            mmio_w32(mmio, 0x3800, tx_descs_phys as u32);
            mmio_w32(mmio, 0x3804, (tx_descs_phys >> 32) as u32);
            mmio_w32(mmio, 0x3808, (NIC_DESC_COUNT * size_of::<E1000TxDesc>()) as u32);
            mmio_w32(mmio, 0x3810, 0);
            mmio_w32(mmio, 0x3818, 0);

            // Enable RX (EN | BAM | SECRC) & TX (EN | PSP)
            mmio_w32(mmio, 0x0100, (1 << 1) | (1 << 15) | (1 << 26));
            mmio_w32(mmio, 0x0400, (1 << 1) | (1 << 3) | (0x10 << 4) | (0x40 << 12));
        }

        let link_up = unsafe { (mmio_r32(mmio, 0x0008) & (1 << 1)) != 0 };
        Ok(Self {
            kind: NicDriverKind::IntelE1000e,
            mac,
            link_up,
            backend: NicBackend::IntelE1000e {
                mmio_virt: mmio,
                rx_descs_phys,
                tx_descs_phys,
                rx_bufs_phys,
                tx_bufs_phys,
                rx_cur: 0,
                tx_cur: 0,
            },
        })
    }

    fn init_rtl8169(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        let mmio_phys = if dev.bar2 != 0 && !dev.bar2_is_io {
            dev.bar2
        } else if dev.bar0 != 0 && !dev.bar0_is_io {
            dev.bar0
        } else {
            return Err("RTL8169 MMIO BAR unavailable");
        };
        let hhdm = hhdm_offset();
        let mmio = hhdm + mmio_phys;
        let rx_descs_phys = alloc_frame().ok_or("OOM RTL RX ring")?;
        let tx_descs_phys = alloc_frame().ok_or("OOM RTL TX ring")?;
        let (rx_bufs_phys, tx_bufs_phys) = Self::alloc_desc_buffers()?;

        let mut mac = [0u8; 6];
        unsafe {
            // Soft Reset (Cmd 0x37 bit 4 = 0x10)
            mmio_w8(mmio, 0x37, 0x10);
            for _ in 0..200_000 {
                if (mmio_r8(mmio, 0x37) & 0x10) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }

            for (i, byte) in mac.iter_mut().enumerate() {
                *byte = mmio_r8(mmio, i);
            }

            let rx_ring = (hhdm + rx_descs_phys) as *mut Rtl8169Desc;
            let tx_ring = (hhdm + tx_descs_phys) as *mut Rtl8169Desc;
            for i in 0..NIC_DESC_COUNT {
                let eor = if i + 1 == NIC_DESC_COUNT { 1u32 << 30 } else { 0 };
                core::ptr::write_volatile(
                    rx_ring.add(i),
                    Rtl8169Desc {
                        opts1: (1u32 << 31) | eor | (MAX_ETH_FRAME_BYTES as u32),
                        opts2: 0,
                        addr: rx_bufs_phys[i],
                    },
                );
                core::ptr::write_volatile(
                    tx_ring.add(i),
                    Rtl8169Desc {
                        opts1: eor,
                        opts2: 0,
                        addr: tx_bufs_phys[i],
                    },
                );
            }

            mmio_w8(mmio, 0x50, 0xC0); // Unlock config registers
            mmio_w32(mmio, 0xE4, rx_descs_phys as u32);
            mmio_w32(mmio, 0xE8, (rx_descs_phys >> 32) as u32);
            mmio_w32(mmio, 0x20, tx_descs_phys as u32);
            mmio_w32(mmio, 0x24, (tx_descs_phys >> 32) as u32);
            mmio_w32(mmio, 0x44, 0x0000_E70F); // RxConfig: Accept Broadcast/Multicast/PhysMatch
            mmio_w32(mmio, 0x40, 0x0300_0700); // TxConfig
            mmio_w8(mmio, 0x37, 0x0C); // Enable TE + RE
            mmio_w8(mmio, 0x50, 0x00); // Lock config registers
        }

        let link_up = unsafe { (mmio_r8(mmio, 0x6C) & (1 << 1)) != 0 };
        Ok(Self {
            kind: NicDriverKind::RealtekRtl8169,
            mac,
            link_up,
            backend: NicBackend::RealtekRtl8169 {
                mmio_virt: mmio,
                rx_descs_phys,
                tx_descs_phys,
                rx_bufs_phys,
                tx_bufs_phys,
                rx_cur: 0,
                tx_cur: 0,
            },
        })
    }

    fn init_virtio_net(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        if dev.bar0 == 0 || !dev.bar0_is_io {
            return Err("VirtIO-Net Legacy IO BAR0 unavailable");
        }
        let io = dev.bar0 as u16;
        let rx_vq_phys = alloc_contiguous_frames(2).ok_or("OOM VirtIO RX vq")?;
        let tx_vq_phys = alloc_contiguous_frames(2).ok_or("OOM VirtIO TX vq")?;
        let (rx_bufs_phys, tx_bufs_phys) = Self::alloc_desc_buffers()?;

        let mut mac = [0u8; 6];
        let hhdm = hhdm_offset();
        unsafe {
            outb(io + 0x12, 0); // Reset
            outb(io + 0x12, 1 | 2); // ACKNOWLEDGE | DRIVER
            let _feats = inl(io + 0x00);
            outl(io + 0x04, 1 << 5); // Negotiate VIRTIO_NET_F_MAC

            for (i, b) in mac.iter_mut().enumerate() {
                *b = inb(io + 0x14 + i as u16);
            }

            // Configure Queue 0 (RX)
            outw(io + 0x0E, 0);
            outl(io + 0x08, (rx_vq_phys >> 12) as u32);

            let rx_desc = (hhdm + rx_vq_phys) as *mut VirtqDesc;
            let rx_avail = (hhdm + rx_vq_phys + (NIC_DESC_COUNT * size_of::<VirtqDesc>()) as u64) as *mut VirtqAvail;
            for i in 0..NIC_DESC_COUNT {
                core::ptr::write_volatile(
                    rx_desc.add(i),
                    VirtqDesc {
                        addr: rx_bufs_phys[i],
                        len: (size_of::<VirtioNetHdr>() + MAX_ETH_FRAME_BYTES) as u32,
                        flags: 2, // VRING_DESC_F_WRITE
                        next: 0,
                    },
                );
                (*rx_avail).ring[i] = i as u16;
            }
            (*rx_avail).idx = NIC_DESC_COUNT as u16;

            // Configure Queue 1 (TX)
            outw(io + 0x0E, 1);
            outl(io + 0x08, (tx_vq_phys >> 12) as u32);

            outb(io + 0x12, 1 | 2 | 4); // DRIVER_OK
            outw(io + 0x10, 0); // Notify RX queue 0
        }

        Ok(Self {
            kind: NicDriverKind::VirtioNet,
            mac,
            link_up: true,
            backend: NicBackend::VirtioNet {
                io_base: io,
                rx_vq_phys,
                tx_vq_phys,
                rx_bufs_phys,
                tx_bufs_phys,
                rx_last_used: 0,
                tx_cur: 0,
            },
        })
    }

    fn transmit_frame(&mut self, frame: &[u8]) {
        if frame.is_empty() || frame.len() > MAX_ETH_FRAME_BYTES {
            return;
        }
        let hhdm = hhdm_offset();
        match &mut self.backend {
            NicBackend::IntelE1000e {
                mmio_virt,
                tx_descs_phys,
                tx_bufs_phys,
                tx_cur,
                ..
            } => unsafe {
                let idx = *tx_cur;
                let buf = (hhdm + tx_bufs_phys[idx]) as *mut u8;
                core::ptr::copy_nonoverlapping(frame.as_ptr(), buf, frame.len());
                let desc = ((hhdm + *tx_descs_phys) as *mut E1000TxDesc).add(idx);
                core::ptr::write_volatile(
                    desc,
                    E1000TxDesc {
                        addr: tx_bufs_phys[idx],
                        length: frame.len() as u16,
                        cso: 0,
                        cmd: (1 << 0) | (1 << 1) | (1 << 3), // EOP | IFCS | RS
                        status: 0,
                        css: 0,
                        special: 0,
                    },
                );
                *tx_cur = (idx + 1) % NIC_DESC_COUNT;
                fence(Ordering::SeqCst);
                mmio_w32(*mmio_virt, 0x3818, *tx_cur as u32);
            },
            NicBackend::RealtekRtl8169 {
                mmio_virt,
                tx_descs_phys,
                tx_bufs_phys,
                tx_cur,
                ..
            } => unsafe {
                let idx = *tx_cur;
                let buf = (hhdm + tx_bufs_phys[idx]) as *mut u8;
                core::ptr::copy_nonoverlapping(frame.as_ptr(), buf, frame.len());
                let eor = if idx + 1 == NIC_DESC_COUNT { 1u32 << 30 } else { 0 };
                let desc = ((hhdm + *tx_descs_phys) as *mut Rtl8169Desc).add(idx);
                core::ptr::write_volatile(
                    desc,
                    Rtl8169Desc {
                        opts1: (1u32 << 31) | eor | (1 << 29) | (1 << 28) | (frame.len() as u32),
                        opts2: 0,
                        addr: tx_bufs_phys[idx],
                    },
                );
                *tx_cur = (idx + 1) % NIC_DESC_COUNT;
                fence(Ordering::SeqCst);
                mmio_w8(*mmio_virt, 0x38, 0x40); // TpPoll.NPQ
            },
            NicBackend::VirtioNet {
                io_base,
                tx_vq_phys,
                tx_bufs_phys,
                tx_cur,
                ..
            } => unsafe {
                let idx = *tx_cur;
                let hdr_len = size_of::<VirtioNetHdr>();
                let buf = (hhdm + tx_bufs_phys[idx]) as *mut u8;
                core::ptr::write_bytes(buf, 0, hdr_len);
                core::ptr::copy_nonoverlapping(frame.as_ptr(), buf.add(hdr_len), frame.len());

                let tx_desc = (hhdm + *tx_vq_phys) as *mut VirtqDesc;
                let tx_avail = (hhdm + *tx_vq_phys + (NIC_DESC_COUNT * size_of::<VirtqDesc>()) as u64) as *mut VirtqAvail;
                core::ptr::write_volatile(
                    tx_desc.add(idx),
                    VirtqDesc {
                        addr: tx_bufs_phys[idx],
                        len: (hdr_len + frame.len()) as u32,
                        flags: 0,
                        next: 0,
                    },
                );
                let avail_idx = (*tx_avail).idx;
                (*tx_avail).ring[(avail_idx as usize) % NIC_DESC_COUNT] = idx as u16;
                fence(Ordering::SeqCst);
                (*tx_avail).idx = avail_idx.wrapping_add(1);
                *tx_cur = (idx + 1) % NIC_DESC_COUNT;
                outw(*io_base + 0x10, 1); // Notify TX queue 1
            },
        }
    }

    fn poll_rx_into_ring(&mut self, net_ring: &AsutraNetRing) -> usize {
        let hhdm = hhdm_offset();
        let mut received = 0usize;

        match &mut self.backend {
            NicBackend::IntelE1000e {
                mmio_virt,
                rx_descs_phys,
                rx_bufs_phys,
                rx_cur,
                ..
            } => unsafe {
                for _ in 0..NIC_DESC_COUNT {
                    let idx = *rx_cur;
                    let desc_ptr = ((hhdm + *rx_descs_phys) as *mut E1000RxDesc).add(idx);
                    let desc = core::ptr::read_volatile(desc_ptr);
                    if (desc.status & 1) == 0 {
                        break;
                    }
                    let len = (desc.length as usize).min(MAX_ETH_FRAME_BYTES);
                    let pkt = core::slice::from_raw_parts((hhdm + rx_bufs_phys[idx]) as *const u8, len);
                    let _ = net_ring.try_push_rx(pkt);
                    core::ptr::write_volatile(
                        desc_ptr,
                        E1000RxDesc {
                            addr: rx_bufs_phys[idx],
                            length: 0,
                            checksum: 0,
                            status: 0,
                            errors: 0,
                            special: 0,
                        },
                    );
                    mmio_w32(*mmio_virt, 0x2818, idx as u32);
                    *rx_cur = (idx + 1) % NIC_DESC_COUNT;
                    received += 1;
                }
            },
            NicBackend::RealtekRtl8169 {
                rx_descs_phys,
                rx_bufs_phys,
                rx_cur,
                ..
            } => unsafe {
                for _ in 0..NIC_DESC_COUNT {
                    let idx = *rx_cur;
                    let desc_ptr = ((hhdm + *rx_descs_phys) as *mut Rtl8169Desc).add(idx);
                    let desc = core::ptr::read_volatile(desc_ptr);
                    if (desc.opts1 & (1u32 << 31)) != 0 {
                        break;
                    }
                    let len = ((desc.opts1 & 0x3FFF) as usize).min(MAX_ETH_FRAME_BYTES);
                    let pkt = core::slice::from_raw_parts((hhdm + rx_bufs_phys[idx]) as *const u8, len);
                    let _ = net_ring.try_push_rx(pkt);
                    let eor = if idx + 1 == NIC_DESC_COUNT { 1u32 << 30 } else { 0 };
                    core::ptr::write_volatile(
                        desc_ptr,
                        Rtl8169Desc {
                            opts1: (1u32 << 31) | eor | (MAX_ETH_FRAME_BYTES as u32),
                            opts2: 0,
                            addr: rx_bufs_phys[idx],
                        },
                    );
                    *rx_cur = (idx + 1) % NIC_DESC_COUNT;
                    received += 1;
                }
            },
            NicBackend::VirtioNet {
                io_base,
                rx_vq_phys,
                rx_bufs_phys,
                rx_last_used,
                ..
            } => unsafe {
                let rx_avail = (hhdm + *rx_vq_phys + (NIC_DESC_COUNT * size_of::<VirtqDesc>()) as u64) as *mut VirtqAvail;
                let rx_used = (hhdm + *rx_vq_phys + 4096) as *const VirtqUsed;
                let used_idx = core::ptr::read_volatile(&(*rx_used).idx);
                while *rx_last_used != used_idx {
                    let elem = (*rx_used).ring[(*rx_last_used as usize) % NIC_DESC_COUNT];
                    let desc_id = (elem.id as usize) % NIC_DESC_COUNT;
                    let hdr_len = size_of::<VirtioNetHdr>();
                    let total_len = elem.len as usize;
                    if total_len > hdr_len {
                        let pkt_len = (total_len - hdr_len).min(MAX_ETH_FRAME_BYTES);
                        let pkt = core::slice::from_raw_parts(
                            ((hhdm + rx_bufs_phys[desc_id]) as *const u8).add(hdr_len),
                            pkt_len,
                        );
                        let _ = net_ring.try_push_rx(pkt);
                    }
                    let avail_i = (*rx_avail).idx;
                    (*rx_avail).ring[(avail_i as usize) % NIC_DESC_COUNT] = desc_id as u16;
                    (*rx_avail).idx = avail_i.wrapping_add(1);
                    *rx_last_used = rx_last_used.wrapping_add(1);
                    received += 1;
                }
                if received > 0 {
                    outw(*io_base + 0x10, 0);
                }
            },
        }

        received
    }
}

pub fn register_primary_nic(ctrl: NicController) {
    unsafe {
        if NET_RING_PHYS != 0 {
            let ring = &mut *((hhdm_offset() + NET_RING_PHYS) as *mut AsutraNetRing);
            ring.init_in_place(ctrl.kind, ctrl.mac, ctrl.link_up);
        }
        PRIMARY_NIC = Some(ctrl);
    }
}

/// Flushes pending TX frames from `AsutraNetRing` to PCIe NIC DMA and polls RX frames.
pub fn kick_and_poll_nic() -> usize {
    if NIC_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return 0;
    }

    let mut total = 0usize;
    unsafe {
        if NET_RING_PHYS != 0 {
            let net_ring = &*((hhdm_offset() + NET_RING_PHYS) as *const AsutraNetRing);
            if let Some(ctrl) = (*core::ptr::addr_of_mut!(PRIMARY_NIC)).as_mut() {
                let mut tx_buf = [0u8; MAX_ETH_FRAME_BYTES];
                while let Some(len) = net_ring.try_pop_tx(&mut tx_buf) {
                    ctrl.transmit_frame(&tx_buf[..len]);
                    total += 1;
                }
                total += ctrl.poll_rx_into_ring(net_ring);
            }
        }
    }

    NIC_LOCK.store(false, Ordering::Release);
    total
}
