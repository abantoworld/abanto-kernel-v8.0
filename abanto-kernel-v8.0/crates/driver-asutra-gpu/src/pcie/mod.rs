//! Safe PCIe Configuration Space & Capability List Inspector (`#![no_std]`, zero heap)
//!
//! Probes Vendor ID, Device ID, Revision ID, BARs, and PCI Capability Linked Lists
//! (including VirtIO Vendor-Specific PCI Capabilities `0x09`) before enabling any
//! vendor-specific register layout.

use core::arch::asm;

const PCI_CFG_ADDR: u16 = 0xCF8;
const PCI_CFG_DATA: u16 = 0xCFC;

pub const PCI_CAP_ID_PM: u8 = 0x01;
pub const PCI_CAP_ID_MSI: u8 = 0x05;
pub const PCI_CAP_ID_VENDOR_SPECIFIC: u8 = 0x09;
pub const PCI_CAP_ID_PCIE: u8 = 0x10;
pub const PCI_CAP_ID_MSIX: u8 = 0x11;

pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

#[derive(Copy, Clone, Debug)]
pub struct VirtioCapRegion {
    pub valid: bool,
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
    pub notify_off_multiplier: u32,
}

impl VirtioCapRegion {
    pub const EMPTY: Self = Self {
        valid: false,
        bar: 0,
        offset: 0,
        length: 0,
        notify_off_multiplier: 0,
    };
}

#[derive(Copy, Clone, Debug)]
pub struct PciProbeSummary {
    pub vendor_id: u16,
    pub device_id: u16,
    pub revision_id: u8,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub has_cap_list: bool,
    pub has_pcie_cap: bool,
    pub has_msi: bool,
    pub has_msix: bool,
    pub virtio_common: VirtioCapRegion,
    pub virtio_notify: VirtioCapRegion,
    pub virtio_isr: VirtioCapRegion,
    pub virtio_device: VirtioCapRegion,
}

impl PciProbeSummary {
    pub const EMPTY: Self = Self {
        vendor_id: 0xFFFF,
        device_id: 0xFFFF,
        revision_id: 0,
        class_code: 0,
        subclass: 0,
        prog_if: 0,
        has_cap_list: false,
        has_pcie_cap: false,
        has_msi: false,
        has_msix: false,
        virtio_common: VirtioCapRegion::EMPTY,
        virtio_notify: VirtioCapRegion::EMPTY,
        virtio_isr: VirtioCapRegion::EMPTY,
        virtio_device: VirtioCapRegion::EMPTY,
    };
}

#[inline]
unsafe fn outl(port: u16, val: u32) {
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inl(port: u16) -> u32 {
    let val: u32;
    unsafe {
        asm!("in eax, dx", out("eax") val, in("dx") port, options(nomem, nostack, preserves_flags));
    }
    val
}

pub fn pci_read32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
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

#[inline]
pub fn pci_read8(bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
    let dword = pci_read32(bus, dev, func, offset & !0x3);
    ((dword >> ((offset & 0x3) * 8)) & 0xFF) as u8
}

/// Walks the PCI Configuration Space capability linked list safely (bounded at 48 iterations
/// to prevent infinite cycles on malformed hardware) and extracts standard + VirtIO regions.
pub fn probe_pci_device(bus: u8, dev: u8, func: u8) -> PciProbeSummary {
    let mut summary = PciProbeSummary::EMPTY;
    let id = pci_read32(bus, dev, func, 0x00);
    let vendor_id = (id & 0xFFFF) as u16;
    if vendor_id == 0xFFFF {
        return summary;
    }
    summary.vendor_id = vendor_id;
    summary.device_id = ((id >> 16) & 0xFFFF) as u16;

    let class_reg = pci_read32(bus, dev, func, 0x08);
    summary.revision_id = (class_reg & 0xFF) as u8;
    summary.prog_if = ((class_reg >> 8) & 0xFF) as u8;
    summary.subclass = ((class_reg >> 16) & 0xFF) as u8;
    summary.class_code = ((class_reg >> 24) & 0xFF) as u8;

    let status = ((pci_read32(bus, dev, func, 0x04) >> 16) & 0xFFFF) as u16;
    if (status & (1 << 4)) == 0 {
        return summary;
    }
    summary.has_cap_list = true;

    let mut ptr = pci_read8(bus, dev, func, 0x34) & !0x3;
    let mut steps = 0usize;
    while ptr >= 0x40 && ptr <= 0xFC && steps < 48 {
        steps += 1;
        let cap_id = pci_read8(bus, dev, func, ptr);
        let next = pci_read8(bus, dev, func, ptr.wrapping_add(1)) & !0x3;
        match cap_id {
            PCI_CAP_ID_MSI => summary.has_msi = true,
            PCI_CAP_ID_PCIE => summary.has_pcie_cap = true,
            PCI_CAP_ID_MSIX => summary.has_msix = true,
            PCI_CAP_ID_VENDOR_SPECIFIC if vendor_id == 0x1AF4 => {
                let cap_len = pci_read8(bus, dev, func, ptr.wrapping_add(2));
                if cap_len >= 16 {
                    let cfg_type = pci_read8(bus, dev, func, ptr.wrapping_add(3));
                    let bar = pci_read8(bus, dev, func, ptr.wrapping_add(4));
                    let offset = pci_read32(bus, dev, func, ptr.wrapping_add(8));
                    let length = pci_read32(bus, dev, func, ptr.wrapping_add(12));
                    let mult = if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG && cap_len >= 20 {
                        pci_read32(bus, dev, func, ptr.wrapping_add(16))
                    } else {
                        0
                    };
                    let region = VirtioCapRegion {
                        valid: true,
                        bar,
                        offset,
                        length,
                        notify_off_multiplier: mult,
                    };
                    match cfg_type {
                        VIRTIO_PCI_CAP_COMMON_CFG => summary.virtio_common = region,
                        VIRTIO_PCI_CAP_NOTIFY_CFG => summary.virtio_notify = region,
                        VIRTIO_PCI_CAP_ISR_CFG => summary.virtio_isr = region,
                        VIRTIO_PCI_CAP_DEVICE_CFG => summary.virtio_device = region,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
    }

    summary
}
