//! Real Hardware PCIe Bus Scanner (ECAM MMIO + Type-1 Configuration Space)

use crate::arch::serial::{inl, outl};
use crate::hw::acpi::{AcpiDiscovery, EcamRegion};
use crate::mm::frame::hhdm_offset;

const PCI_CONFIG_ADDR_PORT: u16 = 0xCF8;
const PCI_CONFIG_DATA_PORT: u16 = 0xCFC;

pub const MAX_PCI_DEVICES: usize = 64;

#[derive(Copy, Clone, Debug)]
pub struct PciDeviceInfo {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision_id: u8,
    pub header_type: u8,
    pub bar0: u64,
    pub bar0_is_io: bool,
    pub bar0_is_64bit: bool,
    pub bar2: u64,
    pub bar2_is_io: bool,
    pub bar4: u64,
    pub bar4_is_io: bool,
    pub bar4_is_64bit: bool,
    pub ecam_base_phys: u64,
}

impl PciDeviceInfo {
    pub const EMPTY: Self = Self {
        segment: 0,
        bus: 0,
        device: 0,
        function: 0,
        vendor_id: 0xFFFF,
        device_id: 0xFFFF,
        class_code: 0,
        subclass: 0,
        prog_if: 0,
        revision_id: 0,
        header_type: 0,
        bar0: 0,
        bar0_is_io: false,
        bar0_is_64bit: false,
        bar2: 0,
        bar2_is_io: false,
        bar4: 0,
        bar4_is_io: false,
        bar4_is_64bit: false,
        ecam_base_phys: 0,
    };

    #[inline]
    pub const fn is_nvme(&self) -> bool {
        self.class_code == 0x01 && self.subclass == 0x08 && self.prog_if == 0x02
    }

    #[inline]
    pub const fn is_gpu_display(&self) -> bool {
        self.class_code == 0x03
    }

    #[inline]
    pub const fn is_xhci(&self) -> bool {
        self.class_code == 0x0C && self.subclass == 0x03 && self.prog_if == 0x30
    }

    #[inline]
    pub const fn is_nic(&self) -> bool {
        self.class_code == 0x02 && self.subclass == 0x00
    }
}

pub struct PciInventory {
    pub devices: [PciDeviceInfo; MAX_PCI_DEVICES],
    pub count: usize,
    pub nvme_count: usize,
    pub gpu_count: usize,
    pub xhci_count: usize,
    pub nic_count: usize,
}

impl PciInventory {
    pub const fn new() -> Self {
        Self {
            devices: [PciDeviceInfo::EMPTY; MAX_PCI_DEVICES],
            count: 0,
            nvme_count: 0,
            gpu_count: 0,
            xhci_count: 0,
            nic_count: 0,
        }
    }
}

#[inline]
fn ecam_addr(ecam_base: u64, bus: u8, dev: u8, func: u8, offset: u16) -> u64 {
    ecam_base
        + (((bus as u64) & 0xFF) << 20)
        + (((dev as u64) & 0x1F) << 15)
        + (((func as u64) & 0x07) << 12)
        + ((offset as u64) & 0xFFF)
}

pub fn config_read32(ecam_base: Option<u64>, bus: u8, dev: u8, func: u8, offset: u16) -> u32 {
    if let Some(base) = ecam_base {
        let addr = hhdm_offset() + ecam_addr(base, bus, dev, func, offset & !0x3);
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    } else {
        let address: u32 = 0x8000_0000
            | ((bus as u32) << 16)
            | (((dev as u32) & 0x1F) << 11)
            | (((func as u32) & 0x07) << 8)
            | ((offset as u32) & 0xFC);
        unsafe {
            outl(PCI_CONFIG_ADDR_PORT, address);
            inl(PCI_CONFIG_DATA_PORT)
        }
    }
}

pub fn config_write32(ecam_base: Option<u64>, bus: u8, dev: u8, func: u8, offset: u16, value: u32) {
    if let Some(base) = ecam_base {
        let addr = hhdm_offset() + ecam_addr(base, bus, dev, func, offset & !0x3);
        unsafe { core::ptr::write_volatile(addr as *mut u32, value) };
    } else {
        let address: u32 = 0x8000_0000
            | ((bus as u32) << 16)
            | (((dev as u32) & 0x1F) << 11)
            | (((func as u32) & 0x07) << 8)
            | ((offset as u32) & 0xFC);
        unsafe {
            outl(PCI_CONFIG_ADDR_PORT, address);
            outl(PCI_CONFIG_DATA_PORT, value);
        }
    }
}

pub fn scan_pcie_bus(acpi: Option<&AcpiDiscovery>) -> PciInventory {
    let mut inv = PciInventory::new();

    if let Some(acpi_info) = acpi {
        if acpi_info.ecam_count > 0 {
            for i in 0..acpi_info.ecam_count {
                scan_ecam_region(&acpi_info.ecam_regions[i], &mut inv);
            }
            return inv;
        }
    }

    for bus in 0u8..=31 {
        scan_bus(None, 0, bus, &mut inv);
    }
    inv
}

fn scan_ecam_region(region: &EcamRegion, inv: &mut PciInventory) {
    let max_bus = region.end_bus.min(region.start_bus.saturating_add(31));
    for bus in region.start_bus..=max_bus {
        scan_bus(Some(region.base_phys), region.segment, bus, inv);
    }
}

fn decode_bar(ecam: Option<u64>, bus: u8, dev: u8, func: u8, bar_reg_offset: u16) -> (u64, bool, bool) {
    let raw = config_read32(ecam, bus, dev, func, bar_reg_offset);
    if raw == 0 {
        return (0, false, false);
    }
    if (raw & 1) != 0 {
        ((raw & !0x3) as u64, true, false)
    } else {
        let bar_type = (raw >> 1) & 0x3;
        if bar_type == 0x2 {
            let hi = config_read32(ecam, bus, dev, func, bar_reg_offset + 4);
            ((((hi as u64) << 32) | ((raw & !0xF) as u64)), false, true)
        } else {
            ((raw & !0xF) as u64, false, false)
        }
    }
}

fn scan_bus(ecam_base: Option<u64>, segment: u16, bus: u8, inv: &mut PciInventory) {
    for dev in 0u8..32 {
        let id0 = config_read32(ecam_base, bus, dev, 0, 0x00);
        let vendor0 = (id0 & 0xFFFF) as u16;
        if vendor0 == 0xFFFF {
            continue;
        }

        let hdr_reg = config_read32(ecam_base, bus, dev, 0, 0x0C);
        let header_type = ((hdr_reg >> 16) & 0xFF) as u8;
        let max_funcs = if (header_type & 0x80) != 0 { 8 } else { 1 };

        for func in 0u8..max_funcs {
            let id = config_read32(ecam_base, bus, dev, func, 0x00);
            let vendor_id = (id & 0xFFFF) as u16;
            if vendor_id == 0xFFFF {
                continue;
            }
            let device_id = ((id >> 16) & 0xFFFF) as u16;
            let class_reg = config_read32(ecam_base, bus, dev, func, 0x08);
            let class_code = ((class_reg >> 24) & 0xFF) as u8;
            let subclass = ((class_reg >> 16) & 0xFF) as u8;
            let prog_if = ((class_reg >> 8) & 0xFF) as u8;
            let revision_id = (class_reg & 0xFF) as u8;
            let fn_hdr = ((config_read32(ecam_base, bus, dev, func, 0x0C) >> 16) & 0xFF) as u8;

            let (bar0, bar0_is_io, bar0_is_64) = if (fn_hdr & 0x7F) == 0 {
                decode_bar(ecam_base, bus, dev, func, 0x10)
            } else {
                (0, false, false)
            };
            let (bar2, bar2_is_io, _) = if (fn_hdr & 0x7F) == 0 {
                decode_bar(ecam_base, bus, dev, func, 0x18)
            } else {
                (0, false, false)
            };
            let (bar4, bar4_is_io, bar4_is_64) = if (fn_hdr & 0x7F) == 0 {
                decode_bar(ecam_base, bus, dev, func, 0x20)
            } else {
                (0, false, false)
            };

            let info = PciDeviceInfo {
                segment,
                bus,
                device: dev,
                function: func,
                vendor_id,
                device_id,
                class_code,
                subclass,
                prog_if,
                revision_id,
                header_type: fn_hdr,
                bar0,
                bar0_is_io,
                bar0_is_64bit: bar0_is_64,
                bar2,
                bar2_is_io,
                bar4,
                bar4_is_io,
                bar4_is_64bit: bar4_is_64,
                ecam_base_phys: ecam_base.unwrap_or(0),
            };

            if info.is_nvme() {
                inv.nvme_count += 1;
            }
            if info.is_gpu_display() {
                inv.gpu_count += 1;
            }
            if info.is_xhci() {
                inv.xhci_count += 1;
            }
            if info.is_nic() {
                inv.nic_count += 1;
            }
            if inv.count < MAX_PCI_DEVICES {
                inv.devices[inv.count] = info;
                inv.count += 1;
            }
        }
    }
}

pub fn enable_pci_bus_master_mmio(dev: &PciDeviceInfo) {
    let ecam = if dev.ecam_base_phys != 0 {
        Some(dev.ecam_base_phys)
    } else {
        None
    };
    let cmd = config_read32(ecam, dev.bus, dev.device, dev.function, 0x04);
    let updated = cmd | (1 << 0) | (1 << 1) | (1 << 2); // IO + Memory + Bus Master
    config_write32(ecam, dev.bus, dev.device, dev.function, 0x04, updated);
}
