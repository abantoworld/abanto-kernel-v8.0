//! Intel GPU Hardware Probe (`0x8086`, `#![no_std]`, zero heap)
//!
//! Strictly verifies PCI Vendor ID, Device ID generation family, Revision ID,
//! and PCI capability list before advertising any hardware capability. Never
//! assumes a hardcoded BAR0 register layout from Vendor ID alone.

use crate::pcie::PciProbeSummary;
use abanto_abi::gdi::GdiCapabilities;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IntelGen {
    Unsupported,
    Gen9Skylake,
    Gen11IceLake,
    Gen12Xe,
}

#[derive(Copy, Clone, Debug)]
pub struct IntelGpuProbe {
    pub matched: bool,
    pub verified: bool,
    pub gen: IntelGen,
    pub device_id: u16,
    pub revision_id: u8,
    pub caps: GdiCapabilities,
}

impl IntelGpuProbe {
    pub const UNSUPPORTED: Self = Self {
        matched: false,
        verified: false,
        gen: IntelGen::Unsupported,
        device_id: 0xFFFF,
        revision_id: 0,
        caps: GdiCapabilities::NONE,
    };
}

pub fn probe_intel_gpu(pci: &PciProbeSummary, mmio_vaddr: u64) -> IntelGpuProbe {
    if pci.vendor_id != 0x8086 || pci.class_code != 0x03 {
        return IntelGpuProbe::UNSUPPORTED;
    }

    let gen = match pci.device_id & 0xFF00 {
        0x1900 | 0x3E00 | 0x5900 => IntelGen::Gen9Skylake,
        0x8A00 => IntelGen::Gen11IceLake,
        0x4600 | 0x4C00 | 0x9A00 | 0xA700 | 0x5600 | 0xE200 => IntelGen::Gen12Xe,
        _ => IntelGen::Unsupported,
    };

    // Only expose hardware flags if PCIe/MSI capabilities + BAR0 MMIO + known device family match
    let verified = gen != IntelGen::Unsupported
        && pci.has_cap_list
        && (pci.has_pcie_cap || pci.has_msi || pci.has_msix)
        && mmio_vaddr != 0
        && pci.revision_id != 0xFF;

    let caps = if verified {
        GdiCapabilities(GdiCapabilities::DIRECT_SCANOUT.0 | GdiCapabilities::VSYNC.0)
    } else {
        GdiCapabilities::NONE
    };

    IntelGpuProbe {
        matched: true,
        verified,
        gen,
        device_id: pci.device_id,
        revision_id: pci.revision_id,
        caps,
    }
}
