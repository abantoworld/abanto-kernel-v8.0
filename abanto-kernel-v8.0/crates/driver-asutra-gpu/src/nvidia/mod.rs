//! NVIDIA GPU Hardware Probe (`0x10DE`, `#![no_std]`, zero heap)
//!
//! Verifies Vendor ID, Device ID family, Revision ID, and PCIe/MSI-X capabilities
//! before advertising hardware flags. Never touches undocumented BAR0 registers blindly.

use crate::pcie::PciProbeSummary;
use abanto_abi::gdi::GdiCapabilities;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NvidiaArch {
    Unsupported,
    Turing,
    Ampere,
    AdaLovelace,
}

#[derive(Copy, Clone, Debug)]
pub struct NvidiaGpuProbe {
    pub matched: bool,
    pub verified: bool,
    pub arch: NvidiaArch,
    pub device_id: u16,
    pub revision_id: u8,
    pub caps: GdiCapabilities,
}

impl NvidiaGpuProbe {
    pub const UNSUPPORTED: Self = Self {
        matched: false,
        verified: false,
        arch: NvidiaArch::Unsupported,
        device_id: 0xFFFF,
        revision_id: 0,
        caps: GdiCapabilities::NONE,
    };
}

pub fn probe_nvidia_gpu(pci: &PciProbeSummary, mmio_vaddr: u64) -> NvidiaGpuProbe {
    if pci.vendor_id != 0x10DE || pci.class_code != 0x03 {
        return NvidiaGpuProbe::UNSUPPORTED;
    }

    let arch = match pci.device_id & 0xFF00 {
        0x1E00 | 0x1F00 | 0x2100 => NvidiaArch::Turing,
        0x2200 | 0x2400 | 0x2500 => NvidiaArch::Ampere,
        0x2600 | 0x2700 | 0x2800 => NvidiaArch::AdaLovelace,
        _ => NvidiaArch::Unsupported,
    };

    let verified = arch != NvidiaArch::Unsupported
        && pci.has_cap_list
        && pci.has_pcie_cap
        && (pci.has_msi || pci.has_msix)
        && mmio_vaddr != 0
        && pci.revision_id != 0xFF;

    let caps = if verified {
        GdiCapabilities(GdiCapabilities::DIRECT_SCANOUT.0 | GdiCapabilities::GPU_COMPUTE.0)
    } else {
        GdiCapabilities::NONE
    };

    NvidiaGpuProbe {
        matched: true,
        verified,
        arch,
        device_id: pci.device_id,
        revision_id: pci.revision_id,
        caps,
    }
}
