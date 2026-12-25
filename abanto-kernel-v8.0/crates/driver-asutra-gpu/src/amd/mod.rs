//! AMD Radeon GPU Hardware Probe (`0x1002`, `#![no_std]`, zero heap)
//!
//! Strictly verifies PCI Vendor ID, Device ID family, Revision ID, and PCIe/MSI
//! capabilities before advertising any hardware flags. Falls back cleanly to UEFI GOP
//! when running on unverified SKUs.

use crate::pcie::PciProbeSummary;
use abanto_abi::gdi::GdiCapabilities;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AmdFamily {
    Unsupported,
    VegaRaven,
    RdnaNavi,
}

#[derive(Copy, Clone, Debug)]
pub struct AmdGpuProbe {
    pub matched: bool,
    pub verified: bool,
    pub family: AmdFamily,
    pub device_id: u16,
    pub revision_id: u8,
    pub caps: GdiCapabilities,
}

impl AmdGpuProbe {
    pub const UNSUPPORTED: Self = Self {
        matched: false,
        verified: false,
        family: AmdFamily::Unsupported,
        device_id: 0xFFFF,
        revision_id: 0,
        caps: GdiCapabilities::NONE,
    };
}

pub fn probe_amd_gpu(pci: &PciProbeSummary, mmio_vaddr: u64) -> AmdGpuProbe {
    if pci.vendor_id != 0x1002 || pci.class_code != 0x03 {
        return AmdGpuProbe::UNSUPPORTED;
    }

    let family = match pci.device_id {
        0x15DD | 0x15D8 | 0x1636 | 0x1638 | 0x164C => AmdFamily::VegaRaven,
        0x731F | 0x7340 | 0x73BF | 0x73DF | 0x744C | 0x7480 => AmdFamily::RdnaNavi,
        _ => AmdFamily::Unsupported,
    };

    let verified = family != AmdFamily::Unsupported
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

    AmdGpuProbe {
        matched: true,
        verified,
        family,
        device_id: pci.device_id,
        revision_id: pci.revision_id,
        caps,
    }
}
