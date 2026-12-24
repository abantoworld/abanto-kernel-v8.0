//! Boot Handoff Block passed from `abanto-kernel.akb` to Ring-3 ELF processes (`rdi`).

use crate::capability::CapabilityToken;
use crate::{ABANTO_ABI_MAGIC, ABANTO_ABI_MAJOR, ABANTO_ABI_MINOR};

pub const MAX_HANDOFF_CAPS: usize = 16;

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ProcessRole {
    Unknown = 0,
    AbantoOs = 1,
    AsutraGui = 2,
    UserService = 3,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct HardwareInventoryHeader {
    pub total_usable_ram_bytes: u64,
    pub acpi_rsdp_phys: u64,
    pub pci_device_count: u32,
    pub nvme_controller_count: u32,
    pub gpu_controller_count: u32,
    pub xhci_controller_count: u32,
    pub nic_controller_count: u32,
    pub online_cpu_count: u32,
    pub gop_width: u32,
    pub gop_height: u32,
    pub gop_pitch: u32,
    pub gop_bpp: u32,
}

impl HardwareInventoryHeader {
    pub const EMPTY: Self = Self {
        total_usable_ram_bytes: 0,
        acpi_rsdp_phys: 0,
        pci_device_count: 0,
        nvme_controller_count: 0,
        gpu_controller_count: 0,
        xhci_controller_count: 0,
        nic_controller_count: 0,
        online_cpu_count: 1,
        gop_width: 0,
        gop_height: 0,
        gop_pitch: 0,
        gop_bpp: 0,
    };
}

#[repr(C, align(4096))]
#[derive(Copy, Clone)]
pub struct BootHandoffBlock {
    pub abi_magic: u64,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub role: ProcessRole,
    pub domain_id: u64,
    pub capability_count: u32,
    pub _pad: u32,
    pub hardware: HardwareInventoryHeader,
    pub capabilities: [CapabilityToken; MAX_HANDOFF_CAPS],
}

impl BootHandoffBlock {
    pub const fn new(role: ProcessRole, domain_id: u64) -> Self {
        Self {
            abi_magic: ABANTO_ABI_MAGIC,
            abi_major: ABANTO_ABI_MAJOR,
            abi_minor: ABANTO_ABI_MINOR,
            role,
            domain_id,
            capability_count: 0,
            _pad: 0,
            hardware: HardwareInventoryHeader::EMPTY,
            capabilities: [CapabilityToken::EMPTY; MAX_HANDOFF_CAPS],
        }
    }

    #[inline]
    pub const fn is_compatible(&self) -> bool {
        self.abi_magic == ABANTO_ABI_MAGIC && self.abi_major == ABANTO_ABI_MAJOR
    }
}
