//! Zero-Copy Capability Tokens & Hardware Rights Attenuation

#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CapabilityRights(pub u64);

impl CapabilityRights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const DMA_SUBMIT: Self = Self(1 << 3);
    pub const GPU_RING_SUBMIT: Self = Self(1 << 4);
    pub const NVME_BLOCK_IO: Self = Self(1 << 5);
    pub const IPC_SEND: Self = Self(1 << 6);
    pub const IPC_RECV: Self = Self(1 << 7);
    pub const CONSOLE_IO: Self = Self(1 << 8);
    pub const MESH_ROUTE: Self = Self(1 << 9);
    pub const TIME_TRAVEL_SNAP: Self = Self(1 << 10);
    pub const INPUT_READ: Self = Self(1 << 11);
    pub const NET_IO: Self = Self(1 << 12);
    pub const MODULE_ADMIN: Self = Self(1 << 13);
    pub const IRQ_ACK: Self = Self(1 << 14);
    pub const AFS_USER_FILE_IO: Self = Self(1 << 15);
    pub const FS_VFS_OP: Self = Self(1 << 16);
    pub const POWER_CONTROL: Self = Self(1 << 17);
    pub const NET_SOCKET: Self = Self(1 << 18);
    pub const GDI_DISPATCH: Self = Self(1 << 19);

    #[inline(always)]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    #[inline(always)]
    pub const fn attenuate(self, mask: Self) -> Self {
        Self(self.0 & mask.0)
    }
}

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CapabilityKind {
    Invalid = 0,
    ConsolePort = 1,
    SharedMemoryPage = 2,
    GpuCommandRing = 3,
    NvmeNamespace = 4,
    IpcEndpoint = 5,
    PciDeviceBar = 6,
    SystemTelemetry = 7,
    InputEventRing = 8,
    NetDeviceRing = 9,
    ModuleManager = 10,
    IrqChannel = 11,
    AfsUserFile = 12,
    FsVfsEndpoint = 13,
    PowerControl = 14,
    NetSocketEndpoint = 15,
    GdiDevice = 16,
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CapabilityToken {
    pub handle: u64,
    pub kind: CapabilityKind,
    pub _pad: u32,
    pub rights: CapabilityRights,
    pub base_vaddr: u64,
    pub byte_len: u64,
    pub kernel_seal: u64,
}

impl CapabilityToken {
    pub const EMPTY: Self = Self {
        handle: 0,
        kind: CapabilityKind::Invalid,
        _pad: 0,
        rights: CapabilityRights::NONE,
        base_vaddr: 0,
        byte_len: 0,
        kernel_seal: 0,
    };

    #[inline(always)]
    pub const fn is_valid(&self) -> bool {
        self.handle != 0 && !matches!(self.kind, CapabilityKind::Invalid)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_capability_attenuation_never_escalates() {
        let initial = CapabilityRights(kani::any());
        let mask = CapabilityRights(kani::any());
        let attenuated = initial.attenuate(mask);
        assert!(initial.contains(attenuated));
        assert!((attenuated.0 & !initial.0) == 0);
    }
}
