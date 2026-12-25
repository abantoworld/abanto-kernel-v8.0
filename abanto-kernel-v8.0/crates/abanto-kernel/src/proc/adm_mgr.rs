//! ABANTO Unified Hot-Plug Package & Sandbox Manager (Tier 1 / Tier 4)
//!
//! Manages up to 64 live packages in isolated Ring-3 CR3 sandboxes:
//! - `.adm` (`ADM8`): Hardware Drivers — receive PCI BAR0 MMIO, DMA ring, IRQ channel, Console.
//! - `.aep` (`AEP8`): User Applications — strictly ZERO hardware caps (NO MMIO/DMA/IRQ/NVMe);
//!   receive ONLY user-space heap RAM, scoped `AfsUserFile`, `AsutraCommandRing` (window draw),
//!   and `ConsolePort`.

use crate::hw::acpi::AcpiPmInfo;
use crate::hw::pcie::{
    config_read32, enable_pci_bus_master_mmio, PciDeviceInfo, PciInventory, MAX_PCI_DEVICES,
};
use crate::mm::frame::{alloc_contiguous_frames, alloc_frame, free_frame, hhdm_offset};
use crate::mm::paging::{
    read_cr3, write_combining_flags, AddressSpace, FLAG_BORROWED, FLAG_CACHE_DISABLE,
    FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_USER, FLAG_WRITABLE,
};
use abanto_abi::capability::{CapabilityKind, CapabilityRights, CapabilityToken};
use abanto_abi::gdi::{
    GdiOp, GdiRequest, ADM_GDI_DATA_MAX, ADM_GDI_DATA_VA, ADM_GDI_REQ_VA,
    ADM_GPU_BACKING_BASE_VA, ADM_GPU_BACKING_STRIDE, ADM_GPU_BAR4_VA, ADM_GPU_GOP_VA,
    ADM_ID_ASUTRA_GPU,
};
use abanto_abi::input_ring::{AsutraInputEvent, AsutraInputRing};
use abanto_abi::module_lifecycle::{
    derive_module_name_from_path, detect_package_kind, AbantoUri, AdmCatalogEntry,
    AdmCatalogResponse, AdmLifecycleRequest, AdmModuleHeader, AdmModuleInfo,
    AdmModuleListResponse, AepAppHeader, AppContext, DriverContext, InputPollFn, ADM_CONTEXT_VA,
    ADM_DMA_VA, ADM_ID_ABANTOFS, ADM_ID_ACPI_POWER, ADM_ID_ATA_AHCI, ADM_ID_PS2_MOUSE,
    ADM_ID_HYBRID_INPUT, ADM_ID_USB_XHCI_HID, ADM_MAGIC, ADM_MMIO_VA, ADM_MODULE_BASE_VA, ADM_RETURN_STUB_VA,
    ADM_STACK_VA, ADM_STATE_ACTIVE, ADM_STATE_FREE, ADM_STATE_UNLOADED, ADM_STATE_UPDATING,
    ADM_VFS_DATA_MAX, ADM_VFS_DATA_VA, ADM_VFS_REQ_VA, AEP_APP_BASE_VA, AEP_CONTEXT_VA,
    AEP_GPU_RING_VA, AEP_HEAP_VA, AEP_MAGIC, AEP_RETURN_STUB_VA, AEP_STACK_VA, MAX_CATALOG_MODULES,
    MAX_DYNAMIC_MODULES, PKG_KIND_ADM, PKG_KIND_AEP, URI_APPS, URI_SYSTEM_DRIVERS, VfsOpRequest,
};
use abanto_abi::net_socket::{
    NetSocketRequest, ADM_ID_NETSTACK, ADM_NET_DATA_MAX, ADM_NET_DATA_VA, ADM_NET_REQ_VA,
    ADM_NET_RING_VA,
};
use abanto_abi::{ABANTO_ABI_MAGIC, PAGE_SIZE_4K};
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

const ADM_DMA_PAGES: usize = 4; // 16 KiB DMA ring per `.adm` driver
const ADM_XHCI_DMA_PAGES: usize = 12; // 48 KiB contiguous DMA rings for usb_xhci_hid.adm
const ADM_GPU_DMA_PAGES: usize = 32; // 128 KiB DMA rings/staging for asutra_gpu.adm
const ADM_STACK_PAGES: usize = 16; // 64 KiB NX Ring-3 stack (RS(512,480) safe headroom)
const ADM_VFS_DATA_PAGES: usize = ADM_VFS_DATA_MAX / PAGE_SIZE_4K; // 8 pages = 32 KiB
const ADM_NET_DATA_PAGES: usize = ADM_NET_DATA_MAX / PAGE_SIZE_4K; // 4 pages = 16 KiB
const ADM_GDI_DATA_PAGES: usize = ADM_GDI_DATA_MAX / PAGE_SIZE_4K; // 8 pages = 32 KiB
const AEP_HEAP_PAGES: usize = 8; // 32 KiB NX user-space heap per `.aep` app

/// Ring-3 return trampoline machine code mapped at `ADM_RETURN_STUB_VA` / `AEP_RETURN_STUB_VA`:
///   48 89 C7          mov rdi, rax   (exit_code = fn return value)
///   B8 3C 00 00 00    mov eax, 60    (SyscallNumber::ExitDomain)
///   0F 05             syscall
const RING3_EXIT_TRAMPOLINE: [u8; 10] = [0x48, 0x89, 0xC7, 0xB8, 0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05];

#[derive(Copy, Clone)]
pub struct AdmRegistrySlot {
    pub state: u8,
    pub pkg_kind: u8,
    pub running: bool,
    pub slot_id: u32,
    pub module_id: u16,
    pub version: u16,
    pub driver_rev: u16,
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub irq_line: u8,
    pub irq_claimed: bool,
    pub mapped_bytes: u64,
    pub checksum: u64,
    pub entry_offset: u32,
    pub exit_offset: u32,
    pub name_len: u8,
    pub path_len: u8,
    pub magic: [u8; 4],
    pub name: [u8; 32],
    pub path: [u8; 96],
    pub space: AddressSpace,
    pub context_phys: u64,
    pub caps: [CapabilityToken; 6],
    pub cap_count: usize,
}

impl AdmRegistrySlot {
    pub const EMPTY: Self = Self {
        state: ADM_STATE_FREE,
        pkg_kind: PKG_KIND_ADM,
        running: false,
        slot_id: 0,
        module_id: 0,
        version: 0,
        driver_rev: 0,
        pci_vendor_id: 0xFFFF,
        pci_device_id: 0xFFFF,
        irq_line: 0xFF,
        irq_claimed: false,
        mapped_bytes: 0,
        checksum: 0,
        entry_offset: 0,
        exit_offset: 0,
        name_len: 0,
        path_len: 0,
        magic: [0; 4],
        name: [0; 32],
        path: [0; 96],
        space: AddressSpace { pml4_phys: 0 },
        context_phys: 0,
        caps: [CapabilityToken::EMPTY; 6],
        cap_count: 0,
    };
}

#[derive(Copy, Clone)]
pub struct StagedAdmFile {
    pub valid: bool,
    pub persisted_afs: bool,
    pub pkg_kind: u8,
    pub module_id: u16,
    pub version: u16,
    pub driver_rev: u16,
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub checksum: u64,
    pub bytes_phys: u64,
    pub bytes_len: usize,
    pub buf_pages: usize,
    pub name_len: u8,
    pub path_len: u8,
    pub magic: [u8; 4],
    pub name: [u8; 32],
    pub path: [u8; 96],
}

impl StagedAdmFile {
    pub const EMPTY: Self = Self {
        valid: false,
        persisted_afs: false,
        pkg_kind: PKG_KIND_ADM,
        module_id: 0,
        version: 0,
        driver_rev: 0,
        pci_vendor_id: 0xFFFF,
        pci_device_id: 0xFFFF,
        checksum: 0,
        bytes_phys: 0,
        bytes_len: 0,
        buf_pages: 0,
        name_len: 0,
        path_len: 0,
        magic: [0; 4],
        name: [0; 32],
        path: [0; 96],
    };
}

static mut ADM_REGISTRY: [AdmRegistrySlot; MAX_DYNAMIC_MODULES] =
    [const { AdmRegistrySlot::EMPTY }; MAX_DYNAMIC_MODULES];
static mut STAGED_CATALOG: [StagedAdmFile; MAX_CATALOG_MODULES] =
    [const { StagedAdmFile::EMPTY }; MAX_CATALOG_MODULES];
static mut PCI_CACHE: [PciDeviceInfo; MAX_PCI_DEVICES] =
    [const { PciDeviceInfo::EMPTY }; MAX_PCI_DEVICES];
static mut PCI_CACHE_COUNT: usize = 0;
static mut GPU_RING_PHYS: Option<(u64, usize)> = None;
static mut AFS24_PART_INFO: (u64, u64) = (0, 0);
static mut AFS24_VERIFIED: bool = false;
static mut ACTIVE_FS_SLOT: Option<usize> = None;
static mut ACTIVE_FS_DISPATCH_RIP: u64 = 0;
static mut ACPI_PM_INFO: AcpiPmInfo = AcpiPmInfo::DEFAULT;
static mut ACTIVE_POWER_SLOT: Option<usize> = None;
static mut ACTIVE_POWER_FN_RIP: u64 = 0;
static mut NET_RING_PHYS: Option<(u64, usize)> = None;
static mut ACTIVE_NET_SLOT: Option<usize> = None;
static mut ACTIVE_NET_DISPATCH_RIP: u64 = 0;
static mut ACTIVE_PS2_MOUSE_SLOT: Option<usize> = None;
static mut ACTIVE_PS2_MOUSE_POLL_RIP: u64 = 0;
static mut ACTIVE_USB_HID_SLOT: Option<usize> = None;
static mut ACTIVE_USB_HID_POLL_RIP: u64 = 0;
static mut ACTIVE_HYBRID_INPUT_SLOT: Option<usize> = None;
static mut ACTIVE_HYBRID_INPUT_POLL_RIP: u64 = 0;
static mut ACTIVE_GDI_SLOT: Option<usize> = None;
static mut ACTIVE_GDI_DISPATCH_RIP: u64 = 0;

static REGISTRY_GENERATION: AtomicU64 = AtomicU64::new(1);
static NEXT_DRIVER_HANDLE: AtomicU64 = AtomicU64::new(5000);

#[inline]
pub fn mint_package_seal(
    domain_id: u64,
    handle: u64,
    kind: CapabilityKind,
    rights: CapabilityRights,
) -> u64 {
    crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, handle, kind, rights)
}

pub fn register_pci_inventory(inv: &PciInventory) {
    unsafe {
        let count = inv.count.min(MAX_PCI_DEVICES);
        for i in 0..count {
            PCI_CACHE[i] = inv.devices[i];
        }
        PCI_CACHE_COUNT = count;
    }
}

pub fn register_gpu_ring(ring: Option<(u64, usize)>) {
    unsafe {
        GPU_RING_PHYS = ring;
    }
}

pub fn register_net_ring(ring: Option<(u64, usize)>) {
    unsafe {
        NET_RING_PHYS = ring;
    }
}

pub fn register_afs24_partition(base_lba: u64, total_sectors: u64) {
    unsafe {
        AFS24_PART_INFO = (base_lba, total_sectors);
    }
}

pub fn register_acpi_pm_info(info: AcpiPmInfo) {
    unsafe {
        ACPI_PM_INFO = info;
    }
}

pub fn set_afs24_verified(verified: bool) {
    unsafe {
        AFS24_VERIFIED = verified;
    }
}

pub fn is_afs24_verified() -> bool {
    unsafe { AFS24_VERIFIED }
}

pub fn active_fs_slot() -> Option<usize> {
    unsafe { ACTIVE_FS_SLOT }
}

pub fn registry_generation() -> u64 {
    REGISTRY_GENERATION.load(Ordering::Acquire)
}

pub fn validate_package_binary(raw_bytes: &[u8]) -> Result<u8, &'static str> {
    match detect_package_kind(raw_bytes) {
        PKG_KIND_ADM => {
            let _ = AdmModuleHeader::parse(raw_bytes)?;
            Ok(PKG_KIND_ADM)
        }
        PKG_KIND_AEP => {
            let _ = AepAppHeader::parse(raw_bytes)?;
            Ok(PKG_KIND_AEP)
        }
        _ => Err("Unknown 4-byte package magic (expected ADM8 or AEP8)"),
    }
}

/// Registers a `.adm` (`ADM8`) or `.aep` (`AEP8`) binary into the kernel VFS catalog.
/// Strictly requires official `abanto://` or `usb0://` URI paths.
pub fn register_staged_adm_file(
    path: &[u8],
    raw_bytes: &[u8],
    persisted_afs: bool,
) -> Result<(), &'static str> {
    let parsed_uri = AbantoUri::parse(path).map_err(|_| "InvalidUriScheme")?;
    let mut norm_buf = [0u8; 96];
    let path = parsed_uri.format_into(&mut norm_buf);
    let kind = detect_package_kind(raw_bytes);
    let (magic, module_id, version, driver_rev, pci_vid, pci_did, checksum) = match kind {
        PKG_KIND_ADM => {
            let (hdr, _) = AdmModuleHeader::parse(raw_bytes)?;
            let rev_hint: u16 = if contains_subslice(path, b"v25") {
                25
            } else if contains_subslice(path, b"abantofs") {
                24
            } else if contains_subslice(path, b"_v2") || contains_subslice(path, b"v2") {
                2
            } else {
                1
            };
            (
                ADM_MAGIC,
                hdr.module_id,
                hdr.version,
                rev_hint,
                hdr.pci_vendor_id,
                hdr.pci_device_id,
                hdr.checksum,
            )
        }
        PKG_KIND_AEP => {
            let (hdr, _) = AepAppHeader::parse(raw_bytes)?;
            (
                AEP_MAGIC,
                hdr.app_id,
                hdr.version,
                hdr.app_rev.max(1),
                0xFFFF,
                0xFFFF,
                hdr.checksum,
            )
        }
        _ => return Err("Unsupported catalog magic (expected ADM8 or AEP8)"),
    };

    let pages = (raw_bytes.len() + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K;
    let phys = alloc_contiguous_frames(pages).ok_or("OOM staging catalog package")?;
    let hhdm = hhdm_offset();
    unsafe {
        core::ptr::copy_nonoverlapping(raw_bytes.as_ptr(), (hhdm + phys) as *mut u8, raw_bytes.len());
    }

    let stem = derive_module_name_from_path(path);

    unsafe {
        let mut target_idx: Option<usize> = None;
        for i in 0..MAX_CATALOG_MODULES {
            let entry = &STAGED_CATALOG[i];
            if entry.valid && (entry.path_len as usize) == path.len() && &entry.path[..path.len()] == path {
                target_idx = Some(i);
                break;
            }
        }
        if target_idx.is_none() {
            for i in 0..MAX_CATALOG_MODULES {
                if !STAGED_CATALOG[i].valid {
                    target_idx = Some(i);
                    break;
                }
            }
        }
        let Some(idx) = target_idx else {
            for p in 0..pages {
                free_frame(phys + (p * PAGE_SIZE_4K) as u64);
            }
            return Err("Staged package catalog full");
        };

        if STAGED_CATALOG[idx].valid && STAGED_CATALOG[idx].bytes_phys != 0 {
            for p in 0..STAGED_CATALOG[idx].buf_pages {
                free_frame(STAGED_CATALOG[idx].bytes_phys + (p * PAGE_SIZE_4K) as u64);
            }
        }

        let mut slot = StagedAdmFile::EMPTY;
        slot.valid = true;
        slot.persisted_afs = persisted_afs;
        slot.pkg_kind = kind;
        slot.magic = magic;
        slot.module_id = module_id;
        slot.version = version;
        slot.driver_rev = driver_rev;
        slot.pci_vendor_id = pci_vid;
        slot.pci_device_id = pci_did;
        slot.checksum = checksum;
        slot.bytes_phys = phys;
        slot.bytes_len = raw_bytes.len();
        slot.buf_pages = pages;

        let nl = stem.len().min(32);
        slot.name_len = nl as u8;
        slot.name[..nl].copy_from_slice(&stem[..nl]);

        let pl = path.len().min(96);
        slot.path_len = pl as u8;
        slot.path[..pl].copy_from_slice(&path[..pl]);

        STAGED_CATALOG[idx] = slot;
    }

    REGISTRY_GENERATION.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

pub fn mark_catalog_persisted_package(pkg_kind: u8, name: &[u8], raw_bytes: &[u8]) {
    let mut path_buf = [0u8; 96];
    let (prefix, suffix): (&[u8], &[u8]) = if pkg_kind == PKG_KIND_AEP {
        (URI_APPS, b".aep")
    } else {
        (URI_SYSTEM_DRIVERS, b".adm")
    };
    let nlen = name.len().min(40);
    let total = prefix.len() + nlen + suffix.len();
    if total <= path_buf.len() {
        path_buf[..prefix.len()].copy_from_slice(prefix);
        path_buf[prefix.len()..prefix.len() + nlen].copy_from_slice(&name[..nlen]);
        path_buf[prefix.len() + nlen..total].copy_from_slice(suffix);
        let _ = register_staged_adm_file(&path_buf[..total], raw_bytes, true);
    }
}

pub fn remove_catalog_persisted_package(pkg_kind: u8, name: &[u8]) {
    let mut path_buf = [0u8; 96];
    let (prefix, suffix): (&[u8], &[u8]) = if pkg_kind == PKG_KIND_AEP {
        (URI_APPS, b".aep")
    } else {
        (URI_SYSTEM_DRIVERS, b".adm")
    };
    let nlen = name.len().min(40);
    let total = prefix.len() + nlen + suffix.len();
    if total > path_buf.len() {
        return;
    }
    path_buf[..prefix.len()].copy_from_slice(prefix);
    path_buf[prefix.len()..prefix.len() + nlen].copy_from_slice(&name[..nlen]);
    path_buf[prefix.len() + nlen..total].copy_from_slice(suffix);

    unsafe {
        for i in 0..MAX_CATALOG_MODULES {
            let entry = &mut STAGED_CATALOG[i];
            if entry.valid && (entry.path_len as usize) == total && &entry.path[..total] == &path_buf[..total] {
                for p in 0..entry.buf_pages {
                    free_frame(entry.bytes_phys + (p * PAGE_SIZE_4K) as u64);
                }
                *entry = StagedAdmFile::EMPTY;
                REGISTRY_GENERATION.fetch_add(1, Ordering::AcqRel);
                break;
            }
        }
    }
}

/// Copies a caller's `.adm` or `.aep` binary (Ring-3 buffer OR kernel VFS catalog)
/// into a temporary contiguous kernel frame buffer, returning `(phys_addr, len, page_count)`.
pub fn resolve_and_copy_adm_binary(
    caller_space: &AddressSpace,
    req: &AdmLifecycleRequest,
) -> Result<(u64, usize, usize), &'static str> {
    let hhdm = hhdm_offset();

    if req.bytes_ptr != 0 && req.bytes_len > 0 {
        let len = req.bytes_len as usize;
        if len < AdmModuleHeader::SIZE || len > 1024 * 1024 || req.bytes_ptr >= 0x0000_8000_0000_0000 {
            return Err("Invalid user package buffer pointer/size");
        }
        let pages = (len + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K;
        let phys = alloc_contiguous_frames(pages).ok_or("OOM staging package binary")?;
        let dst = (hhdm + phys) as *mut u8;
        for i in 0..len {
            let va = req.bytes_ptr.checked_add(i as u64).ok_or("VA overflow")?;
            let Some(paddr) = caller_space.translate(va) else {
                for p in 0..pages {
                    free_frame(phys + (p * PAGE_SIZE_4K) as u64);
                }
                return Err("Unmapped user package buffer page");
            };
            unsafe {
                let b = core::ptr::read_volatile((hhdm + paddr) as *const u8);
                core::ptr::write_volatile(dst.add(i), b);
            }
        }
        return Ok((phys, len, pages));
    }

    let plen = (req.path_len as usize).min(96);
    let raw_qpath = &req.path[..plen];
    if raw_qpath.is_empty() {
        return Err("Missing package path or binary buffer");
    }
    let parsed_uri = AbantoUri::parse(raw_qpath).map_err(|_| "InvalidUriScheme")?;
    let mut norm_qbuf = [0u8; 96];
    let qpath = parsed_uri.format_into(&mut norm_qbuf);

    let qbase = uri_basename(parsed_uri.rel_path);

    unsafe {
        for i in 0..MAX_CATALOG_MODULES {
            let entry = &STAGED_CATALOG[i];
            if !entry.valid {
                continue;
            }
            let epath = &entry.path[..(entry.path_len as usize).min(96)];
            if epath == qpath || (!qbase.is_empty() && ends_with_filename(epath, qbase)) {
                let pages = entry.buf_pages;
                let phys = alloc_contiguous_frames(pages).ok_or("OOM copying catalog package")?;
                core::ptr::copy_nonoverlapping(
                    (hhdm + entry.bytes_phys) as *const u8,
                    (hhdm + phys) as *mut u8,
                    entry.bytes_len,
                );
                return Ok((phys, entry.bytes_len, pages));
            }
        }
    }

    Err("Package file not found in path or VFS catalog")
}

pub fn free_temp_adm_buffer(phys: u64, pages: usize) {
    if phys == 0 {
        return;
    }
    for p in 0..pages {
        free_frame(phys + (p * PAGE_SIZE_4K) as u64);
    }
}

pub struct PreparedSandbox {
    pub slot_idx: usize,
    pub pkg_kind: u8,
    pub needs_immediate_exec: bool,
    pub space: AddressSpace,
    pub entry_rip: u64,
    pub stack_top: u64,
    pub context_vaddr: u64,
    pub caps: [CapabilityToken; 6],
    pub cap_count: usize,
}

fn find_matching_pci_device(vendor_id: u16, device_id: u16) -> Option<PciDeviceInfo> {
    if vendor_id == 0xFFFF {
        return None;
    }
    unsafe {
        for i in 0..PCI_CACHE_COUNT {
            let dev = PCI_CACHE[i];
            if dev.vendor_id == vendor_id && (device_id == 0xFFFF || dev.device_id == device_id) {
                return Some(dev);
            }
        }
    }
    None
}

fn find_ata_ahci_pci_device() -> Option<PciDeviceInfo> {
    unsafe {
        // Prefer SATA AHCI (class 01:06) first, then Legacy ATA IDE (class 01:01)
        for i in 0..PCI_CACHE_COUNT {
            let dev = PCI_CACHE[i];
            if dev.class_code == 0x01 && dev.subclass == 0x06 {
                return Some(dev);
            }
        }
        for i in 0..PCI_CACHE_COUNT {
            let dev = PCI_CACHE[i];
            if dev.class_code == 0x01 && dev.subclass == 0x01 {
                return Some(dev);
            }
        }
    }
    None
}

fn find_xhci_pci_device() -> Option<PciDeviceInfo> {
    unsafe {
        for i in 0..PCI_CACHE_COUNT {
            let dev = PCI_CACHE[i];
            if dev.class_code == 0x0C && dev.subclass == 0x03 && dev.prog_if == 0x30 {
                return Some(dev);
            }
        }
    }
    None
}

fn find_i2c_hid_pci_device() -> Option<PciDeviceInfo> {
    unsafe {
        // Match Serial Bus Controller -> I2C (class 0x0C, subclass 0x80: DesignWare / Intel LPSS / AMD FCH)
        for i in 0..PCI_CACHE_COUNT {
            let dev = PCI_CACHE[i];
            if dev.class_code == 0x0C && dev.subclass == 0x80 && !dev.bar0_is_io && dev.bar0 >= 0x1000 {
                return Some(dev);
            }
        }
    }
    None
}

extern "C" fn kernel_push_input_event(ev_ptr: *const AsutraInputEvent) -> i32 {
    if ev_ptr.is_null() {
        return -1;
    }
    let ring_phys = crate::hw::xhci::input_ring_phys();
    if ring_phys == 0 {
        return -2;
    }
    let ev = unsafe { core::ptr::read_unaligned(ev_ptr) };
    let ring = unsafe { &*((hhdm_offset() + ring_phys) as *const AsutraInputRing) };
    if ring.push_event(ev).is_ok() {
        0
    } else {
        -3
    }
}

#[inline]
pub fn has_active_ps2_mouse_driver() -> bool {
    unsafe { ACTIVE_PS2_MOUSE_SLOT.is_some() && ACTIVE_PS2_MOUSE_POLL_RIP != 0 }
}

#[inline]
pub fn has_active_usb_hid_driver() -> bool {
    unsafe { ACTIVE_USB_HID_SLOT.is_some() && ACTIVE_USB_HID_POLL_RIP != 0 }
}

fn find_gpu_pci_device() -> Option<PciDeviceInfo> {
    unsafe {
        // Prefer QEMU VirtIO-GPU (0x1AF4:0x1050) first
        for i in 0..PCI_CACHE_COUNT {
            let dev = PCI_CACHE[i];
            if dev.vendor_id == 0x1AF4 && dev.device_id == 0x1050 {
                return Some(dev);
            }
        }
        // Otherwise match any PCI Display Controller (class 0x03: Intel/AMD/NVIDIA/VGA)
        for i in 0..PCI_CACHE_COUNT {
            let dev = PCI_CACHE[i];
            if dev.is_gpu_display() {
                return Some(dev);
            }
        }
    }
    None
}

#[inline]
pub fn has_active_gdi_driver() -> bool {
    unsafe { ACTIVE_GDI_SLOT.is_some() && ACTIVE_GDI_DISPATCH_RIP != 0 }
}

#[inline]
pub fn has_active_hybrid_input_driver() -> bool {
    unsafe { ACTIVE_HYBRID_INPUT_SLOT.is_some() && ACTIVE_HYBRID_INPUT_POLL_RIP != 0 }
}

#[inline]
unsafe fn save_flags_cli() -> u64 {
    let rflags: u64;
    unsafe {
        core::arch::asm!("pushfq; pop {}; cli", out(reg) rflags, options(nomem, preserves_flags));
    }
    rflags
}

#[inline]
unsafe fn restore_flags(rflags: u64) {
    if (rflags & 0x200) != 0 {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
}

#[inline]
unsafe fn write_cr3(pml4_phys: u64) {
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
    }
}

unsafe fn call_driver_input_poll(slot_idx: usize, poll_rip: u64) -> usize {
    if poll_rip == 0 || slot_idx >= MAX_DYNAMIC_MODULES {
        return 0;
    }
    unsafe {
        let slot = &ADM_REGISTRY[slot_idx];
        if slot.state != ADM_STATE_ACTIVE || slot.pkg_kind != PKG_KIND_ADM {
            return 0;
        }
        let target_cr3 = slot.space.pml4_phys;
        if target_cr3 == 0 {
            return 0;
        }
        let poll_fn: InputPollFn = core::mem::transmute(poll_rip as usize);
        let flags = save_flags_cli();
        let saved_cr3 = read_cr3();
        if target_cr3 != saved_cr3 {
            write_cr3(target_cr3);
        }
        let count = poll_fn();
        if target_cr3 != saved_cr3 {
            write_cr3(saved_cr3);
        }
        restore_flags(flags);
        count
    }
}

/// Polls active `.adm` input drivers under their CR3 with single-owner PS/2 AUX arbitration.
pub fn poll_registered_input_drivers() -> usize {
    let mut total = 0usize;
    unsafe {
        let hybrid_active = ACTIVE_HYBRID_INPUT_SLOT.is_some() && ACTIVE_HYBRID_INPUT_POLL_RIP != 0;
        if hybrid_active {
            if let Some(slot_idx) = ACTIVE_HYBRID_INPUT_SLOT {
                total += call_driver_input_poll(slot_idx, ACTIVE_HYBRID_INPUT_POLL_RIP);
            }
        } else if let Some(slot_idx) = ACTIVE_PS2_MOUSE_SLOT {
            total += call_driver_input_poll(slot_idx, ACTIVE_PS2_MOUSE_POLL_RIP);
        }
        if let Some(slot_idx) = ACTIVE_USB_HID_SLOT {
            total += call_driver_input_poll(slot_idx, ACTIVE_USB_HID_POLL_RIP);
        }
    }
    total
}

fn kernel_register_block_device_with_cr3(
    driver_pml4_phys: u64,
    read_lba_fn: Option<abanto_abi::module_lifecycle::BlockReadLbaFn>,
    write_lba_fn: Option<abanto_abi::module_lifecycle::BlockWriteLbaFn>,
    sector_count: u64,
) -> i32 {
    if let (Some(r), Some(w)) = (read_lba_fn, write_lba_fn) {
        crate::hw::nvme::register_custom_block_device(r, w, sector_count, driver_pml4_phys);
        crate::kprintln!(
            "[BLOCK] Registered block device (sectors={}, capacity={} MiB)",
            sector_count,
            (sector_count * 512) / (1024 * 1024)
        );
        if let Some((part_lba, part_sectors)) = crate::hw::nvme::detect_afs24_gpt_partition() {
            crate::kprintln!(
                "[GPT] Found ABANTO-AFS24 partition at LBA {} ({} sectors, {} MiB)",
                part_lba,
                part_sectors,
                (part_sectors * 512) / (1024 * 1024)
            );
            register_afs24_partition(part_lba, part_sectors);
            if let Ok((sb_ok, desc_ok)) = crate::hw::nvme::verify_afs24_signature(part_lba, part_sectors) {
                crate::kprintln!(
                    "[AFS-ONLY] Verified AbantoFS v24 (0xAF240001 SB {}/3, 2426 CE Desc {}/3) — root mount allowed.",
                    sb_ok,
                    desc_ok
                );
                set_afs24_verified(true);
            }
        } else {
            unsafe {
                if AFS24_PART_INFO.1 == 0 {
                    register_afs24_partition(0, sector_count);
                }
            }
        }
        0
    } else {
        -1
    }
}

/// Validates an `ADM8` driver OR `AEP8` user app by its 4-byte magic, allocates an isolated
/// Ring-3 CR3 sandbox:
/// - `ADM8`: Hardware MMIO/DMA/IRQ/Console capabilities -> executes `module_init(ctx)`.
/// - `AEP8`: Strictly ZERO hardware access; ONLY user-space heap, `AfsUserFile`, `GpuCommandRing`,
///   and `ConsolePort` -> installed into `/apps/` and launched on `apm run`.
pub fn prepare_install_from_phys(
    raw_phys: u64,
    raw_len: usize,
    name_in: &[u8],
    path_in: &[u8],
    forced_slot: Option<usize>,
) -> Result<PreparedSandbox, &'static str> {
    let hhdm = hhdm_offset();
    let raw_slice = unsafe { core::slice::from_raw_parts((hhdm + raw_phys) as *const u8, raw_len) };
    let kind = detect_package_kind(raw_slice);

    let derived_name = if name_in.is_empty() {
        derive_module_name_from_path(path_in)
    } else {
        name_in
    };
    let normalized_name = strip_version_suffix(derived_name);

    let slot_idx = unsafe {
        if let Some(s) = forced_slot {
            s
        } else {
            for i in 0..MAX_DYNAMIC_MODULES {
                if ADM_REGISTRY[i].state == ADM_STATE_ACTIVE {
                    let existing = &ADM_REGISTRY[i].name[..(ADM_REGISTRY[i].name_len as usize).min(32)];
                    if existing == normalized_name {
                        return Err("Package already installed (use apm update or remove first)");
                    }
                }
            }
            let mut free_idx = None;
            for i in 0..MAX_DYNAMIC_MODULES {
                if ADM_REGISTRY[i].state == ADM_STATE_FREE {
                    free_idx = Some(i);
                    break;
                }
            }
            free_idx.ok_or("Dynamic package registry full (64/64)")?
        }
    };

    if kind == PKG_KIND_ADM {
        prepare_adm_driver_sandbox(slot_idx, raw_slice, normalized_name, path_in)
    } else if kind == PKG_KIND_AEP {
        prepare_aep_app_sandbox(slot_idx, raw_slice, normalized_name, path_in)
    } else {
        Err("Invalid 4-byte hex magic (expected ADM8 or AEP8)")
    }
}

fn prepare_adm_driver_sandbox(
    slot_idx: usize,
    raw_slice: &[u8],
    normalized_name: &[u8],
    path_in: &[u8],
) -> Result<PreparedSandbox, &'static str> {
    let hhdm = hhdm_offset();
    let (hdr, payload) = AdmModuleHeader::parse(raw_slice)?;
    let space = AddressSpace::new_user_isolated().ok_or("OOM creating .adm sandbox CR3")?;
    let payload_pages = (payload.len() + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K;

    let mut copied = 0usize;
    for p in 0..payload_pages {
        let Some(frame) = alloc_frame() else {
            space.free_user_address_space();
            return Err("OOM mapping .adm payload");
        };
        if space
            .map_4k(
                ADM_MODULE_BASE_VA + (p * PAGE_SIZE_4K) as u64,
                frame,
                FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE,
            )
            .is_err()
        {
            free_frame(frame);
            space.free_user_address_space();
            return Err("map_4k failed on .adm payload");
        }
        let chunk = payload.len().saturating_sub(copied).min(PAGE_SIZE_4K);
        if chunk > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(payload.as_ptr().add(copied), (hhdm + frame) as *mut u8, chunk);
            }
            copied += chunk;
        }
    }

    let Some(stub_phys) = alloc_frame() else {
        space.free_user_address_space();
        return Err("OOM mapping return stub");
    };
    if space
        .map_4k(ADM_RETURN_STUB_VA, stub_phys, FLAG_PRESENT | FLAG_USER)
        .is_err()
    {
        free_frame(stub_phys);
        space.free_user_address_space();
        return Err("map_4k failed on return stub");
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            RING3_EXIT_TRAMPOLINE.as_ptr(),
            (hhdm + stub_phys) as *mut u8,
            RING3_EXIT_TRAMPOLINE.len(),
        );
    }

    let mut top_stack_phys = 0u64;
    for p in 0..ADM_STACK_PAGES {
        let Some(frame) = alloc_frame() else {
            space.free_user_address_space();
            return Err("OOM mapping .adm stack");
        };
        if space
            .map_4k(
                ADM_STACK_VA + (p * PAGE_SIZE_4K) as u64,
                frame,
                FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
            )
            .is_err()
        {
            free_frame(frame);
            space.free_user_address_space();
            return Err("map_4k failed on .adm stack");
        }
        top_stack_phys = frame;
    }
    let stack_top = ADM_STACK_VA + (ADM_STACK_PAGES * PAGE_SIZE_4K) as u64 - 8;
    unsafe {
        let ret_slot = (hhdm + top_stack_phys + PAGE_SIZE_4K as u64 - 8) as *mut u64;
        core::ptr::write_volatile(ret_slot, ADM_RETURN_STUB_VA);
    }

    let dma_pages = if hdr.module_id == ADM_ID_USB_XHCI_HID {
        ADM_XHCI_DMA_PAGES
    } else if hdr.module_id == ADM_ID_ASUTRA_GPU {
        ADM_GPU_DMA_PAGES
    } else {
        ADM_DMA_PAGES
    };
    let Some(dma_phys) = alloc_contiguous_frames(dma_pages) else {
        space.free_user_address_space();
        return Err("OOM allocating .adm DMA pages");
    };
    for p in 0..dma_pages {
        if space
            .map_4k(
                ADM_DMA_VA + (p * PAGE_SIZE_4K) as u64,
                dma_phys + (p * PAGE_SIZE_4K) as u64,
                FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
            )
            .is_err()
        {
            space.free_user_address_space();
            return Err("map_4k failed on .adm DMA buffer");
        }
    }

    let sandbox_dom_id = 1000u64 + (slot_idx as u64);
    crate::proc::shield_register_domain(sandbox_dom_id);
    let mut ctx = DriverContext::EMPTY;
    ctx.abi_magic = ABANTO_ABI_MAGIC;
    ctx.module_id = hdr.module_id;
    ctx.driver_rev = 1;
    ctx.pci_vendor_id = hdr.pci_vendor_id;
    ctx.pci_device_id = hdr.pci_device_id;
    ctx.dma_phys = dma_phys;
    ctx.dma_bytes = (dma_pages * PAGE_SIZE_4K) as u64;

    let ring_phys = crate::hw::xhci::input_ring_phys();
    if ring_phys != 0 {
        let ring = unsafe { &*((hhdm + ring_phys) as *const AsutraInputRing) };
        ctx.screen_width = ring.screen_width.max(1);
        ctx.screen_height = ring.screen_height.max(1);
    }
    if hdr.module_id == ADM_ID_PS2_MOUSE
        || hdr.module_id == ADM_ID_USB_XHCI_HID
        || hdr.module_id == ADM_ID_HYBRID_INPUT
    {
        ctx.push_input_event = Some(kernel_push_input_event);
    }

    let matched_pci = if hdr.module_id == ADM_ID_ATA_AHCI {
        find_ata_ahci_pci_device().or_else(|| find_matching_pci_device(hdr.pci_vendor_id, hdr.pci_device_id))
    } else if hdr.module_id == ADM_ID_USB_XHCI_HID {
        find_xhci_pci_device().or_else(|| find_matching_pci_device(hdr.pci_vendor_id, hdr.pci_device_id))
    } else if hdr.module_id == ADM_ID_HYBRID_INPUT {
        find_i2c_hid_pci_device().or_else(|| find_matching_pci_device(hdr.pci_vendor_id, hdr.pci_device_id))
    } else if hdr.module_id == ADM_ID_ASUTRA_GPU {
        find_gpu_pci_device().or_else(|| find_matching_pci_device(hdr.pci_vendor_id, hdr.pci_device_id))
    } else {
        find_matching_pci_device(hdr.pci_vendor_id, hdr.pci_device_id)
    };

    if let Some(dev) = matched_pci {
        enable_pci_bus_master_mmio(&dev);
        let ecam = if dev.ecam_base_phys != 0 { Some(dev.ecam_base_phys) } else { None };
        let irq_reg = config_read32(ecam, dev.bus, dev.device, dev.function, 0x3C);
        let irq_line = (irq_reg & 0xFF) as u8;
        ctx.pci_vendor_id = dev.vendor_id;
        ctx.pci_device_id = dev.device_id;
        ctx.pci_revision = dev.revision_id;
        ctx.pci_bar4 = dev.bar4;
        ctx.pci_bus = dev.bus;
        ctx.pci_device = dev.device;
        ctx.pci_function = dev.function;
        ctx.irq_line = if irq_line == 0xFF { 11 } else { irq_line };

        // AHCI (PCI 01:06) uses BAR5 (config offset 0x24) for ABAR MMIO
        let mmio_phys_opt = if hdr.module_id == ADM_ID_ATA_AHCI && dev.class_code == 0x01 && dev.subclass == 0x06 {
            let bar5 = config_read32(ecam, dev.bus, dev.device, dev.function, 0x24);
            let abar = (bar5 & !0xFFF) as u64;
            if abar != 0 { Some(abar) } else { None }
        } else if !dev.bar0_is_io && dev.bar0 != 0 {
            Some(dev.bar0 & !0xFFF)
        } else {
            None
        };

        if let Some(mmio_base) = mmio_phys_opt {
            ctx.mmio_phys = mmio_base;
            let map_pages = if hdr.module_id == ADM_ID_USB_XHCI_HID {
                8usize
            } else if hdr.module_id == ADM_ID_ATA_AHCI && dev.subclass == 0x06 {
                2usize
            } else {
                1usize
            };
            for p in 0..map_pages {
                let _ = space.map_4k(
                    ADM_MMIO_VA + (p * PAGE_SIZE_4K) as u64,
                    mmio_base + (p * PAGE_SIZE_4K) as u64,
                    FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_CACHE_DISABLE | FLAG_NO_EXECUTE,
                );
            }
            let h = NEXT_DRIVER_HANDLE.fetch_add(1, Ordering::Relaxed);
            let r = CapabilityRights(CapabilityRights::READ.0 | CapabilityRights::WRITE.0);
            ctx.mmio_cap = CapabilityToken {
                handle: h,
                kind: CapabilityKind::PciDeviceBar,
                _pad: 0,
                rights: r,
                base_vaddr: ADM_MMIO_VA,
                byte_len: (map_pages * PAGE_SIZE_4K) as u64,
                kernel_seal: mint_package_seal(sandbox_dom_id, h, CapabilityKind::PciDeviceBar, r),
            };
        }
    } else {
        ctx.irq_line = (10 + (slot_idx % 6)) as u8;
    }

    let dma_h = NEXT_DRIVER_HANDLE.fetch_add(1, Ordering::Relaxed);
    let dma_r = CapabilityRights(
        CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::DMA_SUBMIT.0,
    );
    ctx.dma_cap = CapabilityToken {
        handle: dma_h,
        kind: CapabilityKind::SharedMemoryPage,
        _pad: 0,
        rights: dma_r,
        base_vaddr: ADM_DMA_VA,
        byte_len: (dma_pages * PAGE_SIZE_4K) as u64,
        kernel_seal: mint_package_seal(sandbox_dom_id, dma_h, CapabilityKind::SharedMemoryPage, dma_r),
    };

    let irq_h = NEXT_DRIVER_HANDLE.fetch_add(1, Ordering::Relaxed);
    let irq_r = CapabilityRights(CapabilityRights::READ.0 | CapabilityRights::IRQ_ACK.0);
    ctx.irq_cap = CapabilityToken {
        handle: irq_h,
        kind: CapabilityKind::IrqChannel,
        _pad: 0,
        rights: irq_r,
        base_vaddr: ctx.irq_line as u64,
        byte_len: 1,
        kernel_seal: mint_package_seal(sandbox_dom_id, irq_h, CapabilityKind::IrqChannel, irq_r),
    };

    let con_h = NEXT_DRIVER_HANDLE.fetch_add(1, Ordering::Relaxed);
    let con_r = CapabilityRights::CONSOLE_IO;
    ctx.console_cap = CapabilityToken {
        handle: con_h,
        kind: CapabilityKind::ConsolePort,
        _pad: 0,
        rights: con_r,
        base_vaddr: 0,
        byte_len: 0,
        kernel_seal: mint_package_seal(sandbox_dom_id, con_h, CapabilityKind::ConsolePort, con_r),
    };

    let mut caps = [CapabilityToken::EMPTY; 6];
    let mut cap_count = 0usize;
    caps[cap_count] = ctx.console_cap;
    cap_count += 1;

    let pm_info = unsafe { ACPI_PM_INFO };
    ctx.acpi_pm1a_cnt_blk = pm_info.pm1a_cnt_blk;
    ctx.acpi_pm1b_cnt_blk = pm_info.pm1b_cnt_blk;
    ctx.acpi_slp_typa_s3 = pm_info.slp_typ_s3;
    ctx.acpi_slp_typa_s5 = pm_info.slp_typ_s5;
    ctx.acpi_reset_port = pm_info.reset_port;
    if hdr.module_id == ADM_ID_ACPI_POWER {
        let pm_h = NEXT_DRIVER_HANDLE.fetch_add(1, Ordering::Relaxed);
        let pm_r = CapabilityRights(
            CapabilityRights::READ.0
                | CapabilityRights::WRITE.0
                | CapabilityRights::POWER_CONTROL.0,
        );
        ctx.pm_io_cap = CapabilityToken {
            handle: pm_h,
            kind: CapabilityKind::PowerControl,
            _pad: 0,
            rights: pm_r,
            base_vaddr: pm_info.pm1a_cnt_blk as u64,
            byte_len: pm_info.reset_port as u64,
            kernel_seal: mint_package_seal(sandbox_dom_id, pm_h, CapabilityKind::PowerControl, pm_r),
        };
        caps[cap_count] = ctx.pm_io_cap;
        cap_count += 1;
    }

    let mut extra_pages = 0usize;
    if hdr.module_id == ADM_ID_ABANTOFS {
        let Some(req_phys) = alloc_frame() else {
            space.free_user_address_space();
            return Err("OOM mapping ADM VFS request page");
        };
        if space
            .map_4k(
                ADM_VFS_REQ_VA,
                req_phys,
                FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
            )
            .is_err()
        {
            free_frame(req_phys);
            space.free_user_address_space();
            return Err("map_4k failed on ADM VFS request page");
        }
        extra_pages += 1;

        for p in 0..ADM_VFS_DATA_PAGES {
            let Some(frame) = alloc_frame() else {
                space.free_user_address_space();
                return Err("OOM mapping ADM VFS data window");
            };
            if space
                .map_4k(
                    ADM_VFS_DATA_VA + (p * PAGE_SIZE_4K) as u64,
                    frame,
                    FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                )
                .is_err()
            {
                free_frame(frame);
                space.free_user_address_space();
                return Err("map_4k failed on ADM VFS data window");
            }
            extra_pages += 1;
        }

        let (part_base, part_sectors) = unsafe { AFS24_PART_INFO };
        ctx.block_ops.part_base_lba = part_base;
        ctx.block_ops.total_sectors = part_sectors;
        if part_sectors > 0 {
            let nvme_h = NEXT_DRIVER_HANDLE.fetch_add(1, Ordering::Relaxed);
            let nvme_r = CapabilityRights(
                CapabilityRights::READ.0
                    | CapabilityRights::WRITE.0
                    | CapabilityRights::NVME_BLOCK_IO.0,
            );
            ctx.nvme_cap = CapabilityToken {
                handle: nvme_h,
                kind: CapabilityKind::NvmeNamespace,
                _pad: 0,
                rights: nvme_r,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: mint_package_seal(
                    sandbox_dom_id,
                    nvme_h,
                    CapabilityKind::NvmeNamespace,
                    nvme_r,
                ),
            };
            caps[cap_count] = ctx.nvme_cap;
            cap_count += 1;
        }
    }

    if hdr.module_id == ADM_ID_NETSTACK {
        let Some(req_phys) = alloc_frame() else {
            space.free_user_address_space();
            return Err("OOM mapping ADM NET request page");
        };
        if space
            .map_4k(
                ADM_NET_REQ_VA,
                req_phys,
                FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
            )
            .is_err()
        {
            free_frame(req_phys);
            space.free_user_address_space();
            return Err("map_4k failed on ADM NET request page");
        }
        extra_pages += 1;

        for p in 0..ADM_NET_DATA_PAGES {
            let Some(frame) = alloc_frame() else {
                space.free_user_address_space();
                return Err("OOM mapping ADM NET data window");
            };
            if space
                .map_4k(
                    ADM_NET_DATA_VA + (p * PAGE_SIZE_4K) as u64,
                    frame,
                    FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                )
                .is_err()
            {
                free_frame(frame);
                space.free_user_address_space();
                return Err("map_4k failed on ADM NET data window");
            }
            extra_pages += 1;
        }

        if let Some((net_phys, net_pages)) = unsafe { NET_RING_PHYS } {
            let mut mapped_ok = true;
            for p in 0..net_pages {
                if space
                    .map_4k(
                        ADM_NET_RING_VA + (p * PAGE_SIZE_4K) as u64,
                        net_phys + (p * PAGE_SIZE_4K) as u64,
                        FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                    )
                    .is_err()
                {
                    mapped_ok = false;
                    break;
                }
            }
            if mapped_ok {
                let net_h = NEXT_DRIVER_HANDLE.fetch_add(1, Ordering::Relaxed);
                let net_r = CapabilityRights(
                    CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::NET_IO.0
                        | CapabilityRights::MESH_ROUTE.0,
                );
                ctx.net_ring_cap = CapabilityToken {
                    handle: net_h,
                    kind: CapabilityKind::NetDeviceRing,
                    _pad: 0,
                    rights: net_r,
                    base_vaddr: ADM_NET_RING_VA,
                    byte_len: (net_pages * PAGE_SIZE_4K) as u64,
                    kernel_seal: mint_package_seal(
                        sandbox_dom_id,
                        net_h,
                        CapabilityKind::NetDeviceRing,
                        net_r,
                    ),
                };
                if cap_count < caps.len() {
                    caps[cap_count] = ctx.net_ring_cap;
                    cap_count += 1;
                }
            }
        }
    }

    if hdr.module_id == ADM_ID_ASUTRA_GPU {
        // 1. Map PCI BAR4 (modern VirtIO-GPU capabilities live in BAR4 MMIO)
        if let Some(dev) = matched_pci {
            if !dev.bar4_is_io && dev.bar4 != 0 {
                let bar4_base = dev.bar4 & !0xFFF;
                for p in 0..8usize {
                    let _ = space.map_4k(
                        ADM_GPU_BAR4_VA + (p * PAGE_SIZE_4K) as u64,
                        bar4_base + (p * PAGE_SIZE_4K) as u64,
                        FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_CACHE_DISABLE | FLAG_NO_EXECUTE,
                    );
                }
            }
        }
        // 2. Map UEFI GOP framebuffer into `ADM_GPU_GOP_VA` for AVX2/Scalar scanout fallback
        if let Some((gop_phys, gop_w, gop_h, gop_pitch, gop_bpp)) = crate::hw::gpu::gop_fb_info() {
            ctx.gop_fb_phys = gop_phys;
            ctx.screen_width = gop_w;
            ctx.screen_height = gop_h;
            ctx.gop_fb_pitch = gop_pitch;
            ctx.gop_bpp = gop_bpp as u8;
            let total_gop_bytes = (gop_pitch as usize).saturating_mul(gop_h as usize);
            let gop_pages = ((total_gop_bytes + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K).min(2048);
            for p in 0..gop_pages {
                let _ = space.map_4k(
                    ADM_GPU_GOP_VA + (p * PAGE_SIZE_4K) as u64,
                    gop_phys + (p * PAGE_SIZE_4K) as u64,
                    FLAG_PRESENT
                        | FLAG_USER
                        | FLAG_WRITABLE
                        | write_combining_flags()
                        | FLAG_NO_EXECUTE
                        | FLAG_BORROWED,
                );
            }
        }
        // 3. Map zero-copy GDI request page + 32 KiB staging data window
        let Some(req_phys) = alloc_frame() else {
            space.free_user_address_space();
            return Err("OOM mapping ADM GDI request page");
        };
        if space
            .map_4k(
                ADM_GDI_REQ_VA,
                req_phys,
                FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
            )
            .is_err()
        {
            free_frame(req_phys);
            space.free_user_address_space();
            return Err("map_4k failed on ADM GDI request page");
        }
        extra_pages += 1;

        for p in 0..ADM_GDI_DATA_PAGES {
            let Some(frame) = alloc_frame() else {
                space.free_user_address_space();
                return Err("OOM mapping ADM GDI data window");
            };
            if space
                .map_4k(
                    ADM_GDI_DATA_VA + (p * PAGE_SIZE_4K) as u64,
                    frame,
                    FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                )
                .is_err()
            {
                free_frame(frame);
                space.free_user_address_space();
                return Err("map_4k failed on ADM GDI data window");
            }
            extra_pages += 1;
        }
    }

    let nl = normalized_name.len().min(32);
    ctx.driver_name[..nl].copy_from_slice(&normalized_name[..nl]);

    let Some(ctx_phys) = alloc_frame() else {
        space.free_user_address_space();
        return Err("OOM mapping DriverContext");
    };
    if space
        .map_4k(
            ADM_CONTEXT_VA,
            ctx_phys,
            FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
        )
        .is_err()
    {
        free_frame(ctx_phys);
        space.free_user_address_space();
        return Err("map_4k failed on DriverContext");
    }
    unsafe {
        core::ptr::write_volatile((hhdm + ctx_phys) as *mut DriverContext, ctx);
    }

    let total_mapped =
        ((payload_pages + ADM_STACK_PAGES + dma_pages + extra_pages + 2) * PAGE_SIZE_4K) as u64;
    let pl = path_in.len().min(96);

    unsafe {
        let mut entry = AdmRegistrySlot::EMPTY;
        entry.state = ADM_STATE_UPDATING;
        entry.pkg_kind = PKG_KIND_ADM;
        entry.running = true;
        entry.magic = ADM_MAGIC;
        entry.slot_id = (slot_idx + 1) as u32;
        entry.module_id = hdr.module_id;
        entry.version = hdr.version;
        entry.driver_rev = ctx.driver_rev;
        entry.pci_vendor_id = hdr.pci_vendor_id;
        entry.pci_device_id = hdr.pci_device_id;
        entry.irq_line = ctx.irq_line;
        entry.irq_claimed = true;
        entry.mapped_bytes = total_mapped;
        entry.checksum = hdr.checksum;
        entry.entry_offset = hdr.entry_offset;
        entry.exit_offset = hdr.unload_offset;
        entry.name_len = nl as u8;
        entry.name[..nl].copy_from_slice(&normalized_name[..nl]);
        entry.path_len = pl as u8;
        entry.path[..pl].copy_from_slice(&path_in[..pl]);
        entry.space = space;
        entry.context_phys = ctx_phys;
        entry.caps = caps;
        entry.cap_count = cap_count;
        ADM_REGISTRY[slot_idx] = entry;
    }

    let (adm_ring_base, adm_ring_bytes) = if hdr.module_id == ADM_ID_NETSTACK {
        (ADM_NET_RING_VA, ADM_NET_DATA_MAX as u32)
    } else if hdr.module_id == ADM_ID_ABANTOFS {
        (ADM_VFS_DATA_VA, ADM_VFS_DATA_MAX as u32)
    } else {
        (ADM_DMA_VA, (dma_pages * PAGE_SIZE_4K) as u32)
    };
    let _adm_enclave = crate::proc::enclave_provision_domain(
        sandbox_dom_id,
        ADM_STACK_VA,
        (ADM_STACK_PAGES * PAGE_SIZE_4K) as u32,
        adm_ring_base,
        adm_ring_bytes,
    );

    let _adm_pqc_seal = crate::proc::pqc_seal::pqc_mint_module_handshake_seal(
        u32::from_le_bytes(ADM_MAGIC),
        ADM_MODULE_BASE_VA + (hdr.entry_offset as u64),
        hdr.checksum,
        unsafe { ADM_REGISTRY[slot_idx].space.pml4_phys },
    );
    mark_catalog_persisted_package(PKG_KIND_ADM, normalized_name, raw_slice);

    Ok(PreparedSandbox {
        slot_idx,
        pkg_kind: PKG_KIND_ADM,
        needs_immediate_exec: true,
        space,
        entry_rip: ADM_MODULE_BASE_VA + (hdr.entry_offset as u64),
        stack_top,
        context_vaddr: ADM_CONTEXT_VA,
        caps,
        cap_count,
    })
}

fn prepare_aep_app_sandbox(
    slot_idx: usize,
    raw_slice: &[u8],
    normalized_name: &[u8],
    path_in: &[u8],
) -> Result<PreparedSandbox, &'static str> {
    let hhdm = hhdm_offset();
    let (hdr, payload) = AepAppHeader::parse(raw_slice)?;
    let space = AddressSpace::new_user_isolated().ok_or("OOM creating .aep sandbox CR3")?;
    let payload_pages = (payload.len() + PAGE_SIZE_4K - 1) / PAGE_SIZE_4K;

    // 1. Map `.aep` code & data at canonical Ring-3 VA `AEP_APP_BASE_VA`
    let mut copied = 0usize;
    for p in 0..payload_pages {
        let Some(frame) = alloc_frame() else {
            space.free_user_address_space();
            return Err("OOM mapping .aep payload");
        };
        if space
            .map_4k(
                AEP_APP_BASE_VA + (p * PAGE_SIZE_4K) as u64,
                frame,
                FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE,
            )
            .is_err()
        {
            free_frame(frame);
            space.free_user_address_space();
            return Err("map_4k failed on .aep payload");
        }
        let chunk = payload.len().saturating_sub(copied).min(PAGE_SIZE_4K);
        if chunk > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(payload.as_ptr().add(copied), (hhdm + frame) as *mut u8, chunk);
            }
            copied += chunk;
        }
    }

    // 2. Map Ring-3 return trampoline at `AEP_RETURN_STUB_VA`
    let Some(stub_phys) = alloc_frame() else {
        space.free_user_address_space();
        return Err("OOM mapping .aep return stub");
    };
    if space
        .map_4k(AEP_RETURN_STUB_VA, stub_phys, FLAG_PRESENT | FLAG_USER)
        .is_err()
    {
        free_frame(stub_phys);
        space.free_user_address_space();
        return Err("map_4k failed on .aep return stub");
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            RING3_EXIT_TRAMPOLINE.as_ptr(),
            (hhdm + stub_phys) as *mut u8,
            RING3_EXIT_TRAMPOLINE.len(),
        );
    }

    // 3. Map 16 KiB NX stack at `AEP_STACK_VA`
    let mut top_stack_phys = 0u64;
    for p in 0..ADM_STACK_PAGES {
        let Some(frame) = alloc_frame() else {
            space.free_user_address_space();
            return Err("OOM mapping .aep stack");
        };
        if space
            .map_4k(
                AEP_STACK_VA + (p * PAGE_SIZE_4K) as u64,
                frame,
                FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
            )
            .is_err()
        {
            free_frame(frame);
            space.free_user_address_space();
            return Err("map_4k failed on .aep stack");
        }
        top_stack_phys = frame;
    }
    let stack_top = AEP_STACK_VA + (ADM_STACK_PAGES * PAGE_SIZE_4K) as u64 - 8;
    unsafe {
        let ret_slot = (hhdm + top_stack_phys + PAGE_SIZE_4K as u64 - 8) as *mut u64;
        core::ptr::write_volatile(ret_slot, AEP_RETURN_STUB_VA);
    }

    // 4. Map 32 KiB isolated NX user-space heap RAM at `AEP_HEAP_VA` (zero hardware DMA!)
    for p in 0..AEP_HEAP_PAGES {
        let Some(frame) = alloc_frame() else {
            space.free_user_address_space();
            return Err("OOM mapping .aep user heap");
        };
        if space
            .map_4k(
                AEP_HEAP_VA + (p * PAGE_SIZE_4K) as u64,
                frame,
                FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
            )
            .is_err()
        {
            free_frame(frame);
            space.free_user_address_space();
            return Err("map_4k failed on .aep user heap");
        }
    }

    // 5. Map shared `AsutraCommandRing` ONLY (no MMIO, no DMA, no IRQ, no NVMe block IO)
    let sandbox_dom_id = 1000u64 + (slot_idx as u64);
    crate::proc::shield_register_domain(sandbox_dom_id);
    let mut ctx = AppContext::EMPTY;
    ctx.abi_magic = ABANTO_ABI_MAGIC;
    ctx.app_id = hdr.app_id;
    ctx.app_rev = hdr.app_rev.max(1);
    ctx.window_flags = hdr.window_flags;
    ctx.window_x = 340 + ((slot_idx % 4) as i32) * 32;
    ctx.window_y = 130 + ((slot_idx % 4) as i32) * 28;
    ctx.window_w = 460;
    ctx.window_h = 250;
    ctx.user_heap_vaddr = AEP_HEAP_VA;
    ctx.user_heap_bytes = (AEP_HEAP_PAGES * PAGE_SIZE_4K) as u64;

    let mut caps = [CapabilityToken::EMPTY; 6];
    let mut cap_cnt = 0usize;

    let con_h = NEXT_DRIVER_HANDLE.fetch_add(1, Ordering::Relaxed);
    let con_r = CapabilityRights::CONSOLE_IO;
    ctx.console_cap = CapabilityToken {
        handle: con_h,
        kind: CapabilityKind::ConsolePort,
        _pad: 0,
        rights: con_r,
        base_vaddr: 0,
        byte_len: 0,
        kernel_seal: mint_package_seal(sandbox_dom_id, con_h, CapabilityKind::ConsolePort, con_r),
    };
    caps[cap_cnt] = ctx.console_cap;
    cap_cnt += 1;

    let ring_info = unsafe { GPU_RING_PHYS };
    if let Some((ring_phys, ring_pages)) = ring_info {
        for p in 0..ring_pages {
            if space
                .map_4k(
                    AEP_GPU_RING_VA + (p * PAGE_SIZE_4K) as u64,
                    ring_phys + (p * PAGE_SIZE_4K) as u64,
                    FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                )
                .is_err()
            {
                space.free_user_address_space();
                return Err("map_4k failed on AEP AsutraCommandRing");
            }
        }
        let gpu_h = NEXT_DRIVER_HANDLE.fetch_add(1, Ordering::Relaxed);
        let gpu_r = CapabilityRights(
            CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::GPU_RING_SUBMIT.0,
        );
        ctx.gpu_ring_cap = CapabilityToken {
            handle: gpu_h,
            kind: CapabilityKind::GpuCommandRing,
            _pad: 0,
            rights: gpu_r,
            base_vaddr: AEP_GPU_RING_VA,
            byte_len: (ring_pages * PAGE_SIZE_4K) as u64,
            kernel_seal: mint_package_seal(sandbox_dom_id, gpu_h, CapabilityKind::GpuCommandRing, gpu_r),
        };
        caps[cap_cnt] = ctx.gpu_ring_cap;
        cap_cnt += 1;
    }

    let afs_h = NEXT_DRIVER_HANDLE.fetch_add(1, Ordering::Relaxed);
    let afs_r = CapabilityRights(
        CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::AFS_USER_FILE_IO.0,
    );
    ctx.afs_file_cap = CapabilityToken {
        handle: afs_h,
        kind: CapabilityKind::AfsUserFile,
        _pad: 0,
        rights: afs_r,
        base_vaddr: AEP_HEAP_VA,
        byte_len: (AEP_HEAP_PAGES * PAGE_SIZE_4K) as u64,
        kernel_seal: mint_package_seal(sandbox_dom_id, afs_h, CapabilityKind::AfsUserFile, afs_r),
    };
    caps[cap_cnt] = ctx.afs_file_cap;
    cap_cnt += 1;

    let nl = normalized_name.len().min(32);
    ctx.app_name[..nl].copy_from_slice(&normalized_name[..nl]);
    ctx.window_title[..nl].copy_from_slice(&normalized_name[..nl]);

    // 6. Map AppContext page at `AEP_CONTEXT_VA`
    let Some(ctx_phys) = alloc_frame() else {
        space.free_user_address_space();
        return Err("OOM mapping AppContext");
    };
    if space
        .map_4k(
            AEP_CONTEXT_VA,
            ctx_phys,
            FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
        )
        .is_err()
    {
        free_frame(ctx_phys);
        space.free_user_address_space();
        return Err("map_4k failed on AppContext");
    }
    unsafe {
        core::ptr::write_volatile((hhdm + ctx_phys) as *mut AppContext, ctx);
    }

    let total_mapped = ((payload_pages + ADM_STACK_PAGES + AEP_HEAP_PAGES + 2) * PAGE_SIZE_4K) as u64;
    let pl = path_in.len().min(96);

    unsafe {
        let mut entry = AdmRegistrySlot::EMPTY;
        entry.state = ADM_STATE_ACTIVE;
        entry.pkg_kind = PKG_KIND_AEP;
        entry.running = false;
        entry.magic = AEP_MAGIC;
        entry.slot_id = (slot_idx + 1) as u32;
        entry.module_id = hdr.app_id;
        entry.version = hdr.version;
        entry.driver_rev = ctx.app_rev;
        entry.pci_vendor_id = 0xFFFF;
        entry.pci_device_id = 0xFFFF;
        entry.irq_line = 0xFF;
        entry.irq_claimed = false;
        entry.mapped_bytes = total_mapped;
        entry.checksum = hdr.checksum;
        entry.entry_offset = hdr.entry_offset;
        entry.exit_offset = hdr.exit_offset;
        entry.name_len = nl as u8;
        entry.name[..nl].copy_from_slice(&normalized_name[..nl]);
        entry.path_len = pl as u8;
        entry.path[..pl].copy_from_slice(&path_in[..pl]);
        entry.space = space;
        entry.context_phys = ctx_phys;
        entry.caps = caps;
        entry.cap_count = cap_cnt;
        ADM_REGISTRY[slot_idx] = entry;
    }

    let (aep_ring_base, aep_ring_bytes) = if let Some((_, ring_pages)) = ring_info {
        (AEP_GPU_RING_VA, (ring_pages * PAGE_SIZE_4K) as u32)
    } else {
        (AEP_HEAP_VA, (AEP_HEAP_PAGES * PAGE_SIZE_4K) as u32)
    };
    let _aep_enclave = crate::proc::enclave_provision_domain(
        sandbox_dom_id,
        AEP_STACK_VA,
        (ADM_STACK_PAGES * PAGE_SIZE_4K) as u32,
        aep_ring_base,
        aep_ring_bytes,
    );

    let pqc_seal = crate::proc::pqc_seal::pqc_mint_module_handshake_seal(
        u32::from_le_bytes(AEP_MAGIC),
        AEP_APP_BASE_VA + (hdr.entry_offset as u64),
        hdr.checksum,
        unsafe { ADM_REGISTRY[slot_idx].space.pml4_phys },
    );
    mark_catalog_persisted_package(PKG_KIND_AEP, normalized_name, raw_slice);
    let name_str = core::str::from_utf8(normalized_name).unwrap_or("app");
    let app_id = hdr.app_id;
    let app_checksum = hdr.checksum;
    crate::kprintln!(
        "[AEP] Installed slot #{} '{}' (app_id={}, rev=v{}.0, fnv64={:#x}, pqc_seal={:#x}, NO-HW caps: Heap+AFS+AsutraRing)",
        slot_idx + 1,
        name_str,
        app_id,
        ctx.app_rev,
        app_checksum,
        pqc_seal
    );
    REGISTRY_GENERATION.fetch_add(1, Ordering::AcqRel);

    Ok(PreparedSandbox {
        slot_idx,
        pkg_kind: PKG_KIND_AEP,
        needs_immediate_exec: false,
        space,
        entry_rip: AEP_APP_BASE_VA + (hdr.entry_offset as u64),
        stack_top,
        context_vaddr: AEP_CONTEXT_VA,
        caps,
        cap_count: cap_cnt,
    })
}

pub fn finish_install(slot_idx: usize, exit_code: i64) -> Result<u32, &'static str> {
    let hhdm = hhdm_offset();
    unsafe {
        let slot = &mut ADM_REGISTRY[slot_idx];
        if slot.pkg_kind == PKG_KIND_AEP {
            if exit_code < 0 {
                return Err("App app_main returned error");
            }
            let ctx = core::ptr::read_volatile((hhdm + slot.context_phys) as *const AppContext);
            slot.driver_rev = ctx.app_rev.max(1);
            slot.state = ADM_STATE_ACTIVE;
            slot.running = true;
            let id = slot.slot_id;
            let name = core::str::from_utf8(&slot.name[..(slot.name_len as usize).min(32)]).unwrap_or("aep");
            crate::kprintln!(
                "[AEP] Running slot #{} '{}' in ASUTRA GUI sandbox (rev=v{}.0, heap={} KiB, ZERO HW caps)",
                id,
                name,
                slot.driver_rev,
                ctx.user_heap_bytes / 1024
            );
            REGISTRY_GENERATION.fetch_add(1, Ordering::AcqRel);
            return Ok(id);
        }

        let ctx = core::ptr::read_volatile((hhdm + slot.context_phys) as *const DriverContext);
        if exit_code < 0 {
            let sp = slot.space;
            *slot = AdmRegistrySlot::EMPTY;
            sp.free_user_address_space();
            return Err("Driver module_init returned error");
        }
        slot.driver_rev = ctx.driver_rev.max(1);
        slot.state = ADM_STATE_ACTIVE;
        slot.running = true;
        if slot.module_id == ADM_ID_ABANTOFS {
            if let Some(dispatch_fn) = ctx.vfs_dispatch {
                ACTIVE_FS_SLOT = Some(slot_idx);
                ACTIVE_FS_DISPATCH_RIP = dispatch_fn as usize as u64;
                crate::kprintln!(
                    "[VFS] Bound active filesystem driver slot #{} (vfs_dispatch={:#x})",
                    slot.slot_id,
                    ACTIVE_FS_DISPATCH_RIP
                );
            }
        }
        if let (Some(read_fn), Some(write_fn)) = (ctx.block_read_lba, ctx.block_write_lba) {
            let _ = kernel_register_block_device_with_cr3(
                slot.space.pml4_phys,
                Some(read_fn),
                Some(write_fn),
                ctx.block_ops.total_sectors,
            );
        }
        if let Some(power_fn) = ctx.power_control_fn {
            ACTIVE_POWER_SLOT = Some(slot_idx);
            ACTIVE_POWER_FN_RIP = power_fn as usize as u64;
            crate::kprintln!(
                "[POWER] Bound active ACPI/PM driver slot #{} (pm1a={:#x}, s5={}, power_fn={:#x})",
                slot.slot_id,
                ctx.acpi_pm1a_cnt_blk,
                ctx.acpi_slp_typa_s5,
                ACTIVE_POWER_FN_RIP
            );
        }
        if slot.module_id == ADM_ID_NETSTACK {
            if let Some(net_fn) = ctx.net_dispatch {
                ACTIVE_NET_SLOT = Some(slot_idx);
                ACTIVE_NET_DISPATCH_RIP = net_fn as usize as u64;
                crate::kprintln!(
                    "[NET] Bound active network stack driver slot #{} (net_dispatch={:#x})",
                    slot.slot_id,
                    ACTIVE_NET_DISPATCH_RIP
                );
            }
        }
        if slot.module_id == ADM_ID_PS2_MOUSE {
            if let Some(poll_fn) = ctx.input_poll_fn {
                ACTIVE_PS2_MOUSE_SLOT = Some(slot_idx);
                ACTIVE_PS2_MOUSE_POLL_RIP = poll_fn as usize as u64;
                crate::kprintln!(
                    "[INPUT] Bound active PS/2 mouse/touchpad driver slot #{} (poll_fn={:#x})",
                    slot.slot_id,
                    ACTIVE_PS2_MOUSE_POLL_RIP
                );
            }
        }
        if slot.module_id == ADM_ID_USB_XHCI_HID {
            if let Some(poll_fn) = ctx.input_poll_fn {
                ACTIVE_USB_HID_SLOT = Some(slot_idx);
                ACTIVE_USB_HID_POLL_RIP = poll_fn as usize as u64;
                crate::kprintln!(
                    "[INPUT] Bound active USB xHCI HID driver slot #{} (poll_fn={:#x})",
                    slot.slot_id,
                    ACTIVE_USB_HID_POLL_RIP
                );
            }
        }
        if slot.module_id == ADM_ID_HYBRID_INPUT {
            if let Some(poll_fn) = ctx.input_poll_fn {
                ACTIVE_HYBRID_INPUT_SLOT = Some(slot_idx);
                ACTIVE_HYBRID_INPUT_POLL_RIP = poll_fn as usize as u64;
                crate::kprintln!(
                    "[INPUT] Bound active unified hybrid_input.adm driver slot #{} (poll_fn={:#x})",
                    slot.slot_id,
                    ACTIVE_HYBRID_INPUT_POLL_RIP
                );
            }
        }
        if slot.module_id == ADM_ID_ASUTRA_GPU {
            if let Some(gdi_fn) = ctx.gdi_dispatch {
                ACTIVE_GDI_SLOT = Some(slot_idx);
                ACTIVE_GDI_DISPATCH_RIP = gdi_fn as usize as u64;
                crate::proc::gdi_mgr::clear_driver_mappings_flag();
                crate::proc::gdi_mgr::on_gpu_driver_status_changed(true);
                crate::kprintln!(
                    "[GPU] Bound active asutra_gpu.adm GDI v1.0 driver slot #{} (gdi_dispatch={:#x})",
                    slot.slot_id,
                    ACTIVE_GDI_DISPATCH_RIP
                );
            }
        }
        let id = slot.slot_id;
        let name = core::str::from_utf8(&slot.name[..(slot.name_len as usize).min(32)]).unwrap_or("adm");
        crate::kprintln!(
            "[ADM] Activated slot #{} '{}' (id={}, rev=v{}.0, fnv64={:#x}, irq={}, mem={} KiB)",
            id,
            name,
            slot.module_id,
            slot.driver_rev,
            slot.checksum,
            slot.irq_line,
            slot.mapped_bytes / 1024
        );
        REGISTRY_GENERATION.fetch_add(1, Ordering::AcqRel);
        Ok(id)
    }
}

/// Ensures an active GDI buffer's physical frames are mapped inside `asutra_gpu.adm`'s CR3
/// at `ADM_GPU_BACKING_BASE_VA + slot_idx * ADM_GPU_BACKING_STRIDE` for zero-copy blit/scanout.
fn ensure_buffer_mapped_into_gpu_driver(slot_idx: usize, gpu_space: &AddressSpace) {
    let Some(buf) = crate::proc::gdi_mgr::get_buffer_snapshot(slot_idx) else {
        return;
    };
    if buf.mapped_in_gpu_drv || buf.phys_addr == 0 || buf.page_count == 0 {
        return;
    }
    let va_base = ADM_GPU_BACKING_BASE_VA + (slot_idx as u64) * ADM_GPU_BACKING_STRIDE;
    let max_pages = (ADM_GPU_BACKING_STRIDE as usize) / PAGE_SIZE_4K;
    let pages = buf.page_count.min(max_pages);
    for p in 0..pages {
        let va = va_base + (p * PAGE_SIZE_4K) as u64;
        let _ = gpu_space.map_4k(
            va,
            buf.phys_addr + (p * PAGE_SIZE_4K) as u64,
            FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE | FLAG_BORROWED,
        );
    }
    crate::proc::gdi_mgr::mark_buffer_mapped_in_gpu_drv(slot_idx, true);
}

/// Prepares an isolated Ring-3 call into `asutra_gpu.adm`'s `gdi_dispatch(ctx, req, data_ptr)`.
pub fn prepare_gdi_dispatch(
    op: GdiOp,
    slot_hint: Option<usize>,
    req: &GdiRequest,
    caller_data: &[u8],
) -> Result<PreparedSandbox, &'static str> {
    let hhdm = hhdm_offset();
    unsafe {
        let Some(slot_idx) = ACTIVE_GDI_SLOT else {
            return Err("No asutra_gpu.adm driver loaded");
        };
        let dispatch_rip = ACTIVE_GDI_DISPATCH_RIP;
        if dispatch_rip == 0 {
            return Err("Active GPU driver has no gdi_dispatch handler");
        }
        let slot = &ADM_REGISTRY[slot_idx];
        if slot.state != ADM_STATE_ACTIVE || slot.pkg_kind != PKG_KIND_ADM {
            return Err("Active asutra_gpu.adm slot is not running");
        }

        if let Some(buf_idx) = slot_hint {
            if matches!(
                op,
                GdiOp::CreateBuffer
                    | GdiOp::ImportBuffer
                    | GdiOp::SubmitCommands
                    | GdiOp::Present
                    | GdiOp::SetCursor
            ) {
                ensure_buffer_mapped_into_gpu_driver(buf_idx, &slot.space);
            }
        }

        let req_phys = slot
            .space
            .translate(ADM_GDI_REQ_VA)
            .ok_or("Missing ADM_GDI_REQ_VA page")?;
        let mut staged_req = *req;
        staged_req.data_cap = (req.data_cap as usize).min(ADM_GDI_DATA_MAX) as u32;
        staged_req.bytes_transferred = 0;
        core::ptr::write_volatile((hhdm + req_phys) as *mut GdiRequest, staged_req);

        let copy_len = caller_data.len().min(ADM_GDI_DATA_MAX);
        if copy_len > 0 {
            let mut written = 0usize;
            while written < copy_len {
                let page_idx = written / PAGE_SIZE_4K;
                let page_off = written % PAGE_SIZE_4K;
                let chunk = (PAGE_SIZE_4K - page_off).min(copy_len - written);
                let data_phys = slot
                    .space
                    .translate(ADM_GDI_DATA_VA + (page_idx * PAGE_SIZE_4K) as u64)
                    .ok_or("Missing ADM_GDI_DATA_VA page")?;
                core::ptr::copy_nonoverlapping(
                    caller_data.as_ptr().add(written),
                    (hhdm + data_phys + page_off as u64) as *mut u8,
                    chunk,
                );
                written += chunk;
            }
        }

        let top_stack_phys = slot
            .space
            .translate(ADM_STACK_VA + ((ADM_STACK_PAGES - 1) * PAGE_SIZE_4K) as u64)
            .ok_or("Missing .adm stack page")?;
        let stack_top = ADM_STACK_VA + (ADM_STACK_PAGES * PAGE_SIZE_4K) as u64 - 8;
        let ret_slot = (hhdm + top_stack_phys + PAGE_SIZE_4K as u64 - 8) as *mut u64;
        core::ptr::write_volatile(ret_slot, ADM_RETURN_STUB_VA);

        Ok(PreparedSandbox {
            slot_idx,
            pkg_kind: PKG_KIND_ADM,
            needs_immediate_exec: true,
            space: slot.space,
            entry_rip: dispatch_rip,
            stack_top,
            context_vaddr: ADM_CONTEXT_VA,
            caps: slot.caps,
            cap_count: slot.cap_count,
        })
    }
}

/// Reads back the updated `GdiRequest` and output bytes after `asutra_gpu.adm` returns.
pub fn finish_gdi_dispatch(
    slot_idx: usize,
    out_req: &mut GdiRequest,
    out_data: &mut [u8],
) -> Result<usize, &'static str> {
    let hhdm = hhdm_offset();
    unsafe {
        let slot = &ADM_REGISTRY[slot_idx];
        let req_phys = slot
            .space
            .translate(ADM_GDI_REQ_VA)
            .ok_or("Missing ADM_GDI_REQ_VA page")?;
        let mut res_req = core::ptr::read_volatile((hhdm + req_phys) as *const GdiRequest);
        let avail = (res_req.bytes_transferred as usize)
            .min(out_data.len())
            .min(ADM_GDI_DATA_MAX);
        if avail > 0 {
            let mut copied = 0usize;
            while copied < avail {
                let page_idx = copied / PAGE_SIZE_4K;
                let page_off = copied % PAGE_SIZE_4K;
                let chunk = (PAGE_SIZE_4K - page_off).min(avail - copied);
                let data_phys = slot
                    .space
                    .translate(ADM_GDI_DATA_VA + (page_idx * PAGE_SIZE_4K) as u64)
                    .ok_or("Missing ADM_GDI_DATA_VA page")?;
                core::ptr::copy_nonoverlapping(
                    (hhdm + data_phys + page_off as u64) as *const u8,
                    out_data.as_mut_ptr().add(copied),
                    chunk,
                );
                copied += chunk;
            }
        }
        res_req.bytes_transferred = avail as u32;
        *out_req = res_req;
        Ok(avail)
    }
}

/// Prepares an isolated Ring-3 call into the currently active filesystem `.adm` driver's
/// `vfs_dispatch(ctx, req)` entry point, staging `req` and up to 32 KiB payload bytes.
pub fn prepare_vfs_dispatch(
    req: &VfsOpRequest,
    caller_data: &[u8],
) -> Result<PreparedSandbox, &'static str> {
    let hhdm = hhdm_offset();
    unsafe {
        let Some(slot_idx) = ACTIVE_FS_SLOT else {
            return Err("No filesystem .adm driver mounted");
        };
        let dispatch_rip = ACTIVE_FS_DISPATCH_RIP;
        if dispatch_rip == 0 {
            return Err("Active filesystem driver has no vfs_dispatch export");
        }
        let slot = &ADM_REGISTRY[slot_idx];
        if slot.state != ADM_STATE_ACTIVE || slot.pkg_kind != PKG_KIND_ADM {
            return Err("Active filesystem slot is not running");
        }

        let req_phys = slot
            .space
            .translate(ADM_VFS_REQ_VA)
            .ok_or("Missing ADM_VFS_REQ_VA page")?;
        let mut staged_req = *req;
        staged_req.data_ptr = ADM_VFS_DATA_VA;
        staged_req.data_cap = (req.data_cap as usize).min(ADM_VFS_DATA_MAX) as u32;
        staged_req.bytes_transferred = 0;
        core::ptr::write_volatile((hhdm + req_phys) as *mut VfsOpRequest, staged_req);

        let copy_len = caller_data.len().min(ADM_VFS_DATA_MAX);
        if copy_len > 0 {
            let mut written = 0usize;
            while written < copy_len {
                let page_idx = written / PAGE_SIZE_4K;
                let page_off = written % PAGE_SIZE_4K;
                let chunk = (PAGE_SIZE_4K - page_off).min(copy_len - written);
                let data_phys = slot
                    .space
                    .translate(ADM_VFS_DATA_VA + (page_idx * PAGE_SIZE_4K) as u64)
                    .ok_or("Missing ADM_VFS_DATA_VA page")?;
                core::ptr::copy_nonoverlapping(
                    caller_data.as_ptr().add(written),
                    (hhdm + data_phys + page_off as u64) as *mut u8,
                    chunk,
                );
                written += chunk;
            }
        }

        let top_stack_phys = slot
            .space
            .translate(ADM_STACK_VA + ((ADM_STACK_PAGES - 1) * PAGE_SIZE_4K) as u64)
            .ok_or("Missing .adm stack page")?;
        let stack_top = ADM_STACK_VA + (ADM_STACK_PAGES * PAGE_SIZE_4K) as u64 - 8;
        let ret_slot = (hhdm + top_stack_phys + PAGE_SIZE_4K as u64 - 8) as *mut u64;
        core::ptr::write_volatile(ret_slot, ADM_RETURN_STUB_VA);

        Ok(PreparedSandbox {
            slot_idx,
            pkg_kind: PKG_KIND_ADM,
            needs_immediate_exec: true,
            space: slot.space,
            entry_rip: dispatch_rip,
            stack_top,
            context_vaddr: ADM_CONTEXT_VA,
            caps: slot.caps,
            cap_count: slot.cap_count,
        })
    }
}

/// Prepares an isolated Ring-3 call into the currently active `.adm` power driver's
/// `power_control(mode: u64) -> i64` entry point.
pub fn prepare_power_control() -> Result<PreparedSandbox, &'static str> {
    let hhdm = hhdm_offset();
    unsafe {
        let Some(slot_idx) = ACTIVE_POWER_SLOT else {
            return Err("No power management .adm driver loaded");
        };
        let power_rip = ACTIVE_POWER_FN_RIP;
        if power_rip == 0 {
            return Err("Active power driver has no registered power_control handler");
        }
        let slot = &ADM_REGISTRY[slot_idx];
        if slot.state != ADM_STATE_ACTIVE || slot.pkg_kind != PKG_KIND_ADM {
            return Err("Active power driver slot is not running");
        }
        let top_stack_phys = slot
            .space
            .translate(ADM_STACK_VA + ((ADM_STACK_PAGES - 1) * PAGE_SIZE_4K) as u64)
            .ok_or("Missing .adm stack page")?;
        let stack_top = ADM_STACK_VA + (ADM_STACK_PAGES * PAGE_SIZE_4K) as u64 - 8;
        let ret_slot = (hhdm + top_stack_phys + PAGE_SIZE_4K as u64 - 8) as *mut u64;
        core::ptr::write_volatile(ret_slot, ADM_RETURN_STUB_VA);

        Ok(PreparedSandbox {
            slot_idx,
            pkg_kind: PKG_KIND_ADM,
            needs_immediate_exec: true,
            space: slot.space,
            entry_rip: power_rip,
            stack_top,
            context_vaddr: ADM_CONTEXT_VA,
            caps: slot.caps,
            cap_count: slot.cap_count,
        })
    }
}

/// Prepares an isolated Ring-3 call into the active `netstack.adm` driver's
/// `net_dispatch(ctx, req)` entry point, staging `req` and up to 16 KiB payload bytes.
pub fn prepare_net_dispatch(
    req: &NetSocketRequest,
    caller_data: &[u8],
) -> Result<PreparedSandbox, &'static str> {
    let hhdm = hhdm_offset();
    unsafe {
        let Some(slot_idx) = ACTIVE_NET_SLOT else {
            return Err("No netstack.adm driver loaded");
        };
        let dispatch_rip = ACTIVE_NET_DISPATCH_RIP;
        if dispatch_rip == 0 {
            return Err("Active netstack driver has no net_dispatch export");
        }
        let slot = &ADM_REGISTRY[slot_idx];
        if slot.state != ADM_STATE_ACTIVE || slot.pkg_kind != PKG_KIND_ADM {
            return Err("Active netstack slot is not running");
        }

        let req_phys = slot
            .space
            .translate(ADM_NET_REQ_VA)
            .ok_or("Missing ADM_NET_REQ_VA page")?;
        let mut staged_req = *req;
        staged_req.data_ptr = ADM_NET_DATA_VA;
        staged_req.data_cap = (req.data_cap as usize).min(ADM_NET_DATA_MAX) as u32;
        staged_req.bytes_transferred = 0;
        core::ptr::write_volatile((hhdm + req_phys) as *mut NetSocketRequest, staged_req);

        let copy_len = caller_data.len().min(ADM_NET_DATA_MAX);
        if copy_len > 0 {
            let mut written = 0usize;
            while written < copy_len {
                let page_idx = written / PAGE_SIZE_4K;
                let page_off = written % PAGE_SIZE_4K;
                let chunk = (PAGE_SIZE_4K - page_off).min(copy_len - written);
                let data_phys = slot
                    .space
                    .translate(ADM_NET_DATA_VA + (page_idx * PAGE_SIZE_4K) as u64)
                    .ok_or("Missing ADM_NET_DATA_VA page")?;
                core::ptr::copy_nonoverlapping(
                    caller_data.as_ptr().add(written),
                    (hhdm + data_phys + page_off as u64) as *mut u8,
                    chunk,
                );
                written += chunk;
            }
        }

        let top_stack_phys = slot
            .space
            .translate(ADM_STACK_VA + ((ADM_STACK_PAGES - 1) * PAGE_SIZE_4K) as u64)
            .ok_or("Missing .adm stack page")?;
        let stack_top = ADM_STACK_VA + (ADM_STACK_PAGES * PAGE_SIZE_4K) as u64 - 8;
        let ret_slot = (hhdm + top_stack_phys + PAGE_SIZE_4K as u64 - 8) as *mut u64;
        core::ptr::write_volatile(ret_slot, ADM_RETURN_STUB_VA);

        Ok(PreparedSandbox {
            slot_idx,
            pkg_kind: PKG_KIND_ADM,
            needs_immediate_exec: true,
            space: slot.space,
            entry_rip: dispatch_rip,
            stack_top,
            context_vaddr: ADM_CONTEXT_VA,
            caps: slot.caps,
            cap_count: slot.cap_count,
        })
    }
}

/// Reads back the updated `NetSocketRequest` and payload bytes after `net_dispatch` returns.
pub fn finish_net_dispatch(
    slot_idx: usize,
    out_req: &mut NetSocketRequest,
    out_data: &mut [u8],
) -> Result<usize, &'static str> {
    let hhdm = hhdm_offset();
    unsafe {
        let slot = &ADM_REGISTRY[slot_idx];
        let req_phys = slot
            .space
            .translate(ADM_NET_REQ_VA)
            .ok_or("Missing ADM_NET_REQ_VA page")?;
        let mut res_req = core::ptr::read_volatile((hhdm + req_phys) as *const NetSocketRequest);
        let avail = (res_req.bytes_transferred as usize)
            .min(out_data.len())
            .min(ADM_NET_DATA_MAX);
        if avail > 0 {
            let mut copied = 0usize;
            while copied < avail {
                let page_idx = copied / PAGE_SIZE_4K;
                let page_off = copied % PAGE_SIZE_4K;
                let chunk = (PAGE_SIZE_4K - page_off).min(avail - copied);
                let data_phys = slot
                    .space
                    .translate(ADM_NET_DATA_VA + (page_idx * PAGE_SIZE_4K) as u64)
                    .ok_or("Missing ADM_NET_DATA_VA page")?;
                core::ptr::copy_nonoverlapping(
                    (hhdm + data_phys + page_off as u64) as *const u8,
                    out_data.as_mut_ptr().add(copied),
                    chunk,
                );
                copied += chunk;
            }
        }
        res_req.bytes_transferred = avail as u32;
        *out_req = res_req;
        Ok(avail)
    }
}

/// Reads back the updated `VfsOpRequest` and response payload after `vfs_dispatch` returns.
pub fn finish_vfs_dispatch(
    slot_idx: usize,
    out_req: &mut VfsOpRequest,
    out_data: &mut [u8],
) -> Result<usize, &'static str> {
    let hhdm = hhdm_offset();
    unsafe {
        let slot = &ADM_REGISTRY[slot_idx];
        let req_phys = slot
            .space
            .translate(ADM_VFS_REQ_VA)
            .ok_or("Missing ADM_VFS_REQ_VA page")?;
        let mut res_req = core::ptr::read_volatile((hhdm + req_phys) as *const VfsOpRequest);
        let avail = (res_req.bytes_transferred as usize)
            .min(out_data.len())
            .min(ADM_VFS_DATA_MAX);
        if avail > 0 {
            let mut copied = 0usize;
            while copied < avail {
                let page_idx = copied / PAGE_SIZE_4K;
                let page_off = copied % PAGE_SIZE_4K;
                let chunk = (PAGE_SIZE_4K - page_off).min(avail - copied);
                let data_phys = slot
                    .space
                    .translate(ADM_VFS_DATA_VA + (page_idx * PAGE_SIZE_4K) as u64)
                    .ok_or("Missing ADM_VFS_DATA_VA page")?;
                core::ptr::copy_nonoverlapping(
                    (hhdm + data_phys + page_off as u64) as *const u8,
                    out_data.as_mut_ptr().add(copied),
                    chunk,
                );
                copied += chunk;
            }
        }
        res_req.bytes_transferred = avail as u32;
        *out_req = res_req;
        let _ = size_of::<VfsOpRequest>();
        Ok(avail)
    }
}

pub fn prepare_run_aep(slot_idx: usize) -> Result<PreparedSandbox, &'static str> {
    let hhdm = hhdm_offset();
    unsafe {
        let slot = &mut ADM_REGISTRY[slot_idx];
        if slot.state != ADM_STATE_ACTIVE {
            return Err("Target package is not installed");
        }
        if slot.pkg_kind != PKG_KIND_AEP {
            return Err("Only AEP8 (.aep) user apps can be launched via apm run");
        }
        let top_stack_phys = slot
            .space
            .translate(AEP_STACK_VA + ((ADM_STACK_PAGES - 1) * PAGE_SIZE_4K) as u64)
            .ok_or("Missing .aep stack page")?;
        let stack_top = AEP_STACK_VA + (ADM_STACK_PAGES * PAGE_SIZE_4K) as u64 - 8;
        let ret_slot = (hhdm + top_stack_phys + PAGE_SIZE_4K as u64 - 8) as *mut u64;
        core::ptr::write_volatile(ret_slot, AEP_RETURN_STUB_VA);

        Ok(PreparedSandbox {
            slot_idx,
            pkg_kind: PKG_KIND_AEP,
            needs_immediate_exec: true,
            space: slot.space,
            entry_rip: AEP_APP_BASE_VA + (slot.entry_offset as u64),
            stack_top,
            context_vaddr: AEP_CONTEXT_VA,
            caps: slot.caps,
            cap_count: slot.cap_count,
        })
    }
}

pub fn slot_pkg_kind(slot_idx: usize) -> u8 {
    unsafe { ADM_REGISTRY[slot_idx].pkg_kind }
}

pub fn slot_was_running(slot_idx: usize) -> bool {
    unsafe { ADM_REGISTRY[slot_idx].running }
}

pub fn find_active_slot_by_name_or_path(req: &AdmLifecycleRequest) -> Option<usize> {
    let raw_name = if req.name_len > 0 {
        derive_module_name_from_path(&req.name[..(req.name_len as usize).min(32)])
    } else {
        derive_module_name_from_path(&req.path[..(req.path_len as usize).min(96)])
    };
    let normalized = strip_version_suffix(raw_name);
    if normalized.is_empty() {
        return None;
    }
    unsafe {
        for i in 0..MAX_DYNAMIC_MODULES {
            let s = &ADM_REGISTRY[i];
            if s.state == ADM_STATE_ACTIVE {
                let sname = &s.name[..(s.name_len as usize).min(32)];
                if sname == normalized || sname == raw_name {
                    return Some(i);
                }
            }
        }
    }
    None
}

pub fn prepare_unload(slot_idx: usize) -> Result<PreparedSandbox, &'static str> {
    let hhdm = hhdm_offset();
    unsafe {
        let slot = &mut ADM_REGISTRY[slot_idx];
        if slot.state != ADM_STATE_ACTIVE {
            return Err("Target package not active");
        }
        slot.state = ADM_STATE_UNLOADED;
        let (stack_base, stub_va, ctx_va, code_base) = if slot.pkg_kind == PKG_KIND_AEP {
            (AEP_STACK_VA, AEP_RETURN_STUB_VA, AEP_CONTEXT_VA, AEP_APP_BASE_VA)
        } else {
            (ADM_STACK_VA, ADM_RETURN_STUB_VA, ADM_CONTEXT_VA, ADM_MODULE_BASE_VA)
        };
        let top_stack_phys = slot
            .space
            .translate(stack_base + ((ADM_STACK_PAGES - 1) * PAGE_SIZE_4K) as u64)
            .ok_or("Missing sandbox stack page")?;
        let stack_top = stack_base + (ADM_STACK_PAGES * PAGE_SIZE_4K) as u64 - 8;
        let ret_slot = (hhdm + top_stack_phys + PAGE_SIZE_4K as u64 - 8) as *mut u64;
        core::ptr::write_volatile(ret_slot, stub_va);

        let unload_rip = code_base + (slot.exit_offset as u64);
        Ok(PreparedSandbox {
            slot_idx,
            pkg_kind: slot.pkg_kind,
            needs_immediate_exec: true,
            space: slot.space,
            entry_rip: unload_rip,
            stack_top,
            context_vaddr: ctx_va,
            caps: slot.caps,
            cap_count: slot.cap_count,
        })
    }
}

pub fn finish_unload(slot_idx: usize, remove_persisted: bool) {
    unsafe {
        let slot = &mut ADM_REGISTRY[slot_idx];
        let mut nbuf = [0u8; 32];
        let nlen = (slot.name_len as usize).min(32);
        nbuf[..nlen].copy_from_slice(&slot.name[..nlen]);
        let kind = slot.pkg_kind;
        let sp = slot.space;
        let id = slot.slot_id;
        let irq = slot.irq_line;
        *slot = AdmRegistrySlot::EMPTY;
        sp.free_user_address_space();
        if remove_persisted && nlen > 0 {
            remove_catalog_persisted_package(kind, &nbuf[..nlen]);
        }
        if ACTIVE_FS_SLOT == Some(slot_idx) {
            ACTIVE_FS_SLOT = None;
            ACTIVE_FS_DISPATCH_RIP = 0;
            crate::kprintln!("[VFS] Detached active filesystem driver slot #{}", slot_idx + 1);
        }
        if ACTIVE_POWER_SLOT == Some(slot_idx) {
            ACTIVE_POWER_SLOT = None;
            ACTIVE_POWER_FN_RIP = 0;
            crate::kprintln!("[POWER] Detached active ACPI/PM driver slot #{}", slot_idx + 1);
        }
        if ACTIVE_NET_SLOT == Some(slot_idx) {
            ACTIVE_NET_SLOT = None;
            ACTIVE_NET_DISPATCH_RIP = 0;
            crate::kprintln!("[NET] Detached active netstack.adm driver slot #{}", slot_idx + 1);
        }
        if ACTIVE_PS2_MOUSE_SLOT == Some(slot_idx) {
            ACTIVE_PS2_MOUSE_SLOT = None;
            ACTIVE_PS2_MOUSE_POLL_RIP = 0;
            crate::kprintln!("[INPUT] Detached active ps2_mouse.adm driver slot #{}", slot_idx + 1);
        }
        if ACTIVE_USB_HID_SLOT == Some(slot_idx) {
            ACTIVE_USB_HID_SLOT = None;
            ACTIVE_USB_HID_POLL_RIP = 0;
            crate::kprintln!("[INPUT] Detached active usb_xhci_hid.adm driver slot #{}", slot_idx + 1);
        }
        if ACTIVE_HYBRID_INPUT_SLOT == Some(slot_idx) {
            ACTIVE_HYBRID_INPUT_SLOT = None;
            ACTIVE_HYBRID_INPUT_POLL_RIP = 0;
            crate::kprintln!("[INPUT] Detached active hybrid_input.adm driver slot #{}", slot_idx + 1);
        }
        if ACTIVE_GDI_SLOT == Some(slot_idx) {
            ACTIVE_GDI_SLOT = None;
            ACTIVE_GDI_DISPATCH_RIP = 0;
            crate::proc::gdi_mgr::clear_driver_mappings_flag();
            crate::proc::gdi_mgr::on_gpu_driver_status_changed(false);
            crate::kprintln!("[GPU] Detached active asutra_gpu.adm driver slot #{}", slot_idx + 1);
        }
        let name = core::str::from_utf8(&nbuf[..nlen]).unwrap_or("pkg");
        if kind == PKG_KIND_AEP {
            crate::kprintln!("[AEP] Removed slot #{} '{}' (freed CR3 & user heap)", id, name);
        } else {
            crate::kprintln!("[ADM] Unloaded slot #{} '{}' (freed CR3 frames & IRQ {})", id, name, irq);
        }
        REGISTRY_GENERATION.fetch_add(1, Ordering::AcqRel);
    }
}

pub fn fill_active_list_response(out: &mut AdmModuleListResponse) {
    *out = AdmModuleListResponse::EMPTY;
    out.generation = registry_generation();
    let mut cnt = 0usize;
    unsafe {
        for i in 0..MAX_DYNAMIC_MODULES {
            let s = &ADM_REGISTRY[i];
            if s.state == ADM_STATE_ACTIVE || s.state == ADM_STATE_UPDATING {
                let mut row = AdmModuleInfo::EMPTY;
                row.slot_id = s.slot_id;
                row.module_id = s.module_id;
                row.version = s.version;
                row.driver_rev = s.driver_rev;
                row.pci_vendor_id = s.pci_vendor_id;
                row.pci_device_id = s.pci_device_id;
                row.irq_line = s.irq_line;
                row.status = s.state;
                row.mapped_bytes = s.mapped_bytes;
                row.checksum = s.checksum;
                row.name_len = s.name_len;
                row.path_len = s.path_len;
                row.pkg_kind = s.pkg_kind;
                row.running = if s.running { 1 } else { 0 };
                row.magic = s.magic;
                row.name = s.name;
                row.path = s.path;
                out.entries[cnt] = row;
                cnt += 1;
            }
        }
    }
    out.count = cnt as u32;
}

pub fn fill_catalog_response(out: &mut AdmCatalogResponse) {
    *out = AdmCatalogResponse::EMPTY;
    out.generation = registry_generation() as u32;
    let mut cnt = 0usize;
    unsafe {
        for i in 0..MAX_CATALOG_MODULES {
            let s = &STAGED_CATALOG[i];
            if !s.valid {
                continue;
            }
            let mut row = AdmCatalogEntry::EMPTY;
            row.module_id = s.module_id;
            row.version = s.version;
            row.driver_rev = s.driver_rev;
            row.pci_vendor_id = s.pci_vendor_id;
            row.pci_device_id = s.pci_device_id;
            row.name_len = s.name_len;
            row.path_len = s.path_len;
            row.persisted_afs = if s.persisted_afs { 1 } else { 0 };
            row.pkg_kind = s.pkg_kind;
            row.magic = s.magic;
            row.size_bytes = s.bytes_len as u64;
            row.checksum = s.checksum;
            row.name = s.name;
            row.path = s.path;

            let stem = strip_version_suffix(&s.name[..(s.name_len as usize).min(32)]);
            for j in 0..MAX_DYNAMIC_MODULES {
                let act = &ADM_REGISTRY[j];
                if act.state == ADM_STATE_ACTIVE && act.pkg_kind == s.pkg_kind {
                    let aname = &act.name[..(act.name_len as usize).min(32)];
                    if aname == stem {
                        row.loaded = 1;
                        row.running = if act.running { 1 } else { 0 };
                        break;
                    }
                }
            }
            out.entries[cnt] = row;
            cnt += 1;
        }
    }
    out.count = cnt as u32;
}

fn strip_version_suffix(name: &[u8]) -> &[u8] {
    if name.len() > 3 && &name[name.len() - 3..] == b"_v2" {
        &name[..name.len() - 3]
    } else if name.len() > 3 && &name[name.len() - 3..] == b"_v1" {
        &name[..name.len() - 3]
    } else {
        name
    }
}

fn uri_basename(rel_path: &[u8]) -> &[u8] {
    let mut start = 0usize;
    for (i, &b) in rel_path.iter().enumerate() {
        if b == b'/' {
            start = i + 1;
        }
    }
    &rel_path[start..]
}

fn ends_with_filename(full: &[u8], q: &[u8]) -> bool {
    if q.len() >= full.len() {
        return false;
    }
    let off = full.len() - q.len();
    full[off - 1] == b'/' && &full[off..] == q
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    for i in 0..=(haystack.len() - needle.len()) {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
    }
    false
}
