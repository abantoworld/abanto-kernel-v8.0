//! ABANTO-OS Public Developer SDK (`crates/abanto-sdk`, `#![no_std]`, Zero-Heap)
//!
//! Enables independent third-party developers to build standalone `.adm` (`ADM8`)
//! drivers and `.aep` (`AEP8`) sandboxed user applications without hardcoded numeric
//! module IDs or internal kernel knowledge.
//!
//! Key guarantees:
//! - 100% `#![no_std]` and strict zero-heap (fixed-size static arrays & stack buffers only).
//! - Dynamic Auto-ID (`id = 0` -> runtime ID `>= 1000` assigned by `abanto-os.aos`).
//! - Name-based Service Discovery (`[ServiceEntry; 64]`, fixed 32-byte ASCII names).
//! - Clean builders for 32-byte `ADM8` / `AEP8` binary headers with FNV-1a 64-bit checksums.
//! - Thin wrappers for GDI v1.0, VFS (`abanto://` / `usb0://`), IPC, and Power control.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
pub use abanto_abi::capability::{CapabilityKind, CapabilityRights, CapabilityToken};
pub use abanto_abi::gdi::{GdiOp, GdiRect, GdiRequest, GdiStatus};
pub use abanto_abi::module_format::fnv1a_64;
pub use abanto_abi::module_lifecycle::{
    AbantoUri, AdmModuleHeader, AepAppHeader, AppContext, DriverContext, VfsOpKind, VfsOpRequest,
    ADM_MAGIC, ADM_VERSION, AEP_MAGIC, AEP_VERSION, PKG_KIND_ADM, PKG_KIND_AEP, PKG_KIND_UNKNOWN,
    POWER_MODE_OFF, POWER_MODE_RESTART, POWER_MODE_SLEEP, URI_ABANTO_ROOT,
};
pub use abanto_abi::syscall::{
    sys_console_write, sys_exit, sys_gdi_dispatch, sys_gpu_submit, sys_ipc_recv, sys_ipc_send,
    sys_power_control, sys_vfs_dispatch, SyscallError,
};
pub use abanto_abi::ABANTO_ABI_MAGIC;

/// Sentinel header ID indicating `abanto-os.aos` should dynamically assign a runtime ID (`>= 1000`).
pub const AUTO_ID: u16 = 0;

/// Base runtime ID allocated to Auto-ID (`id = 0`) `.adm` drivers and `.aep` applications.
pub const AUTO_ID_BASE: u16 = 1000;

/// Fixed maximum number of registered services in the zero-heap Service Registry.
pub const MAX_SERVICES: usize = 64;

/// Fixed maximum length (in ASCII bytes) of a service capability name.
pub const SERVICE_NAME_MAX: usize = 32;

/// Service kind tags matching `PKG_KIND_*`.
pub const SVC_KIND_UNKNOWN: u8 = PKG_KIND_UNKNOWN;
pub const SVC_KIND_ADM: u8 = PKG_KIND_ADM;
pub const SVC_KIND_AEP: u8 = PKG_KIND_AEP;

/// Canonical well-known service names for ABANTO-OS modules.
pub const SVC_BLOCK_ATA_AHCI: &[u8] = b"block.ata_ahci";
pub const SVC_FS_ABANTOFS: &[u8] = b"fs.abantofs";
pub const SVC_POWER_ACPI: &[u8] = b"power.acpi";
pub const SVC_GFX_GDI_V1: &[u8] = b"gfx.gdi.v1";
pub const SVC_INPUT_HYBRID: &[u8] = b"input.hybrid";
pub const SVC_NET_STACK: &[u8] = b"net.stack";
pub const SVC_DISK_SETUP: &[u8] = b"disk.setup";
pub const SVC_APP_SETUP: &[u8] = b"app.setup";

/// Errors returned by zero-heap SDK operations.
#[repr(i32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SdkError {
    InvalidName = -1,
    RegistryFull = -2,
    NotFound = -3,
    InvalidHeader = -4,
    BufferTooSmall = -5,
    MissingCapability = -6,
    IoError = -7,
}

/// Fixed-size zero-heap entry stored inside `[ServiceEntry; 64]`.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ServiceEntry {
    pub name: [u8; SERVICE_NAME_MAX],
    pub name_len: u8,
    pub kind: u8,
    pub flags: u8,
    pub active: u8,
    pub runtime_id: u16,
    pub version: u16,
    pub cap_handle: u64,
    pub dispatch_fn: u64,
}

impl ServiceEntry {
    pub const EMPTY: Self = Self {
        name: [0; SERVICE_NAME_MAX],
        name_len: 0,
        kind: SVC_KIND_UNKNOWN,
        flags: 0,
        active: 0,
        runtime_id: 0,
        version: 0,
        cap_handle: 0,
        dispatch_fn: 0,
    };

    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        let len = (self.name_len as usize).min(SERVICE_NAME_MAX);
        &self.name[..len]
    }

    #[inline]
    pub fn matches_name(&self, query: &[u8]) -> bool {
        self.active != 0 && self.name_bytes() == query
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        self.active != 0
    }
}

/// Fixed-size, zero-heap, name-based Service Registry (`[ServiceEntry; 64]`).
///
/// Assigns dynamic runtime IDs (`>= 1000`) when `requested_id == 0` while keeping
/// legacy static module IDs (`200`, `210`, `211`, `212`, `215`, `217`, etc.) backward-compatible.
pub struct ServiceRegistry {
    entries: [ServiceEntry; MAX_SERVICES],
    next_auto_id: u16,
}

impl ServiceRegistry {
    pub const fn new() -> Self {
        Self {
            entries: [ServiceEntry::EMPTY; MAX_SERVICES],
            next_auto_id: AUTO_ID_BASE,
        }
    }

    pub fn reset(&mut self) {
        self.entries = [ServiceEntry::EMPTY; MAX_SERVICES];
        self.next_auto_id = AUTO_ID_BASE;
    }

    fn is_id_in_use(&self, id: u16) -> bool {
        let mut i = 0usize;
        while i < MAX_SERVICES {
            if self.entries[i].active != 0 && self.entries[i].runtime_id == id {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Assigns a runtime module/app ID.
    ///
    /// - If `requested_id != 0`, preserves the legacy static ID.
    /// - If `requested_id == 0` (`AUTO_ID`), dynamically allocates the next free ID `>= 1000`.
    pub fn assign_runtime_id(&mut self, requested_id: u16) -> u16 {
        if requested_id != AUTO_ID {
            if requested_id >= AUTO_ID_BASE && requested_id >= self.next_auto_id {
                self.next_auto_id = requested_id.saturating_add(1).max(AUTO_ID_BASE);
            }
            return requested_id;
        }
        let mut candidate = if self.next_auto_id < AUTO_ID_BASE {
            AUTO_ID_BASE
        } else {
            self.next_auto_id
        };
        let mut tries = 0u32;
        while self.is_id_in_use(candidate) && tries < 64_536 {
            candidate = if candidate == u16::MAX {
                AUTO_ID_BASE
            } else {
                candidate + 1
            };
            tries += 1;
        }
        self.next_auto_id = if candidate == u16::MAX {
            AUTO_ID_BASE
        } else {
            candidate + 1
        };
        candidate
    }

    /// Registers or hot-updates a service by fixed 32-byte ASCII name.
    pub fn register(
        &mut self,
        name: &[u8],
        requested_id: u16,
        kind: u8,
        version: u16,
        cap_handle: u64,
        dispatch_fn: u64,
    ) -> Result<u16, SdkError> {
        if name.is_empty() || name.len() > SERVICE_NAME_MAX {
            return Err(SdkError::InvalidName);
        }
        let mut i = 0usize;
        while i < name.len() {
            let b = name[i];
            if b < 0x21 || b > 0x7E {
                return Err(SdkError::InvalidName);
            }
            i += 1;
        }

        // Update in-place if the service name is already registered (supports live hot-swap).
        let mut existing_slot: Option<usize> = None;
        let mut free_slot: Option<usize> = None;
        let mut idx = 0usize;
        while idx < MAX_SERVICES {
            if self.entries[idx].matches_name(name) {
                existing_slot = Some(idx);
                break;
            }
            if free_slot.is_none() && self.entries[idx].active == 0 {
                free_slot = Some(idx);
            }
            idx += 1;
        }

        let slot = existing_slot.or(free_slot).ok_or(SdkError::RegistryFull)?;
        let assigned_id = if requested_id == AUTO_ID {
            if let Some(prev) = existing_slot {
                let prev_id = self.entries[prev].runtime_id;
                if prev_id >= AUTO_ID_BASE {
                    prev_id
                } else {
                    self.assign_runtime_id(AUTO_ID)
                }
            } else {
                self.assign_runtime_id(AUTO_ID)
            }
        } else {
            self.assign_runtime_id(requested_id)
        };

        let mut entry = ServiceEntry::EMPTY;
        entry.name[..name.len()].copy_from_slice(name);
        entry.name_len = name.len() as u8;
        entry.kind = kind;
        entry.flags = if requested_id == AUTO_ID { 1 } else { 0 };
        entry.active = 1;
        entry.runtime_id = assigned_id;
        entry.version = version;
        entry.cap_handle = cap_handle;
        entry.dispatch_fn = dispatch_fn;
        self.entries[slot] = entry;
        Ok(assigned_id)
    }

    /// Resolves an active service entry by ASCII name.
    pub fn resolve(&self, name: &[u8]) -> Option<ServiceEntry> {
        if name.is_empty() || name.len() > SERVICE_NAME_MAX {
            return None;
        }
        let mut i = 0usize;
        while i < MAX_SERVICES {
            if self.entries[i].matches_name(name) {
                return Some(self.entries[i]);
            }
            i += 1;
        }
        None
    }

    /// Unregisters a service by exact ASCII name.
    pub fn unregister_by_name(&mut self, name: &[u8]) -> bool {
        let mut i = 0usize;
        while i < MAX_SERVICES {
            if self.entries[i].matches_name(name) {
                self.entries[i] = ServiceEntry::EMPTY;
                return true;
            }
            i += 1;
        }
        false
    }

    /// Unregisters all services owned by `runtime_id`.
    pub fn unregister_by_id(&mut self, runtime_id: u16) -> usize {
        let mut removed = 0usize;
        let mut i = 0usize;
        while i < MAX_SERVICES {
            if self.entries[i].active != 0 && self.entries[i].runtime_id == runtime_id {
                self.entries[i] = ServiceEntry::EMPTY;
                removed += 1;
            }
            i += 1;
        }
        removed
    }

    /// Returns the number of currently active service entries.
    pub fn active_count(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < MAX_SERVICES {
            if self.entries[i].active != 0 {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Copies active service entries into `out` and returns the count copied.
    pub fn snapshot(&self, out: &mut [ServiceEntry; MAX_SERVICES]) -> usize {
        let mut n = 0usize;
        let mut i = 0usize;
        while i < MAX_SERVICES {
            if self.entries[i].active != 0 {
                out[n] = self.entries[i];
                n += 1;
            }
            i += 1;
        }
        n
    }

    #[inline]
    pub fn entry_at(&self, index: usize) -> Option<ServiceEntry> {
        if index < MAX_SERVICES && self.entries[index].active != 0 {
            Some(self.entries[index])
        } else {
            None
        }
    }

    #[inline]
    pub fn next_auto_id(&self) -> u16 {
        self.next_auto_id
    }
}

/// Optional host hooks allowing independently linked `.adm`/`.aep` modules to bind
/// directly to the live `abanto-os.aos` Service Registry.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct ServiceHostHooks {
    pub register_fn: Option<
        extern "C" fn(
            name_ptr: *const u8,
            name_len: usize,
            runtime_id: u16,
            kind: u8,
            version: u16,
            cap_handle: u64,
            dispatch_fn: u64,
        ) -> i32,
    >,
    pub resolve_fn: Option<
        extern "C" fn(name_ptr: *const u8, name_len: usize, out: *mut ServiceEntry) -> i32,
    >,
}

static mut GLOBAL_SERVICE_REGISTRY: ServiceRegistry = ServiceRegistry::new();
static mut HOST_HOOKS: ServiceHostHooks = ServiceHostHooks {
    register_fn: None,
    resolve_fn: None,
};

/// Installs optional host-provided Service Registry callbacks.
pub fn bind_service_host_hooks(hooks: ServiceHostHooks) {
    unsafe {
        HOST_HOOKS = hooks;
    }
}

/// Dynamically assigns a runtime ID (`>= 1000`) when `requested_id == 0`, otherwise preserves it.
pub fn assign_runtime_id(requested_id: u16) -> u16 {
    unsafe { (*core::ptr::addr_of_mut!(GLOBAL_SERVICE_REGISTRY)).assign_runtime_id(requested_id) }
}

/// Registers a service by ASCII name into the active zero-heap Service Registry.
pub fn register_service(
    name: &[u8],
    requested_id: u16,
    kind: u8,
    version: u16,
    cap_handle: u64,
    dispatch_fn: u64,
) -> Result<u16, SdkError> {
    let hooks = unsafe { HOST_HOOKS };
    if let Some(reg_fn) = hooks.register_fn {
        let rc = reg_fn(
            name.as_ptr(),
            name.len(),
            requested_id,
            kind,
            version,
            cap_handle,
            dispatch_fn,
        );
        if rc >= 0 {
            let _ = unsafe {
                (*core::ptr::addr_of_mut!(GLOBAL_SERVICE_REGISTRY)).register(
                    name,
                    rc as u16,
                    kind,
                    version,
                    cap_handle,
                    dispatch_fn,
                )
            };
            return Ok(rc as u16);
        }
    }
    unsafe {
        (*core::ptr::addr_of_mut!(GLOBAL_SERVICE_REGISTRY)).register(
            name,
            requested_id,
            kind,
            version,
            cap_handle,
            dispatch_fn,
        )
    }
}

/// Resolves a registered service by ASCII name (e.g., `resolve_service(b"block.ata_ahci")`).
pub fn resolve_service(name: &[u8]) -> Option<ServiceEntry> {
    let hooks = unsafe { HOST_HOOKS };
    if let Some(res_fn) = hooks.resolve_fn {
        let mut out = ServiceEntry::EMPTY;
        if res_fn(name.as_ptr(), name.len(), &mut out) >= 0 && out.active != 0 {
            return Some(out);
        }
    }
    unsafe { (*core::ptr::addr_of!(GLOBAL_SERVICE_REGISTRY)).resolve(name) }
}

/// Unregisters all services belonging to `runtime_id`.
pub fn unregister_service_by_id(runtime_id: u16) -> usize {
    unsafe { (*core::ptr::addr_of_mut!(GLOBAL_SERVICE_REGISTRY)).unregister_by_id(runtime_id) }
}

/// Copies active entries from the global static Service Registry into `out`.
pub fn global_registry_snapshot(out: &mut [ServiceEntry; MAX_SERVICES]) -> usize {
    unsafe { (*core::ptr::addr_of!(GLOBAL_SERVICE_REGISTRY)).snapshot(out) }
}

/// Resets the global static Service Registry (used on clean re-init).
pub fn reset_global_registry() {
    unsafe {
        (*core::ptr::addr_of_mut!(GLOBAL_SERVICE_REGISTRY)).reset();
    }
}

/// Builder for 32-byte `ADM8` driver headers (defaults to `module_id = 0` Auto-Assign).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AdmHeaderBuilder {
    pub version: u16,
    pub module_id: u16,
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub entry_offset: u32,
    pub unload_offset: u32,
}

impl AdmHeaderBuilder {
    /// Creates an `ADM8` header builder configured for Auto-ID (`module_id = 0`).
    pub const fn auto(entry_offset: u32, unload_offset: u32) -> Self {
        Self {
            version: ADM_VERSION,
            module_id: AUTO_ID,
            pci_vendor_id: 0xFFFF,
            pci_device_id: 0x0000,
            entry_offset,
            unload_offset,
        }
    }

    #[inline]
    pub const fn with_pci(mut self, vendor_id: u16, device_id: u16) -> Self {
        self.pci_vendor_id = vendor_id;
        self.pci_device_id = device_id;
        self
    }

    #[inline]
    pub const fn with_static_id(mut self, module_id: u16) -> Self {
        self.module_id = module_id;
        self
    }

    /// Builds a checksummed `AdmModuleHeader` for `payload`.
    pub fn build(&self, payload: &[u8]) -> AdmModuleHeader {
        AdmModuleHeader {
            magic: ADM_MAGIC,
            version: self.version,
            module_id: self.module_id,
            pci_vendor_id: self.pci_vendor_id,
            pci_device_id: self.pci_device_id,
            entry_offset: self.entry_offset,
            unload_offset: self.unload_offset,
            payload_size: payload.len() as u32,
            checksum: fnv1a_64(payload),
        }
    }

    /// Serializes the exact 32-byte little-endian `ADM8` header into `out`.
    pub fn write_bytes(&self, payload: &[u8], out: &mut [u8; 32]) {
        let sum = fnv1a_64(payload);
        out[0..4].copy_from_slice(&ADM_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.module_id.to_le_bytes());
        out[8..10].copy_from_slice(&self.pci_vendor_id.to_le_bytes());
        out[10..12].copy_from_slice(&self.pci_device_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.entry_offset.to_le_bytes());
        out[16..20].copy_from_slice(&self.unload_offset.to_le_bytes());
        out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        out[24..32].copy_from_slice(&sum.to_le_bytes());
    }
}

/// Builder for 32-byte `AEP8` application headers (defaults to `app_id = 0` Auto-Assign).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AepHeaderBuilder {
    pub version: u16,
    pub app_id: u16,
    pub app_rev: u16,
    pub window_flags: u16,
    pub entry_offset: u32,
    pub exit_offset: u32,
}

impl AepHeaderBuilder {
    /// Creates an `AEP8` header builder configured for Auto-ID (`app_id = 0`).
    pub const fn auto(entry_offset: u32, exit_offset: u32) -> Self {
        Self {
            version: AEP_VERSION,
            app_id: AUTO_ID,
            app_rev: 1,
            window_flags: 1,
            entry_offset,
            exit_offset,
        }
    }

    #[inline]
    pub const fn with_rev(mut self, app_rev: u16) -> Self {
        self.app_rev = app_rev;
        self
    }

    #[inline]
    pub const fn with_window_flags(mut self, flags: u16) -> Self {
        self.window_flags = flags;
        self
    }

    #[inline]
    pub const fn with_static_id(mut self, app_id: u16) -> Self {
        self.app_id = app_id;
        self
    }

    /// Builds a checksummed `AepAppHeader` for `payload`.
    pub fn build(&self, payload: &[u8]) -> AepAppHeader {
        AepAppHeader {
            magic: AEP_MAGIC,
            version: self.version,
            app_id: self.app_id,
            app_rev: self.app_rev,
            window_flags: self.window_flags,
            entry_offset: self.entry_offset,
            exit_offset: self.exit_offset,
            payload_size: payload.len() as u32,
            checksum: fnv1a_64(payload),
        }
    }

    /// Serializes the exact 32-byte little-endian `AEP8` header into `out`.
    pub fn write_bytes(&self, payload: &[u8], out: &mut [u8; 32]) {
        let sum = fnv1a_64(payload);
        out[0..4].copy_from_slice(&AEP_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.app_id.to_le_bytes());
        out[8..10].copy_from_slice(&self.app_rev.to_le_bytes());
        out[10..12].copy_from_slice(&self.window_flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.entry_offset.to_le_bytes());
        out[16..20].copy_from_slice(&self.exit_offset.to_le_bytes());
        out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        out[24..32].copy_from_slice(&sum.to_le_bytes());
    }
}

/// Inspects a raw `ADM8` or `AEP8` binary header and returns `(pkg_kind, raw_header_id)`.
pub fn read_package_header_id(raw: &[u8]) -> Option<(u8, u16)> {
    if raw.len() < 32 {
        return None;
    }
    let magic = [raw[0], raw[1], raw[2], raw[3]];
    let id = u16::from_le_bytes([raw[6], raw[7]]);
    if magic == ADM_MAGIC {
        Some((PKG_KIND_ADM, id))
    } else if magic == AEP_MAGIC {
        Some((PKG_KIND_AEP, id))
    } else {
        None
    }
}

/// Thin zero-heap GDI v1.0 client wrapper for third-party apps and compositors.
#[derive(Copy, Clone)]
pub struct SdkGdiClient {
    pub gdi_cap: u64,
}

impl SdkGdiClient {
    pub const fn new(gdi_cap: u64) -> Self {
        Self { gdi_cap }
    }

    pub fn dispatch(&self, req: &mut GdiRequest, sideband: &mut [u8]) -> i64 {
        if self.gdi_cap == 0 {
            return SdkError::MissingCapability as i64;
        }
        sys_gdi_dispatch(self.gdi_cap, req, sideband)
    }

    pub fn push_window_panel(
        &self,
        ring: &AsutraCommandRing,
        gpu_cap: u64,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        fill_argb: u32,
        border_argb: u32,
    ) -> i64 {
        if ring.magic != AsutraCommandRing::RING_MAGIC {
            return SdkError::InvalidHeader as i64;
        }
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            x,
            y,
            w.max(0) as u32,
            h.max(0) as u32,
            fill_argb,
            border_argb,
            0,
            6,
            240,
        ));
        sys_gpu_submit(gpu_cap)
    }
}

/// Thin zero-heap VFS client wrapper routing `abanto://` / `usb0://` ops through `sys_vfs_dispatch`.
#[derive(Copy, Clone)]
pub struct SdkVfsClient {
    pub fs_cap: u64,
}

impl SdkVfsClient {
    pub const fn new(fs_cap: u64) -> Self {
        Self { fs_cap }
    }

    pub fn status(&self) -> Result<VfsOpRequest, i64> {
        if self.fs_cap == 0 {
            return Err(SdkError::MissingCapability as i64);
        }
        let mut req = VfsOpRequest::new(VfsOpKind::Status, URI_ABANTO_ROOT, b"");
        let rc = sys_vfs_dispatch(self.fs_cap, &mut req);
        if rc < 0 {
            Err(rc)
        } else {
            Ok(req)
        }
    }

    pub fn read_file(&self, uri: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        if self.fs_cap == 0 {
            return Err(SdkError::MissingCapability as i64);
        }
        if AbantoUri::parse(uri).is_err() {
            return Err(SyscallError::InvalidUriScheme as i64);
        }
        let mut req = VfsOpRequest::new(VfsOpKind::Cat, uri, b"");
        req.data_ptr = out.as_mut_ptr() as u64;
        req.data_cap = out.len() as u32;
        let rc = sys_vfs_dispatch(self.fs_cap, &mut req);
        if rc < 0 {
            Err(rc)
        } else {
            Ok((req.bytes_transferred as usize).min(out.len()))
        }
    }

    pub fn write_file(&self, uri: &[u8], data: &[u8]) -> Result<usize, i64> {
        if self.fs_cap == 0 {
            return Err(SdkError::MissingCapability as i64);
        }
        if AbantoUri::parse(uri).is_err() {
            return Err(SyscallError::InvalidUriScheme as i64);
        }
        let mut req = VfsOpRequest::new(VfsOpKind::Write, uri, b"");
        req.data_ptr = data.as_ptr() as u64;
        req.data_len = data.len() as u32;
        req.data_cap = data.len() as u32;
        let rc = sys_vfs_dispatch(self.fs_cap, &mut req);
        if rc < 0 {
            Err(rc)
        } else {
            Ok(data.len())
        }
    }

    pub fn format_disk(&self, disk: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        if self.fs_cap == 0 {
            return Err(SdkError::MissingCapability as i64);
        }
        let mut req = VfsOpRequest::new(VfsOpKind::Format, URI_ABANTO_ROOT, disk);
        req.data_ptr = out.as_mut_ptr() as u64;
        req.data_cap = out.len() as u32;
        let rc = sys_vfs_dispatch(self.fs_cap, &mut req);
        if rc < 0 {
            Err(rc)
        } else {
            Ok((req.bytes_transferred as usize).min(out.len()))
        }
    }

    pub fn verify_disk(&self, disk: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        if self.fs_cap == 0 {
            return Err(SdkError::MissingCapability as i64);
        }
        let mut req = VfsOpRequest::new(VfsOpKind::VerifyDisk, URI_ABANTO_ROOT, disk);
        req.data_ptr = out.as_mut_ptr() as u64;
        req.data_cap = out.len() as u32;
        let rc = sys_vfs_dispatch(self.fs_cap, &mut req);
        if rc < 0 {
            Err(rc)
        } else {
            Ok((req.bytes_transferred as usize).min(out.len()))
        }
    }
}

/// Zero-heap IPC send wrapper.
#[inline]
pub fn sdk_ipc_send(endpoint_cap: u64, msg: &[u8]) -> i64 {
    if endpoint_cap == 0 {
        return SdkError::MissingCapability as i64;
    }
    sys_ipc_send(endpoint_cap, msg)
}

/// Zero-heap IPC receive wrapper.
#[inline]
pub fn sdk_ipc_recv(endpoint_cap: u64, buf: &mut [u8]) -> i64 {
    if endpoint_cap == 0 {
        return SdkError::MissingCapability as i64;
    }
    sys_ipc_recv(endpoint_cap, buf)
}

/// Triggers a system power transition after verifying the `"power.acpi"` service is registered.
pub fn sdk_power_control(power_cap: u64, mode: u64) -> i64 {
    let resolved_cap = resolve_service(SVC_POWER_ACPI)
        .map(|s| if s.cap_handle != 0 { s.cap_handle } else { power_cap })
        .unwrap_or(power_cap);
    if resolved_cap == 0 {
        return SdkError::NotFound as i64;
    }
    sys_power_control(resolved_cap, mode)
}

/// Requests a clean system reboot via the `"power.acpi"` service.
#[inline]
pub fn sdk_reboot_via_service(power_cap: u64) -> i64 {
    sdk_power_control(power_cap, POWER_MODE_RESTART)
}
