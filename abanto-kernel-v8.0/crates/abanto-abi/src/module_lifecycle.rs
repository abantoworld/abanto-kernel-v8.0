//! ABANTO Dynamic Package Lifecycle Contract (`ADM8` Drivers + `AEP8` User Apps)
//!
//! Defines:
//! - 32-byte custom `AdmModuleHeader` (`b"ADM8"`) for Ring-3 hardware drivers (MMIO/DMA/IRQ)
//! - 32-byte custom `AepAppHeader` (`b"AEP8"`) for Ring-3 user applications (NO hardware access;
//!   ONLY user-space heap memory, AFS v30 user file access, and `AsutraCommandRing` window draw)
//! - Shared `AdmLifecycleRequest`, `AdmModuleListResponse`, `AdmCatalogResponse`, and `sys_package_run`.

use crate::capability::{CapabilityKind, CapabilityRights, CapabilityToken};
use crate::gdi::GdiRequest;
use crate::input_ring::AsutraInputEvent;
use crate::module_format::fnv1a_64;
use crate::net_socket::{NetDispatchFn, RegisterNetDriverFn};
use crate::syscall::SyscallError;
use core::mem::size_of;

pub const ADM_MAGIC: [u8; 4] = [0x41, 0x44, 0x4D, 0x38]; // b"ADM8"
pub const AEP_MAGIC: [u8; 4] = [0x41, 0x45, 0x50, 0x38]; // b"AEP8"
pub const ADM_VERSION: u16 = 0x0800;
pub const AEP_VERSION: u16 = 0x0800;

pub const PKG_KIND_UNKNOWN: u8 = 0;
pub const PKG_KIND_ADM: u8 = 1;
pub const PKG_KIND_AEP: u8 = 2;

pub const MAX_DYNAMIC_MODULES: usize = 64;
pub const MAX_CATALOG_MODULES: usize = 32;

/// Canonical Ring-3 virtual addresses inside each isolated `.adm` driver CR3.
pub const ADM_MODULE_BASE_VA: u64 = 0x0000_0000_0200_0000;
pub const ADM_RETURN_STUB_VA: u64 = 0x0000_0000_0280_0000;
pub const ADM_CONTEXT_VA: u64 = 0x0000_0018_0000_0000;
pub const ADM_MMIO_VA: u64 = 0x0000_0050_0000_0000;
pub const ADM_DMA_VA: u64 = 0x0000_0060_0000_0000;
pub const ADM_VFS_REQ_VA: u64 = 0x0000_0062_0000_0000;
pub const ADM_VFS_DATA_VA: u64 = 0x0000_0064_0000_0000;
pub const ADM_VFS_DATA_MAX: usize = 32 * 1024; // 32 KiB zero-copy VFS transfer window
pub const ADM_STACK_VA: u64 = 0x0000_0078_0000_0000;

/// Reserved module_id for the hot-swappable AbantoFS v24 (`abantofs.adm`) filesystem driver.
pub const ADM_ID_ABANTOFS: u16 = 200;
pub const AFS24_PCI_VENDOR: u16 = 0xFFFF;
pub const AFS24_PCI_DEVICE: u16 = 0xAF24;

/// Reserved module_id for the ATA / AHCI storage driver (`ata_ahci.adm`).
pub const ADM_ID_ATA_AHCI: u16 = 210;

/// Reserved module_id for the ACPI / Power Management driver (`acpi_power.adm`).
pub const ADM_ID_ACPI_POWER: u16 = 211;

/// Reserved module_id for the PS/2 mouse & touchpad driver (`ps2_mouse.adm`).
pub const ADM_ID_PS2_MOUSE: u16 = 213;

/// Reserved module_id for the USB xHCI HID mouse/tablet/keyboard driver (`usb_xhci_hid.adm`).
pub const ADM_ID_USB_XHCI_HID: u16 = 214;

/// Reserved module_id for the unified hybrid input driver (`hybrid_input.adm`).
pub const ADM_ID_HYBRID_INPUT: u16 = 215;

/// Power management modes passed to `SysCall::PowerControl(mode)`.
pub const POWER_MODE_RESTART: u64 = 1;
pub const POWER_MODE_OFF: u64 = 2;
pub const POWER_MODE_SLEEP: u64 = 3;

/// Default GPT Partition 2 (`ABANTO-AFS24`) geometry in `build/abanto.img` (192 MiB).
pub const DEFAULT_AFS24_PART_BASE_LBA: u64 = 133_120;
pub const DEFAULT_AFS24_PART_SECTORS: u64 = 260_063;

/// Canonical Ring-3 virtual addresses inside each isolated `.aep` user application CR3.
/// Note: `.aep` sandboxes NEVER map MMIO/DMA/IRQ physical addresses.
pub const AEP_APP_BASE_VA: u64 = 0x0000_0000_0300_0000;
pub const AEP_RETURN_STUB_VA: u64 = 0x0000_0000_0380_0000;
pub const AEP_CONTEXT_VA: u64 = 0x0000_0019_0000_0000;
pub const AEP_GPU_RING_VA: u64 = 0x0000_0020_0000_0000;
pub const AEP_HEAP_VA: u64 = 0x0000_0028_0000_0000;
pub const AEP_STACK_VA: u64 = 0x0000_007A_0000_0000;

pub const ADM_LIST_ACTIVE: u64 = 0;
pub const ADM_LIST_CATALOG: u64 = 1;

pub const ADM_STATE_FREE: u8 = 0;
pub const ADM_STATE_ACTIVE: u8 = 1;
pub const ADM_STATE_UPDATING: u8 = 2;
pub const ADM_STATE_UNLOADED: u8 = 3;

pub const URI_SCHEME_ABANTO: u8 = 0;
pub const URI_SCHEME_USB0: u8 = 1;
pub const URI_SCHEME_INVALID: u8 = 0xFF;

/// Official system URI prefixes (legacy `/` root and Windows `C:/` paths are rejected).
pub const URI_ABANTO_ROOT: &[u8] = b"abanto://";
pub const URI_SYSTEM_DRIVERS: &[u8] = b"abanto://system/drivers/";
pub const URI_APPS: &[u8] = b"abanto://apps/";
pub const URI_SAMPLES: &[u8] = b"abanto://samples/";
pub const URI_UPDATES: &[u8] = b"abanto://updates/";
pub const URI_USERS_ROOT: &[u8] = b"abanto://users";
pub const URI_USERS_APPDATA_ROOT: &[u8] = b"abanto://users/appdata";
pub const URI_USERS_APPDATA: &[u8] = b"abanto://users/appdata/";
pub const URI_USB0_ROOT: &[u8] = b"usb0://";

/// Canonical strict AFS-only error displayed when target storage lacks valid AbantoFS v24 headers.
pub const AFS_ONLY_REQUIRED_ERR_MSG: &str =
    "[ERROR] AbantoFS v24 format required! Use 'afs format <disk>' first.";

/// Official URI schemes permitted across ABANTO-KERNEL v8.0.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AbantoUriScheme {
    Abanto = URI_SCHEME_ABANTO,
    Usb0 = URI_SCHEME_USB0,
}

impl AbantoUriScheme {
    #[inline]
    pub const fn prefix(self) -> &'static [u8] {
        match self {
            Self::Abanto => b"abanto://",
            Self::Usb0 => b"usb0://",
        }
    }

    #[inline]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            URI_SCHEME_ABANTO => Some(Self::Abanto),
            URI_SCHEME_USB0 => Some(Self::Usb0),
            _ => None,
        }
    }
}

/// Errors produced by strict `AbantoUri::parse`.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AbantoUriError {
    EmptyUri = 1,
    InvalidUriScheme = 2,
    PathTooLong = 3,
    InvalidPathChar = 4,
}

impl AbantoUriError {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyUri => "InvalidUriScheme",
            Self::InvalidUriScheme => "InvalidUriScheme",
            Self::PathTooLong => "PathTooLong",
            Self::InvalidPathChar => "InvalidPathChar",
        }
    }
}

/// Strict zero-allocation URI parser accepting ONLY `abanto://` and `usb0://`.
///
/// Rejects Windows drive letters (`C:/...`, `D:\...`), legacy Unix root paths (`/path`),
/// foreign schemes (`file://`, `http://`), and `..` path traversal segments.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct AbantoUri<'a> {
    pub scheme: AbantoUriScheme,
    /// Relative path inside the scheme (no leading slash). Empty represents the volume root.
    pub rel_path: &'a [u8],
}

impl<'a> AbantoUri<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, AbantoUriError> {
        if raw.is_empty() {
            return Err(AbantoUriError::EmptyUri);
        }
        // Explicitly reject Windows drive paths (e.g. `C:/...` or `C:\...`).
        if raw.len() >= 2 && raw[0].is_ascii_alphabetic() && raw[1] == b':' {
            return Err(AbantoUriError::InvalidUriScheme);
        }
        // Explicitly reject legacy bare root paths (e.g. `/samples/audio.adm`).
        if raw[0] == b'/' || raw[0] == b'\\' {
            return Err(AbantoUriError::InvalidUriScheme);
        }

        let (scheme, rest) = if raw.len() >= 9 && &raw[..9] == b"abanto://" {
            (AbantoUriScheme::Abanto, &raw[9..])
        } else if raw.len() >= 7 && &raw[..7] == b"usb0://" {
            (AbantoUriScheme::Usb0, &raw[7..])
        } else {
            return Err(AbantoUriError::InvalidUriScheme);
        };

        // Strip redundant leading slashes after `://`.
        let mut rel = rest;
        while let Some(&b'/') = rel.first() {
            rel = &rel[1..];
        }
        // Trim trailing slash for non-root paths while preserving root as empty.
        while rel.len() > 0 && rel[rel.len() - 1] == b'/' {
            rel = &rel[..rel.len() - 1];
        }

        if rel.len() > 63 {
            return Err(AbantoUriError::PathTooLong);
        }

        // Reject backslashes, control bytes, and `..` traversal components.
        let mut seg_start = 0usize;
        for (i, &b) in rel.iter().enumerate() {
            if b == b'\\' || b < 0x20 || b == 0x7F {
                return Err(AbantoUriError::InvalidPathChar);
            }
            if b == b'/' {
                if &rel[seg_start..i] == b".." {
                    return Err(AbantoUriError::InvalidPathChar);
                }
                seg_start = i + 1;
            }
        }
        if !rel.is_empty() && &rel[seg_start..] == b".." {
            return Err(AbantoUriError::InvalidPathChar);
        }

        Ok(Self { scheme, rel_path: rel })
    }

    #[inline]
    pub const fn scheme_id(self) -> u8 {
        self.scheme as u8
    }

    /// Converts the parsed URI into the internal on-disk `CowVfs` key (max 64 bytes).
    pub fn to_vfs_abs_path<'b>(&self, out: &'b mut [u8; 64]) -> &'b [u8] {
        if self.rel_path.is_empty() {
            out[0] = b'/';
            return &out[..1];
        }
        let n = self.rel_path.len().min(63);
        out[0] = b'/';
        out[1..1 + n].copy_from_slice(&self.rel_path[..n]);
        &out[..1 + n]
    }

    /// Formats the parsed URI cleanly back into `abanto://...` or `usb0://...`.
    pub fn format_into<'b>(&self, out: &'b mut [u8; 96]) -> &'b [u8] {
        format_abanto_uri(self.scheme_id(), self.rel_path, out)
    }
}

/// Formats an internal relative or leading-slash path strictly as `abanto://...` or `usb0://...`.
pub fn format_abanto_uri<'a>(scheme: u8, path: &[u8], out: &'a mut [u8; 96]) -> &'a [u8] {
    let prefix: &[u8] = if scheme == URI_SCHEME_USB0 {
        URI_USB0_ROOT
    } else {
        URI_ABANTO_ROOT
    };
    let mut tail = path;
    while let Some(&b'/') = tail.first() {
        tail = &tail[1..];
    }
    let plen = prefix.len().min(out.len());
    out[..plen].copy_from_slice(&prefix[..plen]);
    let rem = out.len().saturating_sub(plen);
    let tlen = tail.len().min(rem);
    if tlen > 0 {
        out[plen..plen + tlen].copy_from_slice(&tail[..tlen]);
    }
    &out[..plen + tlen]
}

fn is_safe_app_name(app_name: &[u8]) -> bool {
    !app_name.is_empty()
        && app_name.len() <= 32
        && app_name != b"."
        && app_name != b".."
        && !app_name
            .iter()
            .any(|&b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7F || b == b' ')
}

/// Formats `abanto://apps/<app_name>.aep` inside a 96-byte URI buffer.
pub fn format_app_binary_uri<'a>(app_name: &[u8], out: &'a mut [u8; 96]) -> Option<&'a [u8]> {
    if !is_safe_app_name(app_name) {
        return None;
    }
    let suffix = b".aep";
    let total = URI_APPS.len() + app_name.len() + suffix.len();
    if total > out.len() {
        return None;
    }
    out[..URI_APPS.len()].copy_from_slice(URI_APPS);
    out[URI_APPS.len()..URI_APPS.len() + app_name.len()].copy_from_slice(app_name);
    out[URI_APPS.len() + app_name.len()..total].copy_from_slice(suffix);
    Some(&out[..total])
}

/// Formats `abanto://users/appdata/<app_name>` inside a 96-byte URI buffer.
pub fn format_app_data_dir<'a>(app_name: &[u8], out: &'a mut [u8; 96]) -> Option<&'a [u8]> {
    if !is_safe_app_name(app_name) {
        return None;
    }
    let total = URI_USERS_APPDATA.len() + app_name.len();
    if total > out.len() {
        return None;
    }
    out[..URI_USERS_APPDATA.len()].copy_from_slice(URI_USERS_APPDATA);
    out[URI_USERS_APPDATA.len()..total].copy_from_slice(app_name);
    Some(&out[..total])
}

/// Formats `abanto://users/appdata/<app_name>/<rel_file>` inside a 96-byte URI buffer.
pub fn format_app_data_file<'a>(
    app_name: &[u8],
    rel_file: &[u8],
    out: &'a mut [u8; 96],
) -> Option<&'a [u8]> {
    if !is_safe_app_name(app_name) {
        return None;
    }
    let mut rel = rel_file;
    while let Some(&b'/') = rel.first() {
        rel = &rel[1..];
    }
    if rel.is_empty() {
        return None;
    }
    let base_len = URI_USERS_APPDATA.len() + app_name.len();
    let total = base_len + 1 + rel.len();
    if total > out.len() {
        return None;
    }
    out[..URI_USERS_APPDATA.len()].copy_from_slice(URI_USERS_APPDATA);
    out[URI_USERS_APPDATA.len()..base_len].copy_from_slice(app_name);
    out[base_len] = b'/';
    out[base_len + 1..total].copy_from_slice(rel);
    if AbantoUri::parse(&out[..total]).is_err() {
        return None;
    }
    Some(&out[..total])
}

/// Enforces that an `.aep` application holds a valid `CapabilityKind::AfsUserFile` token
/// and ONLY reads/writes inside its own `abanto://users/appdata/<app_name>/` sandbox folder.
pub fn validate_app_sandbox_uri(
    app_name: &[u8],
    cap: &CapabilityToken,
    uri: &[u8],
    write_access: bool,
) -> Result<(), SyscallError> {
    if !cap.is_valid()
        || cap.kind != CapabilityKind::AfsUserFile
        || cap.kernel_seal == 0
    {
        return Err(SyscallError::InvalidCapability);
    }
    let mut required = CapabilityRights::AFS_USER_FILE_IO.0 | CapabilityRights::READ.0;
    if write_access {
        required |= CapabilityRights::WRITE.0;
    }
    if !cap.rights.contains(CapabilityRights(required)) {
        return Err(SyscallError::PermissionDenied);
    }
    if !is_safe_app_name(app_name) {
        return Err(SyscallError::PermissionDenied);
    }
    let parsed = AbantoUri::parse(uri).map_err(|_| SyscallError::InvalidUriScheme)?;
    if parsed.scheme != AbantoUriScheme::Abanto {
        return Err(SyscallError::PermissionDenied);
    }
    const PREFIX: &[u8] = b"users/appdata/";
    if !parsed.rel_path.starts_with(PREFIX) {
        return Err(SyscallError::PermissionDenied);
    }
    let rest = &parsed.rel_path[PREFIX.len()..];
    if !rest.starts_with(app_name) {
        return Err(SyscallError::PermissionDenied);
    }
    if rest.len() > app_name.len() && rest[app_name.len()] != b'/' {
        return Err(SyscallError::PermissionDenied);
    }
    Ok(())
}

/// Standard C/Rust entry points implemented by every `.adm` driver binary.
pub type AdmModuleFn = extern "C" fn(ctx: *mut DriverContext) -> i64;

/// Optional VFS dispatch entry point registered on `DriverContext` by filesystem `.adm` drivers.
pub type VfsDispatchFn = extern "C" fn(ctx: *mut DriverContext, req: *mut VfsOpRequest) -> i64;

/// Standard C/Rust entry points implemented by every `.aep` user application binary.
pub type AepAppFn = extern "C" fn(ctx: *mut AppContext) -> i64;

/// Sector read callback function pointer passed into `register_block_device`.
pub type BlockReadLbaFn = extern "C" fn(lba: u64, count: u16, buf: *mut u8) -> i32;

/// Sector write callback function pointer passed into `register_block_device`.
pub type BlockWriteLbaFn = extern "C" fn(lba: u64, count: u16, buf: *const u8) -> i32;

/// Kernel hook invoked by storage `.adm` drivers (`ata_ahci.adm`, `nvme.adm`, `usb_msc.adm`)
/// to register block read/write functions and disk capacity with the kernel block layer.
pub type RegisterBlockDeviceFn = extern "C" fn(
    read_lba_fn: Option<BlockReadLbaFn>,
    write_lba_fn: Option<BlockWriteLbaFn>,
    sector_count: u64,
) -> i32;

/// Power control handler registered by `.adm` power drivers (`acpi_power.adm`).
/// Mode: `1 = Restart`, `2 = Off`, `3 = Sleep`.
pub type PowerControlFn = extern "C" fn(mode: u64) -> i64;

/// Kernel hook invoked by `.adm` power drivers (`acpi_power.adm`) to register
/// their power control handler with `abanto-kernel.akb`.
pub type RegisterPowerDriverFn = extern "C" fn(power_fn: PowerControlFn) -> i32;

/// Kernel callback invoked by input `.adm` drivers to push an event into `AsutraInputRing`.
pub type PushInputEventFn = extern "C" fn(ev: *const AsutraInputEvent) -> i32;

/// Non-blocking poll callback implemented by input `.adm` drivers (`ps2_mouse.adm`, `usb_xhci_hid.adm`).
pub type InputPollFn = extern "C" fn() -> usize;

/// Kernel hook invoked by input `.adm` drivers to register their poll callback.
pub type RegisterInputDriverFn = extern "C" fn(poll_fn: InputPollFn) -> i32;

/// GDI dispatch entry point registered by `asutra_gpu.adm` during `module_init`.
pub type GdiDispatchFn = extern "C" fn(
    ctx: *mut DriverContext,
    req: *mut GdiRequest,
    data_ptr: *mut u8,
) -> i64;

/// Kernel hook invoked by `asutra_gpu.adm` to register its GDI v1.0 dispatch handler.
pub type RegisterGdiDriverFn = extern "C" fn(dispatch_fn: GdiDispatchFn) -> i32;

/// Sector I/O callback table attached to `DriverContext` for filesystem `.adm` drivers
/// (`read_sector`, `write_sector`, `flush_epoch`). Operates on volume-relative LBAs mapped
/// onto `part_base_lba + lba` via the bound NVMe / VirtIO-Blk device.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct BlockIoOps {
    pub read_sector: Option<extern "C" fn(ctx_ptr: *mut u8, lba: u64, out_buf: *mut u8) -> i32>,
    pub write_sector: Option<extern "C" fn(ctx_ptr: *mut u8, lba: u64, in_buf: *const u8) -> i32>,
    pub flush_epoch: Option<extern "C" fn(ctx_ptr: *mut u8) -> i32>,
    pub total_sectors: u64,
    pub part_base_lba: u64,
    pub ctx_ptr: *mut u8,
}

impl BlockIoOps {
    pub const EMPTY: Self = Self {
        read_sector: None,
        write_sector: None,
        flush_epoch: None,
        total_sectors: 0,
        part_base_lba: 0,
        ctx_ptr: core::ptr::null_mut(),
    };
}

/// Operations routed from `abanto-os.aos` (and `asutra-gui.aui`) to the currently
/// hot-loaded filesystem `.adm` driver via `SyscallNumber::VfsDispatch`.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum VfsOpKind {
    Mount = 1,
    Unmount = 2,
    Status = 3,
    Ls = 4,
    Mkdir = 5,
    Write = 6,
    Cat = 7,
    Rm = 8,
    Snapshot = 9,
    Rollback = 10,
    Scrub = 11,
    DbPut = 12,
    DbQuery = 13,
    Gc = 14,
    ListSnaps = 15,
    Format = 16,
    VerifyDisk = 17,
}

/// Unified request/response envelope passed across `sys_vfs_dispatch` into `abantofs.adm`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct VfsOpRequest {
    pub op: u32,
    pub flags: u32,
    pub path_len: u16,
    pub arg_len: u16,
    pub data_len: u32,
    pub data_cap: u32,
    pub bytes_transferred: u32,
    pub data_ptr: u64,
    pub path: [u8; 96],
    pub arg: [u8; 64],
    pub epoch: u64,
    pub total_sectors: u64,
    pub free_sectors: u64,
    pub inode_count: u32,
    pub snap_count: u32,
    pub healed_count: u32,
    pub horizon_year: u32,
    pub magic: u32,
    pub format_version: u16,
    pub active_engines: u16,
    pub disk_backed: u8,
    pub uri_scheme: u8,
    pub _pad: [u8; 2],
    pub status_code: i32,
    pub merkle_root: [u8; 32],
    pub driver_label: [u8; 32],
}

impl VfsOpRequest {
    pub const EMPTY: Self = Self {
        op: 0,
        flags: 0,
        path_len: 0,
        arg_len: 0,
        data_len: 0,
        data_cap: 0,
        bytes_transferred: 0,
        data_ptr: 0,
        path: [0; 96],
        arg: [0; 64],
        epoch: 0,
        total_sectors: 0,
        free_sectors: 0,
        inode_count: 0,
        snap_count: 0,
        healed_count: 0,
        horizon_year: 0,
        magic: 0,
        format_version: 0,
        active_engines: 0,
        disk_backed: 0,
        uri_scheme: URI_SCHEME_ABANTO,
        _pad: [0; 2],
        status_code: 0,
        merkle_root: [0; 32],
        driver_label: [0; 32],
    };

    /// Constructs a `VfsOpRequest`, strictly requiring `abanto://` or `usb0://` URI schemes.
    pub fn try_new(op: VfsOpKind, uri: &[u8], arg: &[u8]) -> Result<Self, AbantoUriError> {
        let parsed = AbantoUri::parse(uri)?;
        let mut req = Self::EMPTY;
        req.op = op as u32;
        req.uri_scheme = parsed.scheme_id();
        let mut full_uri = [0u8; 96];
        let norm = parsed.format_into(&mut full_uri);
        let pl = norm.len().min(96);
        req.path_len = pl as u16;
        req.path[..pl].copy_from_slice(&norm[..pl]);
        let al = arg.len().min(64);
        req.arg_len = al as u16;
        req.arg[..al].copy_from_slice(&arg[..al]);
        Ok(req)
    }

    /// Legacy-safe constructor that marks invalid schemes with `URI_SCHEME_INVALID`.
    pub fn new(op: VfsOpKind, path: &[u8], arg: &[u8]) -> Self {
        match Self::try_new(op, path, arg) {
            Ok(req) => req,
            Err(_) => {
                let mut req = Self::EMPTY;
                req.op = op as u32;
                req.uri_scheme = URI_SCHEME_INVALID;
                let pl = path.len().min(96);
                req.path_len = pl as u16;
                req.path[..pl].copy_from_slice(&path[..pl]);
                let al = arg.len().min(64);
                req.arg_len = al as u16;
                req.arg[..al].copy_from_slice(&arg[..al]);
                req
            }
        }
    }

    pub fn path_bytes(&self) -> &[u8] {
        &self.path[..(self.path_len as usize).min(96)]
    }

    pub fn arg_bytes(&self) -> &[u8] {
        &self.arg[..(self.arg_len as usize).min(64)]
    }
}

/// Strictly parses `abanto://...` and `usb0://...` URIs into `(scheme, relative_path)`.
pub fn parse_abanto_uri(raw: &[u8]) -> Result<(u8, &[u8]), AbantoUriError> {
    let parsed = AbantoUri::parse(raw)?;
    Ok((parsed.scheme_id(), parsed.rel_path))
}

/// Strictly validates a URI (`abanto://` or `usb0://`) and converts it to the internal
/// on-disk `CowVfs` key (max 64 bytes) inside `out`.
pub fn format_vfs_abs_path<'a>(raw: &[u8], out: &'a mut [u8; 64]) -> Result<(u8, &'a [u8]), AbantoUriError> {
    let parsed = AbantoUri::parse(raw)?;
    Ok((parsed.scheme_id(), parsed.to_vfs_abs_path(out)))
}

/// Inspects the first 4 bytes of a package buffer to classify `.adm` (`ADM8`) vs `.aep` (`AEP8`).
#[inline]
pub fn detect_package_kind(raw: &[u8]) -> u8 {
    if raw.len() < 4 {
        return PKG_KIND_UNKNOWN;
    }
    let m = [raw[0], raw[1], raw[2], raw[3]];
    if m == ADM_MAGIC {
        PKG_KIND_ADM
    } else if m == AEP_MAGIC {
        PKG_KIND_AEP
    } else {
        PKG_KIND_UNKNOWN
    }
}

/// Exact 32-byte binary header prepended to every `.adm` hardware driver module.
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AdmModuleHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub module_id: u16,
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub entry_offset: u32,
    pub unload_offset: u32,
    pub payload_size: u32,
    pub checksum: u64,
}

const _: () = assert!(size_of::<AdmModuleHeader>() == 32);

impl AdmModuleHeader {
    pub const SIZE: usize = size_of::<Self>();

    pub fn parse(raw: &[u8]) -> Result<(Self, &[u8]), &'static str> {
        if raw.len() < Self::SIZE {
            return Err("ADM binary smaller than 32-byte AdmModuleHeader");
        }
        let hdr = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Self) };
        if hdr.magic != ADM_MAGIC {
            return Err("Invalid .adm magic (expected ADM8)");
        }
        let ver = hdr.version;
        if ver != ADM_VERSION {
            return Err("Unsupported .adm version (expected 0x0800)");
        }
        let payload_len = hdr.payload_size as usize;
        if payload_len == 0 {
            return Err("Empty .adm driver payload");
        }
        let total_needed = Self::SIZE
            .checked_add(payload_len)
            .ok_or("ADM payload size overflow")?;
        if raw.len() < total_needed {
            return Err("Truncated .adm driver binary");
        }
        let entry_off = hdr.entry_offset as usize;
        let unload_off = hdr.unload_offset as usize;
        if entry_off >= payload_len || unload_off >= payload_len {
            return Err("ADM entry/unload offset outside payload");
        }
        let payload = &raw[Self::SIZE..total_needed];
        let expected_sum = hdr.checksum;
        if fnv1a_64(payload) != expected_sum {
            return Err("ADM8 FNV-1a 64-bit checksum mismatch");
        }
        Ok((hdr, payload))
    }
}

/// Exact 32-byte binary header prepended to every `.aep` (Abanto Executable Package) user app.
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AepAppHeader {
    pub magic: [u8; 4], // b"AEP8" (0x41, 0x45, 0x50, 0x38)
    pub version: u16,   // 0x0800
    pub app_id: u16,
    pub app_rev: u16,
    pub window_flags: u16,
    pub entry_offset: u32, // `app_main(ctx)`
    pub exit_offset: u32,  // `app_close(ctx)`
    pub payload_size: u32,
    pub checksum: u64,
}

const _: () = assert!(size_of::<AepAppHeader>() == 32);

impl AepAppHeader {
    pub const SIZE: usize = size_of::<Self>();

    pub fn parse(raw: &[u8]) -> Result<(Self, &[u8]), &'static str> {
        if raw.len() < Self::SIZE {
            return Err("AEP binary smaller than 32-byte AepAppHeader");
        }
        let hdr = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Self) };
        if hdr.magic != AEP_MAGIC {
            return Err("Invalid .aep magic (expected AEP8)");
        }
        let ver = hdr.version;
        if ver != AEP_VERSION {
            return Err("Unsupported .aep version (expected 0x0800)");
        }
        let payload_len = hdr.payload_size as usize;
        if payload_len == 0 {
            return Err("Empty .aep application payload");
        }
        let total_needed = Self::SIZE
            .checked_add(payload_len)
            .ok_or("AEP payload size overflow")?;
        if raw.len() < total_needed {
            return Err("Truncated .aep application binary");
        }
        let entry_off = hdr.entry_offset as usize;
        let exit_off = hdr.exit_offset as usize;
        if entry_off >= payload_len || exit_off >= payload_len {
            return Err("AEP entry/exit offset outside payload");
        }
        let payload = &raw[Self::SIZE..total_needed];
        let expected_sum = hdr.checksum;
        if fnv1a_64(payload) != expected_sum {
            return Err("AEP8 FNV-1a 64-bit checksum mismatch");
        }
        Ok((hdr, payload))
    }
}

/// Hardware & capability sandbox descriptor passed to `.adm` `module_init(ctx)` / `module_unload(ctx)`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct DriverContext {
    pub abi_magic: u64,
    pub module_id: u16,
    pub driver_rev: u16,
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub pci_bus: u8,
    pub pci_device: u8,
    pub pci_function: u8,
    pub irq_line: u8,
    pub status_flags: u32,
    pub mmio_phys: u64,
    pub dma_phys: u64,
    pub mmio_cap: CapabilityToken,
    pub dma_cap: CapabilityToken,
    pub irq_cap: CapabilityToken,
    pub console_cap: CapabilityToken,
    pub nvme_cap: CapabilityToken,
    pub block_ops: BlockIoOps,
    pub vfs_dispatch: Option<VfsDispatchFn>,
    pub register_block_device: Option<RegisterBlockDeviceFn>,
    pub block_read_lba: Option<BlockReadLbaFn>,
    pub block_write_lba: Option<BlockWriteLbaFn>,
    pub fs_state_ptr: u64,
    pub driver_name: [u8; 32],
    pub pm_io_cap: CapabilityToken,
    pub acpi_pm1a_cnt_blk: u16,
    pub acpi_pm1b_cnt_blk: u16,
    pub acpi_slp_typa_s3: u8,
    pub acpi_slp_typa_s5: u8,
    pub acpi_reset_port: u16,
    pub register_power_driver: Option<RegisterPowerDriverFn>,
    pub power_control_fn: Option<PowerControlFn>,
    pub net_ring_cap: CapabilityToken,
    pub net_dispatch: Option<NetDispatchFn>,
    pub register_net_driver: Option<RegisterNetDriverFn>,
    pub screen_width: u32,
    pub screen_height: u32,
    pub push_input_event: Option<PushInputEventFn>,
    pub register_input_driver: Option<RegisterInputDriverFn>,
    pub input_poll_fn: Option<InputPollFn>,
    pub pci_bar4: u64,
    pub pci_revision: u8,
    pub gop_bpp: u8,
    pub _gpu_pad: u16,
    pub gop_fb_pitch: u32,
    pub gop_fb_phys: u64,
    pub dma_bytes: u64,
    pub gdi_dispatch: Option<GdiDispatchFn>,
    pub register_gdi_driver: Option<RegisterGdiDriverFn>,
}

impl DriverContext {
    pub const EMPTY: Self = Self {
        abi_magic: 0,
        module_id: 0,
        driver_rev: 1,
        pci_vendor_id: 0xFFFF,
        pci_device_id: 0xFFFF,
        pci_bus: 0,
        pci_device: 0,
        pci_function: 0,
        irq_line: 0xFF,
        status_flags: 0,
        mmio_phys: 0,
        dma_phys: 0,
        mmio_cap: CapabilityToken::EMPTY,
        dma_cap: CapabilityToken::EMPTY,
        irq_cap: CapabilityToken::EMPTY,
        console_cap: CapabilityToken::EMPTY,
        nvme_cap: CapabilityToken::EMPTY,
        block_ops: BlockIoOps::EMPTY,
        vfs_dispatch: None,
        register_block_device: None,
        block_read_lba: None,
        block_write_lba: None,
        fs_state_ptr: 0,
        driver_name: [0; 32],
        pm_io_cap: CapabilityToken::EMPTY,
        acpi_pm1a_cnt_blk: 0,
        acpi_pm1b_cnt_blk: 0,
        acpi_slp_typa_s3: 1,
        acpi_slp_typa_s5: 0,
        acpi_reset_port: 0xCF9,
        register_power_driver: None,
        power_control_fn: None,
        net_ring_cap: CapabilityToken::EMPTY,
        net_dispatch: None,
        register_net_driver: None,
        screen_width: 1280,
        screen_height: 800,
        push_input_event: None,
        register_input_driver: None,
        input_poll_fn: None,
        pci_bar4: 0,
        pci_revision: 0,
        gop_bpp: 32,
        _gpu_pad: 0,
        gop_fb_pitch: 0,
        gop_fb_phys: 0,
        dma_bytes: 0,
        gdi_dispatch: None,
        register_gdi_driver: None,
    };

    /// Registers a storage block device's sector read and write callbacks with the kernel.
    #[inline]
    pub fn register_block_device(
        &mut self,
        read_lba_fn: Option<BlockReadLbaFn>,
        write_lba_fn: Option<BlockWriteLbaFn>,
        sector_count: u64,
    ) -> i32 {
        self.block_read_lba = read_lba_fn;
        self.block_write_lba = write_lba_fn;
        self.block_ops.total_sectors = sector_count;
        if let Some(cb) = self.register_block_device {
            cb(read_lba_fn, write_lba_fn, sector_count)
        } else {
            0
        }
    }

    /// Registers an independent power management handler (`1 = Restart`, `2 = Off`, `3 = Sleep`).
    #[inline]
    pub fn register_power_driver(&mut self, power_fn: PowerControlFn) -> i32 {
        self.power_control_fn = Some(power_fn);
        if let Some(cb) = self.register_power_driver {
            cb(power_fn)
        } else {
            0
        }
    }

    /// Unregisters the active power management handler during `module_unload`.
    #[inline]
    pub fn unregister_power_driver(&mut self) {
        self.power_control_fn = None;
    }

    /// Registers an independent Ring-3 network stack dispatch handler (`netstack.adm`).
    #[inline]
    pub fn register_net_driver(&mut self, dispatch_fn: NetDispatchFn) -> i32 {
        self.net_dispatch = Some(dispatch_fn);
        if let Some(cb) = self.register_net_driver {
            cb(dispatch_fn)
        } else {
            0
        }
    }

    /// Unregisters the active network stack handler during `module_unload`.
    #[inline]
    pub fn unregister_net_driver(&mut self) {
        self.net_dispatch = None;
    }

    /// Registers an independent input polling callback (`ps2_mouse.adm`, `usb_xhci_hid.adm`).
    #[inline]
    pub fn register_input_driver(&mut self, poll_fn: InputPollFn) -> i32 {
        self.input_poll_fn = Some(poll_fn);
        if let Some(cb) = self.register_input_driver {
            cb(poll_fn)
        } else {
            0
        }
    }

    /// Unregisters the active input polling callback during `module_unload`.
    #[inline]
    pub fn unregister_input_driver(&mut self) {
        self.input_poll_fn = None;
    }

    /// Pushes an input event into `AsutraInputRing` via the kernel callback.
    #[inline]
    pub fn push_event(&self, ev: &AsutraInputEvent) -> i32 {
        if let Some(cb) = self.push_input_event {
            cb(ev as *const AsutraInputEvent)
        } else {
            -1
        }
    }

    /// Registers an independent Ring-3 GDI v1.0 graphics driver (`asutra_gpu.adm`).
    #[inline]
    pub fn register_gdi_driver(&mut self, dispatch_fn: GdiDispatchFn) -> i32 {
        self.gdi_dispatch = Some(dispatch_fn);
        if let Some(cb) = self.register_gdi_driver {
            cb(dispatch_fn)
        } else {
            0
        }
    }

    /// Unregisters the active GDI graphics driver during `module_unload`.
    #[inline]
    pub fn unregister_gdi_driver(&mut self) {
        self.gdi_dispatch = None;
    }
}

/// Strictly sandboxed capability descriptor passed to `.aep` `app_main(ctx)` / `app_close(ctx)`.
/// Zero hardware access: NO MMIO, NO DMA, NO IRQ, NO NVMe block I/O.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct AppContext {
    pub abi_magic: u64,
    pub app_id: u16,
    pub app_rev: u16,
    pub window_flags: u16,
    pub _pad: u16,
    pub window_x: i32,
    pub window_y: i32,
    pub window_w: u32,
    pub window_h: u32,
    pub status_flags: u32,
    pub frame_counter: u32,
    pub user_heap_vaddr: u64,
    pub user_heap_bytes: u64,
    pub gpu_ring_cap: CapabilityToken,
    pub afs_file_cap: CapabilityToken,
    pub console_cap: CapabilityToken,
    pub app_name: [u8; 32],
    pub window_title: [u8; 48],
}

impl AppContext {
    pub const EMPTY: Self = Self {
        abi_magic: 0,
        app_id: 0,
        app_rev: 1,
        window_flags: 1,
        _pad: 0,
        window_x: 340,
        window_y: 140,
        window_w: 440,
        window_h: 260,
        status_flags: 0,
        frame_counter: 0,
        user_heap_vaddr: AEP_HEAP_VA,
        user_heap_bytes: 0,
        gpu_ring_cap: CapabilityToken::EMPTY,
        afs_file_cap: CapabilityToken::EMPTY,
        console_cap: CapabilityToken::EMPTY,
        app_name: [0; 32],
        window_title: [0; 48],
    };

    #[inline]
    pub fn app_name_bytes(&self) -> &[u8] {
        let len = self
            .app_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.app_name.len());
        &self.app_name[..len]
    }

    pub fn scoped_appdata_dir<'a>(&self, out: &'a mut [u8; 96]) -> Option<&'a [u8]> {
        format_app_data_dir(self.app_name_bytes(), out)
    }

    pub fn authorize_appdata_uri(&self, uri: &[u8], write_access: bool) -> Result<(), SyscallError> {
        validate_app_sandbox_uri(self.app_name_bytes(), &self.afs_file_cap, uri, write_access)
    }

    pub fn open_scoped_appdata_file<'a>(
        &self,
        rel_file: &[u8],
        write_access: bool,
        out: &'a mut [u8; 96],
    ) -> Result<&'a [u8], SyscallError> {
        let uri_len = {
            let formatted = format_app_data_file(self.app_name_bytes(), rel_file, out)
                .ok_or(SyscallError::InvalidUriScheme)?;
            formatted.len()
        };
        validate_app_sandbox_uri(
            self.app_name_bytes(),
            &self.afs_file_cap,
            &out[..uri_len],
            write_access,
        )?;
        Ok(&out[..uri_len])
    }
}

/// Unified request payload passed to `SysCall::ModuleInstall`, `ModuleUpdate`, `ModuleRemove`, and `PackageRun`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct AdmLifecycleRequest {
    pub name_len: u8,
    pub path_len: u8,
    pub _pad: [u8; 6],
    pub name: [u8; 32],
    pub path: [u8; 96],
    /// Optional Ring-3 pointer to `.adm`/`.aep` binary image (0 = resolve `path` via kernel VFS catalog).
    pub bytes_ptr: u64,
    pub bytes_len: u64,
}

impl AdmLifecycleRequest {
    pub const EMPTY: Self = Self {
        name_len: 0,
        path_len: 0,
        _pad: [0; 6],
        name: [0; 32],
        path: [0; 96],
        bytes_ptr: 0,
        bytes_len: 0,
    };

    pub fn from_path(name: &[u8], path: &[u8], bytes: Option<&[u8]>) -> Self {
        let mut req = Self::EMPTY;
        let nl = name.len().min(32);
        req.name_len = nl as u8;
        req.name[..nl].copy_from_slice(&name[..nl]);

        let pl = path.len().min(96);
        req.path_len = pl as u8;
        req.path[..pl].copy_from_slice(&path[..pl]);

        if let Some(buf) = bytes {
            req.bytes_ptr = buf.as_ptr() as u64;
            req.bytes_len = buf.len() as u64;
        }
        req
    }
}

/// Status row returned by `SysCall::ModuleList` (`flags = ADM_LIST_ACTIVE`) for both `.adm` and `.aep`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct AdmModuleInfo {
    pub slot_id: u32,
    pub module_id: u16,
    pub version: u16,
    pub driver_rev: u16,
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub irq_line: u8,
    pub status: u8,
    pub mapped_bytes: u64,
    pub checksum: u64,
    pub name_len: u8,
    pub path_len: u8,
    pub pkg_kind: u8,
    pub running: u8,
    pub magic: [u8; 4],
    pub name: [u8; 32],
    pub path: [u8; 96],
}

impl AdmModuleInfo {
    pub const EMPTY: Self = Self {
        slot_id: 0,
        module_id: 0,
        version: 0,
        driver_rev: 0,
        pci_vendor_id: 0,
        pci_device_id: 0,
        irq_line: 0xFF,
        status: ADM_STATE_FREE,
        mapped_bytes: 0,
        checksum: 0,
        name_len: 0,
        path_len: 0,
        pkg_kind: PKG_KIND_ADM,
        running: 0,
        magic: [0; 4],
        name: [0; 32],
        path: [0; 96],
    };

    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..(self.name_len as usize).min(32)]
    }

    pub fn path_bytes(&self) -> &[u8] {
        &self.path[..(self.path_len as usize).min(96)]
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct AdmModuleListResponse {
    pub count: u32,
    pub max_slots: u32,
    pub generation: u64,
    pub entries: [AdmModuleInfo; MAX_DYNAMIC_MODULES],
}

impl AdmModuleListResponse {
    pub const EMPTY: Self = Self {
        count: 0,
        max_slots: MAX_DYNAMIC_MODULES as u32,
        generation: 0,
        entries: [AdmModuleInfo::EMPTY; MAX_DYNAMIC_MODULES],
    };
}

/// Discoverable `.adm`/`.aep` package entry returned by `SysCall::ModuleList` (`flags = ADM_LIST_CATALOG`).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct AdmCatalogEntry {
    pub module_id: u16,
    pub version: u16,
    pub driver_rev: u16,
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub name_len: u8,
    pub path_len: u8,
    pub persisted_afs: u8,
    pub loaded: u8,
    pub pkg_kind: u8,
    pub running: u8,
    pub magic: [u8; 4],
    pub _pad: [u8; 4],
    pub size_bytes: u64,
    pub checksum: u64,
    pub name: [u8; 32],
    pub path: [u8; 96],
}

impl AdmCatalogEntry {
    pub const EMPTY: Self = Self {
        module_id: 0,
        version: 0,
        driver_rev: 0,
        pci_vendor_id: 0,
        pci_device_id: 0,
        name_len: 0,
        path_len: 0,
        persisted_afs: 0,
        loaded: 0,
        pkg_kind: PKG_KIND_ADM,
        running: 0,
        magic: [0; 4],
        _pad: [0; 4],
        size_bytes: 0,
        checksum: 0,
        name: [0; 32],
        path: [0; 96],
    };

    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..(self.name_len as usize).min(32)]
    }

    pub fn path_bytes(&self) -> &[u8] {
        &self.path[..(self.path_len as usize).min(96)]
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct AdmCatalogResponse {
    pub count: u32,
    pub generation: u32,
    pub entries: [AdmCatalogEntry; MAX_CATALOG_MODULES],
}

impl AdmCatalogResponse {
    pub const EMPTY: Self = Self {
        count: 0,
        generation: 0,
        entries: [AdmCatalogEntry::EMPTY; MAX_CATALOG_MODULES],
    };
}

/// Extracts short package stem from an official URI (e.g. `"abanto://samples/audio_v2.adm"` -> `"audio_v2"`,
/// `"abanto://apps/firefox.aep"` -> `"firefox"`, `"usb0://abantofs_v25.adm"` -> `"abantofs_v25"`).
pub fn derive_module_name_from_path<'a>(path: &'a [u8]) -> &'a [u8] {
    let mut start = 0usize;
    for (i, &b) in path.iter().enumerate() {
        if b == b'/' || b == b'\\' {
            start = i + 1;
        }
    }
    let file = &path[start..];
    if file.len() > 4 && (&file[file.len() - 4..] == b".adm" || &file[file.len() - 4..] == b".aep") {
        &file[..file.len() - 4]
    } else {
        file
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_abanto_uri_strict_scheme_validation() {
        let ok_abanto = AbantoUri::parse(b"abanto://samples/audio.adm");
        assert!(ok_abanto.is_ok());
        assert_eq!(ok_abanto.unwrap().scheme, AbantoUriScheme::Abanto);

        let ok_usb = AbantoUri::parse(b"usb0://abantofs_v25.adm");
        assert!(ok_usb.is_ok());
        assert_eq!(ok_usb.unwrap().scheme, AbantoUriScheme::Usb0);

        assert_eq!(
            AbantoUri::parse(b"C:/Windows/System32"),
            Err(AbantoUriError::InvalidUriScheme)
        );
        assert_eq!(
            AbantoUri::parse(b"/samples/audio.adm"),
            Err(AbantoUriError::InvalidUriScheme)
        );
        assert_eq!(
            AbantoUri::parse(b"abanto://../secret"),
            Err(AbantoUriError::InvalidPathChar)
        );
    }

    #[kani::proof]
    fn proof_adm_and_aep_headers_are_32_bytes_and_distinct() {
        assert_eq!(core::mem::size_of::<AdmModuleHeader>(), 32);
        assert_eq!(core::mem::size_of::<AepAppHeader>(), 32);
        assert_ne!(ADM_MAGIC, AEP_MAGIC);
        let payload = [0xC3u8; 8];
        let sum = fnv1a_64(&payload);
        let adm = AdmModuleHeader {
            magic: ADM_MAGIC,
            version: ADM_VERSION,
            module_id: 1,
            pci_vendor_id: 0x8086,
            pci_device_id: 0x2668,
            entry_offset: 0,
            unload_offset: 4,
            payload_size: 8,
            checksum: sum,
        };
        let aep = AepAppHeader {
            magic: AEP_MAGIC,
            version: AEP_VERSION,
            app_id: 201,
            app_rev: 1,
            window_flags: 1,
            entry_offset: 0,
            exit_offset: 4,
            payload_size: 8,
            checksum: sum,
        };
        assert_eq!(adm.entry_offset < adm.payload_size, true);
        assert_eq!(aep.entry_offset < aep.payload_size, true);
    }
}
