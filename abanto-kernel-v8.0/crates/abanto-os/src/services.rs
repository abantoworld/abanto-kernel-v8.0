//! Dynamic Auto-ID Module Loader & Name-Based Service Registry (`abanto-os.aos`)
//!
//! Zero-heap static `[ServiceEntry; 64]` table powered by `abanto-sdk`.
//! - Modules declaring `id == 0` in their `ADM8`/`AEP8` header dynamically receive
//!   runtime IDs starting at `1000` (`AUTO_ID_BASE`).
//! - Legacy static IDs (`200`, `210`, `211`, `212`, `215`, `217`, etc.) remain 100%
//!   backward-compatible.

use crate::cli::{write_str, write_u64_dec};
use abanto_abi::syscall::sys_console_write;
use abanto_sdk::{
    bind_service_host_hooks, SdkError, ServiceEntry, ServiceHostHooks, ServiceRegistry, AUTO_ID,
    MAX_SERVICES, PKG_KIND_ADM, PKG_KIND_AEP, SERVICE_NAME_MAX, SVC_APP_SETUP, SVC_BLOCK_ATA_AHCI,
    SVC_DISK_SETUP, SVC_FS_ABANTOFS, SVC_GFX_GDI_V1, SVC_INPUT_HYBRID, SVC_NET_STACK,
    SVC_POWER_ACPI,
};

static mut OS_SERVICE_REGISTRY: ServiceRegistry = ServiceRegistry::new();

extern "C" fn host_register_cb(
    name_ptr: *const u8,
    name_len: usize,
    requested_id: u16,
    kind: u8,
    version: u16,
    cap_handle: u64,
    dispatch_fn: u64,
) -> i32 {
    if name_ptr.is_null() || name_len == 0 || name_len > SERVICE_NAME_MAX {
        return SdkError::InvalidName as i32;
    }
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
    match register_service(name, requested_id, kind, version, cap_handle, dispatch_fn) {
        Ok(id) => id as i32,
        Err(e) => e as i32,
    }
}

extern "C" fn host_resolve_cb(
    name_ptr: *const u8,
    name_len: usize,
    out: *mut ServiceEntry,
) -> i32 {
    if name_ptr.is_null() || out.is_null() || name_len == 0 || name_len > SERVICE_NAME_MAX {
        return SdkError::InvalidName as i32;
    }
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
    match resolve_service(name) {
        Some(entry) => {
            unsafe {
                core::ptr::write(out, entry);
            }
            0
        }
        None => SdkError::NotFound as i32,
    }
}

/// Initializes the zero-heap Service Registry and binds `abanto-sdk` host hooks.
pub fn init_registry() {
    unsafe {
        (*core::ptr::addr_of_mut!(OS_SERVICE_REGISTRY)).reset();
    }
    bind_service_host_hooks(ServiceHostHooks {
        register_fn: Some(host_register_cb),
        resolve_fn: Some(host_resolve_cb),
    });
}

/// Assigns a runtime module/app ID:
/// - `raw_hdr_id == 0` -> dynamic ID `>= 1000`
/// - non-zero -> preserves legacy static ID
pub fn assign_module_id(raw_hdr_id: u16) -> u16 {
    unsafe { (*core::ptr::addr_of_mut!(OS_SERVICE_REGISTRY)).assign_runtime_id(raw_hdr_id) }
}

/// Registers (or hot-swaps) a service by fixed 32-byte ASCII name.
pub fn register_service(
    name: &[u8],
    requested_id: u16,
    kind: u8,
    version: u16,
    cap_handle: u64,
    dispatch_fn: u64,
) -> Result<u16, SdkError> {
    unsafe {
        (*core::ptr::addr_of_mut!(OS_SERVICE_REGISTRY)).register(
            name,
            requested_id,
            kind,
            version,
            cap_handle,
            dispatch_fn,
        )
    }
}

/// Resolves an active service by exact ASCII name (e.g., `"block.ata_ahci"`).
pub fn resolve_service(name: &[u8]) -> Option<ServiceEntry> {
    unsafe { (*core::ptr::addr_of!(OS_SERVICE_REGISTRY)).resolve(name) }
}

/// Unregisters all services belonging to `runtime_id`.
#[allow(dead_code)]
pub fn unregister_by_id(runtime_id: u16) -> usize {
    unsafe { (*core::ptr::addr_of_mut!(OS_SERVICE_REGISTRY)).unregister_by_id(runtime_id) }
}

/// Maps well-known module stems to canonical capability names or synthesizes `drv.<stem>` / `app.<stem>`.
pub fn canonical_service_name<'a>(
    stem: &[u8],
    pkg_kind: u8,
    out: &'a mut [u8; SERVICE_NAME_MAX],
) -> &'a [u8] {
    let fixed: Option<&[u8]> = match stem {
        b"ata_ahci" => Some(SVC_BLOCK_ATA_AHCI),
        b"abantofs" => Some(SVC_FS_ABANTOFS),
        b"acpi_power" => Some(SVC_POWER_ACPI),
        b"asutra_gpu" => Some(SVC_GFX_GDI_V1),
        b"hybrid_input" => Some(SVC_INPUT_HYBRID),
        b"netstack" => Some(SVC_NET_STACK),
        b"disk_setup" => Some(SVC_DISK_SETUP),
        b"setup" => Some(SVC_APP_SETUP),
        _ => None,
    };
    if let Some(name) = fixed {
        return name;
    }
    let prefix: &[u8] = if pkg_kind == PKG_KIND_AEP {
        b"app."
    } else {
        b"drv."
    };
    let mut n = 0usize;
    let plen = prefix.len().min(SERVICE_NAME_MAX);
    out[..plen].copy_from_slice(&prefix[..plen]);
    n += plen;
    let slen = stem.len().min(SERVICE_NAME_MAX - n);
    out[n..n + slen].copy_from_slice(&stem[..slen]);
    n += slen;
    &out[..n]
}

/// Registers a loaded `.adm` driver or `.aep` app by canonical service name, assigning
/// an Auto-ID (`>= 1000`) when `raw_hdr_id == 0`.
pub fn register_module_service(
    stem: &[u8],
    raw_hdr_id: u16,
    pkg_kind: u8,
    version: u16,
    cap_handle: u64,
) -> u16 {
    let mut buf = [0u8; SERVICE_NAME_MAX];
    let name = canonical_service_name(stem, pkg_kind, &mut buf);
    register_service(name, raw_hdr_id, pkg_kind, version, cap_handle, 0).unwrap_or(raw_hdr_id)
}

/// Prints the live zero-heap `[ServiceEntry; 64]` registry table to the console.
pub fn print_services(console_cap: u64) {
    let mut snap = [ServiceEntry::EMPTY; MAX_SERVICES];
    let count = unsafe { (*core::ptr::addr_of!(OS_SERVICE_REGISTRY)).snapshot(&mut snap) };
    let next_id = unsafe { (*core::ptr::addr_of!(OS_SERVICE_REGISTRY)).next_auto_id() };

    write_str(console_cap, "[SVC] Service Registry (");
    write_u64_dec(console_cap, count as u64);
    write_str(console_cap, "/64 active, next_auto_id=");
    write_u64_dec(console_cap, next_id as u64);
    write_str(console_cap, ")\n");
    if count == 0 {
        write_str(console_cap, "  (no services registered)\n");
        return;
    }
    write_str(console_cap, "  ID     | MODE   | KIND | SERVICE\n");
    for i in 0..count {
        let e = &snap[i];
        write_str(console_cap, "  #");
        write_u64_dec(console_cap, e.runtime_id as u64);
        if e.runtime_id < 1000 {
            write_str(console_cap, "   ");
        } else {
            write_str(console_cap, "  ");
        }
        write_str(
            console_cap,
            if e.flags != 0 || e.runtime_id >= 1000 {
                "| AUTO   | "
            } else {
                "| STATIC | "
            },
        );
        write_str(
            console_cap,
            match e.kind {
                PKG_KIND_ADM => "ADM  | ",
                PKG_KIND_AEP => "AEP  | ",
                _ => "SYS  | ",
            },
        );
        let _ = sys_console_write(console_cap, e.name_bytes());
        write_str(console_cap, "\n");
    }
    let _ = AUTO_ID;
}
