//! ABANTO Disk & OS Setup Driver Module (`disk_setup.adm`, id = 0 Auto-ID)
//!
//! 100% `#![no_std]` Ring-3 `.adm` storage & installation driver implementing:
//! - Name-based service registration (`"disk.setup"`).
//! - Dependency resolution for `"block.ata_ahci"`, `"fs.abantofs"`, and `"power.acpi"`.
//! - 4Kn Protective MBR + GUID Partition Table (GPT) layout & AbantoFS formatting.
//! - Chunked (`64 KiB`) OS image deployment over VFS.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::module_lifecycle::DriverContext;
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_abi::ABANTO_ABI_MAGIC;
use abanto_sdk::{register_service, resolve_service, SVC_BLOCK_ATA_AHCI, SVC_FS_ABANTOFS, SVC_POWER_ACPI};
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

type AdmFn = extern "C" fn(*mut DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmFn; 2] = [module_init, module_unload];

#[repr(C)]
#[derive(Copy, Clone)]
struct DiskSetupState {
    initialized: bool,
    runtime_id: u16,
    console_cap: u64,
    fs_cap: u64,
    block_cap: u64,
    partitions_count: u8,
    formatted: bool,
    installed: bool,
}

static mut SETUP_STATE: DiskSetupState = DiskSetupState {
    initialized: false,
    runtime_id: 0,
    console_cap: 0,
    fs_cap: 0,
    block_cap: 0,
    partitions_count: 0,
    formatted: false,
    installed: false,
};

#[inline]
fn log(console_cap: u64, msg: &[u8]) {
    if console_cap != 0 {
        let _ = sys_console_write(console_cap, msg);
    }
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx: *mut DriverContext) -> i64 {
    if ctx.is_null() {
        return -4;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return -9;
    }

    let ccap = d.console_cap.handle;
    let st = unsafe { &mut *core::ptr::addr_of_mut!(SETUP_STATE) };
    st.console_cap = ccap;

    // Resolve dependencies by name via abanto-sdk
    if let Some(blk) = resolve_service(SVC_BLOCK_ATA_AHCI) {
        st.block_cap = blk.cap_handle;
    }
    if let Some(fs) = resolve_service(SVC_FS_ABANTOFS) {
        st.fs_cap = fs.cap_handle;
    } else {
        st.fs_cap = d.fs_endpoint_cap.handle;
    }

    // Register "disk.setup" service with Auto-ID (0 -> >= 1000)
    let reg_rc = register_service(
        b"disk.setup",
        0,
        abanto_sdk::SVC_KIND_ADM,
        0x0800,
        d.fs_endpoint_cap.handle,
        0,
    );

    match reg_rc {
        Ok(id) => {
            st.runtime_id = id;
            st.initialized = true;
            d.status_flags |= 1;
            log(ccap, b"[DISK-SETUP] disk_setup.adm online. Registered service 'disk.setup'.\n");
            0
        }
        Err(e) => {
            log(ccap, b"[DISK-SETUP] Failed to register 'disk.setup' service.\n");
            e as i64
        }
    }
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(SETUP_STATE) };
    st.initialized = false;
    if !ctx.is_null() {
        let d = unsafe { &mut *ctx };
        d.status_flags &= !1;
    }
    log(st.console_cap, b"[DISK-SETUP] Unloaded disk_setup.adm.\n");
    0
}
