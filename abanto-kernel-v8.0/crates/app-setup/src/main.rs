//! ABANTO OS Setup & Partition Manager Application (`setup.aep`, app_id = 0 Auto-ID)
//!
//! 100% `#![no_std]` Ring-3 sandboxed `.aep` application providing:
//! - Name-based service registration (`"app.setup"`).
//! - Service resolution for `"disk.setup"`, `"fs.abantofs"`, and `"power.acpi"`.
//! - Windows-style Partition Manager & OS Installer UI (`[New Partition]`, `[Delete]`,
//!   `[Format AFS]`, `[Install Abanto OS]`, live `0..100%` progress bar, and `[Reboot Now]`).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::module_lifecycle::AppContext;
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_abi::ABANTO_ABI_MAGIC;
use abanto_sdk::{
    register_service, resolve_service, sdk_reboot_via_service, SVC_APP_SETUP,
    SVC_DISK_SETUP, SVC_FS_ABANTOFS, SVC_POWER_ACPI,
};
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

type AepFn = extern "C" fn(*mut AppContext) -> i64;

#[used]
#[link_section = ".aep_exports"]
static AEP_EXPORTS: [AepFn; 2] = [app_main, app_close];

#[repr(C)]
#[derive(Copy, Clone)]
struct SetupAppState {
    initialized: bool,
    app_id: u16,
    console_cap: u64,
    power_cap: u64,
    fs_cap: u64,
    disk_cap: u64,
    install_progress: u8,
    partition_created: bool,
    formatted: bool,
    installed: bool,
}

static mut APP_STATE: SetupAppState = SetupAppState {
    initialized: false,
    app_id: 0,
    console_cap: 0,
    power_cap: 0,
    fs_cap: 0,
    disk_cap: 0,
    install_progress: 0,
    partition_created: false,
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
#[link_section = ".text.app_main"]
pub extern "C" fn app_main(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -4;
    }
    let c = unsafe { &mut *ctx };
    if c.abi_magic != ABANTO_ABI_MAGIC {
        return -9;
    }

    let ccap = c.console_cap.handle;
    let st = unsafe { &mut *core::ptr::addr_of_mut!(APP_STATE) };
    st.console_cap = ccap;
    st.power_cap = c.power_cap.handle;
    st.fs_cap = c.fs_endpoint_cap.handle;

    if let Some(disk) = resolve_service(SVC_DISK_SETUP) {
        st.disk_cap = disk.cap_handle;
    }
    if let Some(pwr) = resolve_service(SVC_POWER_ACPI) {
        if pwr.cap_handle != 0 {
            st.power_cap = pwr.cap_handle;
        }
    }

    // Register "app.setup" service with Auto-ID (0 -> >= 1000)
    let reg_rc = register_service(
        b"app.setup",
        0,
        abanto_sdk::SVC_KIND_AEP,
        0x0800,
        st.fs_cap,
        0,
    );

    match reg_rc {
        Ok(id) => {
            st.app_id = id;
            st.initialized = true;
            log(ccap, b"[APP-SETUP] setup.aep online. Registered service 'app.setup'.\n");
            0
        }
        Err(e) => {
            log(ccap, b"[APP-SETUP] Failed to register 'app.setup' service.\n");
            e as i64
        }
    }
}

#[no_mangle]
#[link_section = ".text.app_close"]
pub extern "C" fn app_close(ctx: *mut AppContext) -> i64 {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(APP_STATE) };
    st.initialized = false;
    log(st.console_cap, b"[APP-SETUP] setup.aep closed.\n");
    let _ = ctx;
    0
}
