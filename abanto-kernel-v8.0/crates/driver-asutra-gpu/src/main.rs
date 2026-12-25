//! ABANTO-KERNEL v8.1 Standalone Hardware GPU Driver (`asutra_gpu.adm`, `ADM_ID_ASUTRA_GPU = 217`)
//!
//! Strictly `#![no_std]`, `#![no_main]`, zero-heap static `.bss` implementation.
//! - Probes PCIe Device ID, Revision ID, and Capabilities safely (`pcie/`)
//! - Drives QEMU VirtIO-GPU `0x1AF4:0x1050` over split virtqueues (`virtio/`)
//! - Gates AVX2 acceleration behind CPUID + OSXSAVE XCR0 checks with scalar fallback (`simd/`)
//! - Exposes GDI v1.0 (`gdi_dispatch`) cleanly via `DriverContext::register_gdi_driver`

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]
#![allow(dead_code)]

use abanto_abi::gdi::{GdiBackendKind, GdiRequest, GdiStatus, ADM_GDI_DATA_MAX};
use abanto_abi::module_lifecycle::DriverContext;
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;
use driver_asutra_gpu::device::GdiDeviceState;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

type AdmFn = extern "C" fn(*mut DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmFn; 2] = [module_init, module_unload];

static mut GPU_STATE: GdiDeviceState = GdiDeviceState::EMPTY;

fn log_console(ctx: &DriverContext, msg: &[u8]) {
    if ctx.console_cap.is_valid() {
        let _ = sys_console_write(ctx.console_cap.handle, msg);
    }
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx: *mut DriverContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let ctx_ref = unsafe { &mut *ctx };
    if ctx_ref.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }

    let state = unsafe { &mut *core::ptr::addr_of_mut!(GPU_STATE) };
    state.init(ctx_ref);

    ctx_ref.driver_rev = 1;
    let _ = ctx_ref.register_gdi_driver(gdi_dispatch);

    match state.backend {
        GdiBackendKind::VirtioGpu => {
            log_console(ctx_ref, b"[asutra_gpu.adm] VirtIO-GPU 0x1AF4:0x1050 active (controlq+cursorq)\n");
        }
        GdiBackendKind::IntelProbe => {
            log_console(ctx_ref, b"[asutra_gpu.adm] Intel GPU probed -> GDI + AVX2/Scalar GOP scanout\n");
        }
        GdiBackendKind::AmdProbe => {
            log_console(ctx_ref, b"[asutra_gpu.adm] AMD GPU probed -> GDI + AVX2/Scalar GOP scanout\n");
        }
        GdiBackendKind::NvidiaProbe => {
            log_console(ctx_ref, b"[asutra_gpu.adm] NVIDIA GPU probed -> GDI + AVX2/Scalar GOP scanout\n");
        }
        GdiBackendKind::GopFallback => {
            if state.simd.avx2_usable() {
                log_console(
                    ctx_ref,
                    b"[asutra_gpu.adm] GOP + 64-bit SWAR blitter active (CPUID AVX2 supported)\n",
                );
            } else {
                log_console(ctx_ref, b"[asutra_gpu.adm] GOP + 64-bit SWAR blitter active\n");
            }
        }
    }

    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    let state = unsafe { &mut *core::ptr::addr_of_mut!(GPU_STATE) };
    state.shutdown();
    if !ctx.is_null() {
        let ctx_ref = unsafe { &mut *ctx };
        ctx_ref.unregister_gdi_driver();
        log_console(ctx_ref, b"[asutra_gpu.adm] Unloaded clean.\n");
    }
    0
}

#[no_mangle]
pub extern "C" fn gdi_dispatch(
    ctx: *mut DriverContext,
    req_ptr: *mut GdiRequest,
    data_ptr: *mut u8,
) -> i64 {
    if ctx.is_null() || req_ptr.is_null() {
        return (GdiStatus::ErrInvalidArg as i32) as i64;
    }
    let ctx_ref = unsafe { &*ctx };
    if ctx_ref.abi_magic != ABANTO_ABI_MAGIC {
        return (GdiStatus::ErrInvalidArg as i32) as i64;
    }
    let state = unsafe { &mut *core::ptr::addr_of_mut!(GPU_STATE) };
    if !state.initialized {
        state.init(ctx_ref);
    }

    let req = unsafe { &mut *req_ptr };
    let data_cap = (req.data_cap as usize).min(ADM_GDI_DATA_MAX);
    let data = if !data_ptr.is_null() && data_cap > 0 {
        unsafe { core::slice::from_raw_parts_mut(data_ptr, data_cap) }
    } else {
        &mut []
    };

    state.dispatch(req, data)
}
