//! Sample Sandboxed User Application: `videoplayer.aep` (`AEP8`)
//!
//! 100% `#![no_std]` Ring-3 `.aep` executable package with strictly ZERO hardware
//! privileges (no MMIO, no DMA, no IRQ, no raw NVMe block I/O). Receives ONLY:
//! - Isolated user-space heap RAM (`ctx.user_heap_vaddr`)
//! - Scoped AFS v30 user file capability (`ctx.afs_file_cap`)
//! - `AsutraCommandRing` window drawing capability (`ctx.gpu_ring_cap`)

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_gpu_submit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

#[used]
#[link_section = ".aep_exports"]
static AEP_EXPORTS: [AepAppFn; 2] = [app_main, app_close];

#[no_mangle]
#[link_section = ".text.app_main"]
pub extern "C" fn app_main(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    if a.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }

    // Write decoder state header to isolated user-space heap (never DMA/MMIO)
    if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 16 {
        let heap = a.user_heap_vaddr as *mut u64;
        unsafe {
            core::ptr::write_volatile(heap, 0x4145_5038_0000_003C);
        }
    }

    a.status_flags = 0x1;
    a.frame_counter = a.frame_counter.wrapping_add(1);

    let mut appdata_uri_buf = [0u8; 96];
    let mut appdata_ready = false;
    if let Ok(scoped_uri) = a.open_scoped_appdata_file(b"prefs.dat", true, &mut appdata_uri_buf) {
        let foreign_drivers_blocked = a
            .authorize_appdata_uri(b"abanto://system/drivers/abantofs.adm", true)
            .is_err();
        let foreign_apps_blocked = a
            .authorize_appdata_uri(b"abanto://apps/videoplayer.aep", false)
            .is_err();
        let cross_app_blocked = a
            .authorize_appdata_uri(b"abanto://users/appdata/firefox/session.dat", true)
            .is_err();
        if foreign_drivers_blocked && foreign_apps_blocked && cross_app_blocked {
            appdata_ready = true;
            if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 128 {
                let path_dst = (a.user_heap_vaddr + 16) as *mut u8;
                let copy_len = scoped_uri.len().min(96);
                unsafe {
                    core::ptr::copy_nonoverlapping(scoped_uri.as_ptr(), path_dst, copy_len);
                }
            }
        }
    }

    if a.gpu_ring_cap.is_valid() && a.gpu_ring_cap.base_vaddr != 0 {
        let ring = unsafe { &*(a.gpu_ring_cap.base_vaddr as *const AsutraCommandRing) };
        if ring.magic == AsutraCommandRing::RING_MAGIC {
            let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
                a.window_x,
                a.window_y,
                a.window_w,
                a.window_h,
                0xFF1E_1B4B,
                0xFFA7_8BFA,
                0,
                12,
                240,
            ));
            let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                a.window_x + 16,
                a.window_y + 18,
                0xFFF8_FAFC,
                1,
                b"videoplayer.aep [AEP8] - Zero-HW ASBC 60FPS",
            ));
            if appdata_ready {
                let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                    a.window_x + 16,
                    a.window_y + 42,
                    0xFF34_D399,
                    1,
                    b"AppData: abanto://users/appdata/videoplayer/",
                ));
            }
            let _ = sys_gpu_submit(a.gpu_ring_cap.handle);
            a.status_flags |= 0x2;
        }
    }

    if appdata_ready {
        a.status_flags |= 0x4;
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:videoplayer] Sandbox Cap: RW ONLY abanto://users/appdata/videoplayer/ (other folders blocked).\n",
        );
    } else {
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:videoplayer] app_main() running in Zero-HW Ring-3 sandbox (no AppData cap).\n",
        );
    }
    0
}

#[no_mangle]
#[link_section = ".text.app_close"]
pub extern "C" fn app_close(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    a.status_flags = 0;
    if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 8 {
        unsafe { core::ptr::write_volatile(a.user_heap_vaddr as *mut u64, 0) };
    }
    let _ = sys_console_write(
        a.console_cap.handle,
        b"[AEP:videoplayer] app_close() released window & user heap.\n",
    );
    0
}
