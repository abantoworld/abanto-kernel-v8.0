//! On-Screen Virtual Keyboard Sandboxed User Application (`keyboard.aep`, `AEP8`, `app_id = 204`)
//!
//! 100% `#![no_std]` Ring-3 `.aep` virtual keyboard with strictly ZERO hardware privileges
//! (no MMIO, no DMA, no IRQ, no raw block I/O).
//! - Isolated AppData sandbox: `abanto://users/appdata/keyboard/settings.cfg`
//! - Full QWERTY + number/symbol row + Shift + Caps Lock + Tab + Space + Enter + Esc + Arrows
//! - Theme (`dark` / `light` / `contrast`) and size (`compact` / `normal` / `large`) settings

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod layout;

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_gpu_submit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

use crate::layout::{KeyboardSettings, DEFAULT_SETTINGS_CFG, KEY_LAYOUT};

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

    let settings = KeyboardSettings::parse(DEFAULT_SETTINGS_CFG);
    let mut cfg_buf = [0u8; 48];
    let cfg_len = settings.encode(&mut cfg_buf);

    if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 160 {
        let heap = a.user_heap_vaddr as *mut u64;
        unsafe {
            core::ptr::write_volatile(heap, 0x4145_5038_00CC_0001);
            core::ptr::write_volatile(heap.add(1), KEY_LAYOUT.len() as u64);
            let dst = (a.user_heap_vaddr + 32) as *mut u8;
            core::ptr::copy_nonoverlapping(cfg_buf.as_ptr(), dst, cfg_len);
        }
    }

    let mut appdata_uri_buf = [0u8; 96];
    let mut appdata_ready = false;
    if let Ok(scoped_uri) = a.open_scoped_appdata_file(b"settings.cfg", true, &mut appdata_uri_buf) {
        let drivers_blocked = a
            .authorize_appdata_uri(b"abanto://system/drivers/netstack.adm", true)
            .is_err();
        let apps_blocked = a
            .authorize_appdata_uri(b"abanto://apps/keyboard.aep", false)
            .is_err();
        let cross_blocked = a
            .authorize_appdata_uri(b"abanto://users/appdata/chrome/bookmarks.dat", true)
            .is_err();
        if drivers_blocked && apps_blocked && cross_blocked {
            appdata_ready = true;
            if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 224 {
                let dst = (a.user_heap_vaddr + 96) as *mut u8;
                let n = scoped_uri.len().min(96);
                unsafe {
                    core::ptr::copy_nonoverlapping(scoped_uri.as_ptr(), dst, n);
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
                0xFF0A_1324,
                0xFF38_BDF8,
                0,
                10,
                245,
            ));
            let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                a.window_x + 14,
                a.window_y + 18,
                0xFF7D_D3FC,
                1,
                b"keyboard.aep [AEP8] - Virtual On-Screen Keyboard",
            ));
            let _ = sys_gpu_submit(a.gpu_ring_cap.handle);
            a.status_flags |= 0x2;
        }
    }

    a.status_flags |= 0x1;
    a.frame_counter = a.frame_counter.wrapping_add(1);
    if appdata_ready {
        a.status_flags |= 0x4;
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:keyboard] Sandbox Cap: RW ONLY abanto://users/appdata/keyboard/ (OSK OK).\n",
        );
    } else {
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:keyboard] app_main() running in Zero-HW Ring-3 sandbox.\n",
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
    let _ = sys_console_write(
        a.console_cap.handle,
        b"[AEP:keyboard] app_close() cleanly terminated OSK sandbox.\n",
    );
    0
}
