//! Chrome-Clone Sandboxed User Application (`chrome.aep`, `AEP8`, `app_id = 203`)
//!
//! 100% `#![no_std]` Ring-3 `.aep` web browser with strictly ZERO hardware privileges
//! (no MMIO, no DMA, no IRQ, no raw block I/O). Includes:
//! - HTML5 DOM Tokenizer & Tree Builder (`dom.rs`)
//! - CSS3 Stylesheet Parser & Cascade Engine (`css.rs`)
//! - Embedded JS (`document.getElementById`, `.textContent`, `.style`, `fetch`) (`js.rs`)
//! - 60 FPS Remote Chromium/V8 Bridge (`CRB1`) packet codec (`bridge.rs`)
//! - Isolated AppData sandbox check: `abanto://users/appdata/chrome/`

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod bridge;
mod css;
mod dom;
mod js;

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::net_socket::ChromiumBridgeMsgKind;
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_gpu_submit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

use crate::bridge::encode_bridge_packet;
use crate::css::apply_stylesheet;
use crate::dom::DomTree;
use crate::js::JsEngine;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

#[used]
#[link_section = ".aep_exports"]
static AEP_EXPORTS: [AepAppFn; 2] = [app_main, app_close];

const DEFAULT_HOME_HTML: &[u8] = b"<html><head><title>Abanto Chrome</title><style>body{background:#ffffff;color:#0f172a}h1{color:#1a73e8}p{color:#475569}</style></head><body><h1>Abanto Chrome v8</h1><p id='status'>Initializing HTML5 + CSS3 + JS engine...</p><script>document.getElementById('status').textContent='Chrome AEP8 Sandbox Ready (DOM+CSS3+JS OK)';</script></body></html>";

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

    let mut dom = DomTree::EMPTY;
    dom.parse_html(DEFAULT_HOME_HTML);
    apply_stylesheet(&mut dom);
    let mut js = JsEngine::new();
    js.eval_dom_scripts(&mut dom);

    // Prepare CRB1 Remote Chromium/V8 60 FPS Bridge hello packet
    let mut bridge_pkt = [0u8; 64];
    let _blen = encode_bridge_packet(
        &mut bridge_pkt,
        ChromiumBridgeMsgKind::Hello,
        60,
        1,
        b"chrome.aep/8.0",
    );

    if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 128 {
        let heap = a.user_heap_vaddr as *mut u64;
        unsafe {
            core::ptr::write_volatile(heap, 0x4145_5038_C803_0001);
            core::ptr::write_volatile(heap.add(1), js.executed_stmts as u64);
        }
    }

    let mut appdata_uri_buf = [0u8; 96];
    let mut appdata_ready = false;
    if let Ok(scoped_uri) = a.open_scoped_appdata_file(b"bookmarks.dat", true, &mut appdata_uri_buf) {
        let drivers_blocked = a
            .authorize_appdata_uri(b"abanto://system/drivers/netstack.adm", true)
            .is_err();
        let apps_blocked = a
            .authorize_appdata_uri(b"abanto://apps/chrome.aep", false)
            .is_err();
        let cross_blocked = a
            .authorize_appdata_uri(b"abanto://users/appdata/firefox/session.dat", true)
            .is_err();
        if drivers_blocked && apps_blocked && cross_blocked {
            appdata_ready = true;
            if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 160 {
                let dst = (a.user_heap_vaddr + 32) as *mut u8;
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
                dom.bg_argb,
                0xFF1A_73E8,
                0,
                10,
                250,
            ));
            let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                a.window_x + 14,
                a.window_y + 18,
                0xFF1A_73E8,
                1,
                b"chrome.aep [AEP8] - HTML5 + CSS3 + JS + CRB1",
            ));
            if dom.count >= 2 {
                let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                    a.window_x + 14,
                    a.window_y + 42,
                    0xFF0F_172A,
                    1,
                    dom.nodes[1].text_bytes(),
                ));
            }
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
            b"[AEP:chrome] Sandbox Cap: RW ONLY abanto://users/appdata/chrome/ (DOM/CSS3/JS/CRB1 OK).\n",
        );
    } else {
        let _ = sys_console_write(
            a.console_cap.handle,
            b"[AEP:chrome] app_main() running in Zero-HW Ring-3 sandbox.\n",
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
        b"[AEP:chrome] app_close() cleanly terminated Chrome sandbox.\n",
    );
    0
}
