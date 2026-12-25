//! ABANTO PS/2 Mouse & Laptop Touchpad Driver Module (`ps2_mouse.adm`, module_id = 213)
//!
//! 100% `#![no_std]` independent `.adm` driver (`ADM8`) supporting:
//! - i8042 AUX port enable (`0xA8`), Compaq status byte update (`0x20`/`0x60`), and reset (`0xD4`+`0xFF`)
//! - IntelliMouse scroll-wheel negotiation (`0xF3`: 200, 100, 80 -> `0xF2` Read ID == 3 or 4)
//! - 3-byte & 4-byte PS/2 mouse and PS/2-emulated laptop touchpad packet decoding
//! - Emits `MouseMove`, `MouseButton`, and `MouseScroll` events into `AsutraInputRing`
//!   via `DriverContext::push_input_event`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::input_ring::{AsutraInputEvent, InputEventKind};
use abanto_abi::module_lifecycle::{DriverContext, PushInputEventFn};
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

type AdmFn = extern "C" fn(*mut DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmFn; 2] = [module_init, module_unload];

const PORT_KBC_DATA: u16 = 0x60;
const PORT_KBC_STATUS: u16 = 0x64;
const PORT_KBC_CMD: u16 = 0x64;

const KBC_STATUS_OBF: u8 = 0x01;
const KBC_STATUS_IBF: u8 = 0x02;
const KBC_STATUS_AUX_OBF: u8 = 0x20;

const KBC_CMD_READ_CFG: u8 = 0x20;
const KBC_CMD_WRITE_CFG: u8 = 0x60;
const KBC_CMD_ENABLE_AUX: u8 = 0xA8;
const KBC_CMD_WRITE_AUX: u8 = 0xD4;

const PS2_CMD_SET_DEFAULTS: u8 = 0xF6;
const PS2_CMD_ENABLE_DATA: u8 = 0xF4;
const PS2_CMD_DISABLE_DATA: u8 = 0xF5;
const PS2_CMD_SET_SAMPLE_RATE: u8 = 0xF3;
const PS2_CMD_READ_ID: u8 = 0xF2;
const PS2_CMD_RESET: u8 = 0xFF;

const PS2_RESP_ACK: u8 = 0xFA;
const PS2_RESP_SELF_TEST_OK: u8 = 0xAA;

const IO_WAIT_TIMEOUT: u32 = 100_000;
const RESET_WAIT_TIMEOUT: u32 = 400_000;

#[repr(C)]
#[derive(Copy, Clone)]
struct Ps2MouseState {
    initialized: bool,
    mouse_id: u8,
    packet_len: u8,
    pkt_idx: u8,
    pkt: [u8; 4],
    prev_buttons: u8,
    console_cap: u64,
    push_fn: Option<PushInputEventFn>,
}

static mut MOUSE_STATE: Ps2MouseState = Ps2MouseState {
    initialized: false,
    mouse_id: 0,
    packet_len: 3,
    pkt_idx: 0,
    pkt: [0; 4],
    prev_buttons: 0,
    console_cap: 0,
    push_fn: None,
};

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

#[inline]
unsafe fn outb(port: u16, value: u8) {
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[inline]
fn pause_hint() {
    unsafe {
        core::arch::asm!("pause", options(nomem, nostack, preserves_flags));
    }
}

#[inline]
fn log(console_cap: u64, msg: &[u8]) {
    if console_cap != 0 {
        let _ = sys_console_write(console_cap, msg);
    }
}

fn push_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    for &b in src {
        if *pos < buf.len() {
            buf[*pos] = b;
            *pos += 1;
        }
    }
}

fn push_u8_dec(buf: &mut [u8], pos: &mut usize, val: u8) {
    if val >= 100 && *pos < buf.len() {
        buf[*pos] = b'0' + (val / 100);
        *pos += 1;
    }
    if val >= 10 && *pos < buf.len() {
        buf[*pos] = b'0' + ((val / 10) % 10);
        *pos += 1;
    }
    if *pos < buf.len() {
        buf[*pos] = b'0' + (val % 10);
        *pos += 1;
    }
}

unsafe fn kbc_wait_input_clear(limit: u32) -> bool {
    for _ in 0..limit {
        if (unsafe { inb(PORT_KBC_STATUS) } & KBC_STATUS_IBF) == 0 {
            return true;
        }
        pause_hint();
    }
    false
}

unsafe fn kbc_wait_output_ready(limit: u32) -> bool {
    for _ in 0..limit {
        if (unsafe { inb(PORT_KBC_STATUS) } & KBC_STATUS_OBF) != 0 {
            return true;
        }
        pause_hint();
    }
    false
}

unsafe fn kbc_wait_aux_byte(limit: u32) -> Option<u8> {
    for _ in 0..limit {
        let st = unsafe { inb(PORT_KBC_STATUS) };
        if (st & KBC_STATUS_OBF) != 0 {
            let b = unsafe { inb(PORT_KBC_DATA) };
            if (st & KBC_STATUS_AUX_OBF) != 0 {
                return Some(b);
            }
        }
        pause_hint();
    }
    None
}

unsafe fn kbc_drain_aux() {
    for _ in 0..64 {
        let st = unsafe { inb(PORT_KBC_STATUS) };
        if (st & KBC_STATUS_OBF) == 0 {
            break;
        }
        if (st & KBC_STATUS_AUX_OBF) == 0 {
            break;
        }
        let _ = unsafe { inb(PORT_KBC_DATA) };
    }
}

unsafe fn kbc_write_cmd(cmd: u8) -> bool {
    if !unsafe { kbc_wait_input_clear(IO_WAIT_TIMEOUT) } {
        return false;
    }
    unsafe { outb(PORT_KBC_CMD, cmd) };
    true
}

unsafe fn kbc_write_data(val: u8) -> bool {
    if !unsafe { kbc_wait_input_clear(IO_WAIT_TIMEOUT) } {
        return false;
    }
    unsafe { outb(PORT_KBC_DATA, val) };
    true
}

unsafe fn aux_write(val: u8) -> bool {
    if !unsafe { kbc_write_cmd(KBC_CMD_WRITE_AUX) } {
        return false;
    }
    unsafe { kbc_write_data(val) }
}

unsafe fn aux_send_cmd_expect_ack(cmd: u8) -> bool {
    if !unsafe { aux_write(cmd) } {
        return false;
    }
    matches!(unsafe { kbc_wait_aux_byte(IO_WAIT_TIMEOUT) }, Some(PS2_RESP_ACK))
}

unsafe fn aux_set_sample_rate(rate: u8) -> bool {
    if !unsafe { aux_send_cmd_expect_ack(PS2_CMD_SET_SAMPLE_RATE) } {
        return false;
    }
    unsafe { aux_send_cmd_expect_ack(rate) }
}

unsafe fn aux_read_id() -> Option<u8> {
    if !unsafe { aux_send_cmd_expect_ack(PS2_CMD_READ_ID) } {
        return None;
    }
    unsafe { kbc_wait_aux_byte(IO_WAIT_TIMEOUT) }
}

unsafe fn init_i8042_aux_mouse() -> Option<u8> {
    unsafe { kbc_drain_aux() };

    // 1. Enable auxiliary (PS/2 mouse/touchpad) port on i8042 controller
    if !unsafe { kbc_write_cmd(KBC_CMD_ENABLE_AUX) } {
        return None;
    }

    // 2. Read Compaq controller configuration byte, enable AUX clock (clear bit 5),
    //    keep IRQ12 masked (clear bit 1) for lock-free deterministic polling.
    if !unsafe { kbc_write_cmd(KBC_CMD_READ_CFG) } {
        return None;
    }
    let mut cfg = if unsafe { kbc_wait_output_ready(IO_WAIT_TIMEOUT) } {
        unsafe { inb(PORT_KBC_DATA) }
    } else {
        return None;
    };
    cfg &= !0x20; // Enable AUX clock
    cfg &= !0x10; // Ensure keyboard clock stays enabled
    cfg &= !0x02; // Polling mode (do not fire unhandled IRQ12)
    if !unsafe { kbc_write_cmd(KBC_CMD_WRITE_CFG) } {
        return None;
    }
    if !unsafe { kbc_write_data(cfg) } {
        return None;
    }

    unsafe { kbc_drain_aux() };

    // 3. Reset auxiliary device (`0xD4` + `0xFF`) and wait for ACK (0xFA) + BAT (0xAA) + ID (0x00)
    if unsafe { aux_write(PS2_CMD_RESET) } {
        let mut saw_bat = false;
        for _ in 0..4 {
            match unsafe { kbc_wait_aux_byte(RESET_WAIT_TIMEOUT) } {
                Some(PS2_RESP_ACK) => {}
                Some(PS2_RESP_SELF_TEST_OK) => {
                    saw_bat = true;
                }
                Some(0x00) if saw_bat => break,
                Some(_) if saw_bat => break,
                None => break,
                _ => {}
            }
        }
    }

    // 4. Load standard defaults (`0xF6`)
    let _ = unsafe { aux_send_cmd_expect_ack(PS2_CMD_SET_DEFAULTS) };

    // 5. Probe IntelliMouse scroll-wheel extension (200 -> 100 -> 80 -> Read ID)
    let mut mouse_id: u8 = 0;
    if unsafe {
        aux_set_sample_rate(200)
            && aux_set_sample_rate(100)
            && aux_set_sample_rate(80)
    } {
        if let Some(id) = unsafe { aux_read_id() } {
            mouse_id = id;
            // Try upgrading further to 5-button Explorer (ID=4) while accepting ID=3
            if id == 3
                && unsafe {
                    aux_set_sample_rate(200)
                        && aux_set_sample_rate(200)
                        && aux_set_sample_rate(80)
                }
            {
                if let Some(id2) = unsafe { aux_read_id() } {
                    if id2 == 4 {
                        mouse_id = 4;
                    }
                }
            }
        }
    }

    // 6. Restore a responsive sample rate (100 reports/sec) and enable data reporting (`0xF4`)
    let _ = unsafe { aux_set_sample_rate(100) };
    if !unsafe { aux_send_cmd_expect_ack(PS2_CMD_ENABLE_DATA) } {
        // Retry once after draining stale bytes
        unsafe { kbc_drain_aux() };
        if !unsafe { aux_send_cmd_expect_ack(PS2_CMD_ENABLE_DATA) } {
            return None;
        }
    }

    Some(mouse_id)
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

    let st = unsafe { &mut *core::ptr::addr_of_mut!(MOUSE_STATE) };
    st.initialized = false;
    st.pkt_idx = 0;
    st.prev_buttons = 0;
    st.console_cap = ccap;
    st.push_fn = d.push_input_event;

    if st.push_fn.is_none() {
        log(ccap, b"[PS2-MOUSE] Missing push_input_event callback in DriverContext.\n");
        return -3;
    }

    let detected_id = unsafe { init_i8042_aux_mouse() };
    let mouse_id = match detected_id {
        Some(id) => id,
        None => {
            log(ccap, b"[PS2-MOUSE] No i8042 AUX mouse/touchpad responded; driver idle.\n");
            return 0;
        }
    };

    st.mouse_id = mouse_id;
    st.packet_len = if mouse_id == 3 || mouse_id == 4 { 4 } else { 3 };
    st.initialized = true;

    let reg_rc = d.register_input_driver(poll_ps2_mouse);
    if reg_rc < 0 {
        st.initialized = false;
        log(ccap, b"[PS2-MOUSE] Kernel rejected input driver registration.\n");
        return reg_rc as i64;
    }
    d.status_flags |= 1;

    let mut msg = [0u8; 112];
    let mut n = 0usize;
    push_bytes(&mut msg, &mut n, b"[PS2-MOUSE] ps2_mouse.adm online (ID=");
    push_u8_dec(&mut msg, &mut n, st.mouse_id);
    push_bytes(&mut msg, &mut n, b", pkt=");
    push_u8_dec(&mut msg, &mut n, st.packet_len);
    push_bytes(&mut msg, &mut n, b"B");
    if st.packet_len == 4 {
        push_bytes(&mut msg, &mut n, b", wheel=enabled");
    }
    push_bytes(&mut msg, &mut n, b", touchpad=PS/2-compat).\n");
    log(ccap, &msg[..n]);
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(MOUSE_STATE) };
    let ccap = st.console_cap;
    if st.initialized {
        let _ = unsafe { aux_send_cmd_expect_ack(PS2_CMD_DISABLE_DATA) };
    }
    st.initialized = false;
    st.pkt_idx = 0;
    st.push_fn = None;

    if !ctx.is_null() {
        let d = unsafe { &mut *ctx };
        d.unregister_input_driver();
        d.status_flags &= !1;
    }

    log(ccap, b"[PS2-MOUSE] Unloaded ps2_mouse.adm driver.\n");
    0
}

#[inline]
fn decode_and_emit(st: &mut Ps2MouseState, push_fn: PushInputEventFn) -> usize {
    let b0 = st.pkt[0];
    let b1 = st.pkt[1];
    let b2 = st.pkt[2];
    let b3 = st.pkt[3];

    // Bit 3 (0x08) must be set; discard corrupted sync frames.
    if (b0 & 0x08) == 0 {
        return 0;
    }

    let buttons = b0 & 0x07;

    // 9-bit signed relative deltas with Y-axis inverted so upward motion yields negative screen Y.
    // On overflow (bits 6/7), clamp to max signed swipe magnitude instead of dropping the packet.
    let dx = if (b0 & 0x40) != 0 {
        if (b0 & 0x10) != 0 { -127i16 } else { 127i16 }
    } else {
        let mut v = b1 as i16;
        if (b0 & 0x10) != 0 {
            v |= -256i16;
        }
        v.clamp(-127, 127)
    };
    let dy_raw = if (b0 & 0x80) != 0 {
        if (b0 & 0x20) != 0 { -127i16 } else { 127i16 }
    } else {
        let mut v = b2 as i16;
        if (b0 & 0x20) != 0 {
            v |= -256i16;
        }
        v.clamp(-127, 127)
    };
    let dy = (-dy_raw).clamp(-127, 127);

    let mut emitted = 0usize;

    if dx != 0 || dy != 0 {
        let mut ev = AsutraInputEvent::EMPTY;
        ev.kind = InputEventKind::MouseMove as u16;
        ev.buttons = buttons;
        ev.dx = dx;
        ev.dy = dy;
        if push_fn(&ev as *const AsutraInputEvent) == 0 {
            emitted += 1;
        }
    }

    if buttons != st.prev_buttons {
        let mut ev = AsutraInputEvent::EMPTY;
        ev.kind = InputEventKind::MouseButton as u16;
        ev.buttons = buttons;
        if push_fn(&ev as *const AsutraInputEvent) == 0 {
            emitted += 1;
        }
        st.prev_buttons = buttons;
    }

    if st.packet_len == 4 {
        let wheel: i8 = if st.mouse_id == 4 {
            // 4-bit two's complement Z-axis on IntelliMouse Explorer (ID=4)
            let z4 = (b3 & 0x0F) as i8;
            if (z4 & 0x08) != 0 { z4 | !0x0F } else { z4 }
        } else {
            b3 as i8
        };
        if wheel != 0 {
            let mut ev = AsutraInputEvent::EMPTY;
            ev.kind = InputEventKind::MouseScroll as u16;
            ev.buttons = buttons;
            ev.wheel = wheel;
            if push_fn(&ev as *const AsutraInputEvent) == 0 {
                emitted += 1;
            }
        }
    }

    emitted
}

/// Non-blocking poll entry invoked by the kernel under this driver's CR3.
/// IMPORTANT: Never invoke syscalls (`sys_console_write`) inside this kernel-mode callback.
#[no_mangle]
pub extern "C" fn poll_ps2_mouse() -> usize {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(MOUSE_STATE) };
    if !st.initialized {
        return 0;
    }
    let Some(push_fn) = st.push_fn else {
        return 0;
    };

    let mut emitted = 0usize;
    for _ in 0..32 {
        let status = unsafe { inb(PORT_KBC_STATUS) };
        if (status & (KBC_STATUS_OBF | KBC_STATUS_AUX_OBF)) != (KBC_STATUS_OBF | KBC_STATUS_AUX_OBF)
        {
            break;
        }
        let byte = unsafe { inb(PORT_KBC_DATA) };

        if st.pkt_idx == 0 && (byte & 0x08) == 0 {
            // Re-sync stream until valid packet header byte arrives
            continue;
        }

        let idx = st.pkt_idx as usize;
        if idx < 4 {
            st.pkt[idx] = byte;
        }
        st.pkt_idx += 1;

        if st.pkt_idx >= st.packet_len {
            st.pkt_idx = 0;
            emitted += decode_and_emit(st, push_fn);
        }
    }

    emitted
}
