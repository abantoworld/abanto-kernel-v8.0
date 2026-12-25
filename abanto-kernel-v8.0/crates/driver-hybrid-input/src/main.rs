#![no_std]
#![no_main]
#![allow(dead_code)]

//! ABANTO-KERNEL v8.0 — `hybrid_input.adm` Standalone Entry Point
//! Tier-0 (DesignWare I2C-HID MMIO + PS/2 i8042 + USB xHCI HID)
//!   -> Tier-3 (`hybrid_input.adm` Zero-Heap BSS Coalescing & Q8.8 Acceleration)
//!   -> Tier-2 (Canonical AIMA Zero-Copy `abanto_abi::input_ring::AsutraInputRing`)
//!   -> Tier-6 (`asutra-gui.aui` & `abanto-os.aos`)

use abanto_abi::input_ring::{
    AsutraInputEvent, AsutraInputRing, InputEventKind, INPUT_FLAG_ABSOLUTE,
};
use abanto_abi::module_lifecycle::{DriverContext, PushInputEventFn};
use abanto_abi::syscall::sys_console_write;
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};
use driver_hybrid_input::{
    hybrid_input_flush, hybrid_input_push_i2c_hid, hybrid_input_push_ps2_wheel,
    hybrid_input_push_scancode, hybrid_input_push_usb_abs, hybrid_input_push_usb_hid,
    hybrid_input_set_bounds, hybrid_input_set_tsc, hybrid_input_tick_repeat, UnifiedInputPacket,
};

const DRIVER_LABEL: &[u8] = b"hybrid_input";

// DesignWare I2C Controller MMIO Registers
const IC_TAR: usize = 0x04;
const IC_DATA_CMD: usize = 0x10;
const IC_ENABLE: usize = 0x6C;
const IC_STATUS: usize = 0x70;
const IC_RXFLR: usize = 0x78;
const IC_COMP_TYPE: usize = 0xFC;
const DW_I2C_COMP_TYPE: u32 = 0x4457_0140;

const IC_STATUS_RFNE: u32 = 1 << 3;
const IC_STATUS_TFNF: u32 = 1 << 1;
const I2C_HID_INPUT_REG: u16 = 0x0003;

// PS/2 i8042 Keyboard & AUX Mouse/Touchpad Ports and Commands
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

const PS2_CMD_SET_SCALING_1_1: u8 = 0xE6;
const PS2_CMD_READ_ID: u8 = 0xF2;
const PS2_CMD_SET_SAMPLE_RATE: u8 = 0xF3;
const PS2_CMD_ENABLE_DATA: u8 = 0xF4;
const PS2_CMD_DISABLE_DATA: u8 = 0xF5;
const PS2_CMD_SET_DEFAULTS: u8 = 0xF6;
const PS2_CMD_RESET: u8 = 0xFF;

const PS2_RESP_ACK: u8 = 0xFA;
const PS2_RESP_SELF_TEST_OK: u8 = 0xAA;

const IO_WAIT_TIMEOUT: u32 = 100_000;
const RESET_WAIT_TIMEOUT: u32 = 400_000;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HybridInputBootContext {
    pub i2c_mmio_base: u64,
    pub i2c_slave_addr: u16,
    pub i2c_enabled: u8,
    pub ps2_enabled: u8,
    pub usb_ring_base: u64,
    pub aima_input_ring_addr: u64,
    pub aima_ring_capacity: u32,
    pub _reserved: u32,
}

#[repr(C, align(64))]
struct StaticDriverBss {
    i2c_report_buf: [u8; 64],
    ps2_packet_buf: [u8; 4],
    ps2_byte_idx: usize,
    ps2_packet_len: usize,
    ps2_mouse_id: u8,
    ps2_idle_polls: u16,
    usb_ring_cursor: u32,
    prev_buttons: u8,
    push_input_event: Option<PushInputEventFn>,
    ctx: HybridInputBootContext,
    initialized: bool,
}

static mut DRIVER_BSS: StaticDriverBss = StaticDriverBss {
    i2c_report_buf: [0u8; 64],
    ps2_packet_buf: [0u8; 4],
    ps2_byte_idx: 0,
    ps2_packet_len: 3,
    ps2_mouse_id: 0,
    ps2_idle_polls: 0,
    usb_ring_cursor: 0,
    prev_buttons: 0,
    push_input_event: None,
    ctx: HybridInputBootContext {
        i2c_mmio_base: 0,
        i2c_slave_addr: 0x002C,
        i2c_enabled: 0,
        ps2_enabled: 1,
        usb_ring_base: 0,
        aima_input_ring_addr: 0,
        aima_ring_capacity: abanto_abi::input_ring::ASUTRA_INPUT_RING_CAPACITY as u32,
        _reserved: 0,
    },
    initialized: false,
};

#[inline]
fn is_valid_user_ptr<T>(ptr: *const T) -> bool {
    let addr = ptr as usize;
    let align = core::mem::align_of::<T>();
    !ptr.is_null()
        && addr >= 0x1000
        && addr < 0x0000_8000_0000_0000
        && (addr & (align - 1)) == 0
}

#[inline]
unsafe fn mmio_read32(base: u64, offset: usize) -> u32 {
    if base < 0x1000 {
        return 0;
    }
    read_volatile((base + offset as u64) as *const u32)
}

#[inline]
unsafe fn mmio_write32(base: u64, offset: usize, val: u32) {
    if base < 0x1000 {
        return;
    }
    write_volatile((base + offset as u64) as *mut u32, val);
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    core::arch::asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags));
    val
}

#[inline]
unsafe fn outb(port: u16, value: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
}

#[inline]
fn pause_hint() {
    unsafe { core::arch::asm!("pause", options(nomem, nostack, preserves_flags)) };
}

#[inline]
fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

unsafe fn kbc_wait_input_clear(limit: u32) -> bool {
    for _ in 0..limit {
        if (inb(PORT_KBC_STATUS) & KBC_STATUS_IBF) == 0 {
            return true;
        }
        pause_hint();
    }
    false
}

unsafe fn kbc_wait_output_ready(limit: u32) -> bool {
    for _ in 0..limit {
        if (inb(PORT_KBC_STATUS) & KBC_STATUS_OBF) != 0 {
            return true;
        }
        pause_hint();
    }
    false
}

unsafe fn kbc_wait_aux_byte(limit: u32) -> Option<u8> {
    for _ in 0..limit {
        let st = inb(PORT_KBC_STATUS);
        if (st & KBC_STATUS_OBF) != 0 {
            let b = inb(PORT_KBC_DATA);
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
        let st = inb(PORT_KBC_STATUS);
        if (st & KBC_STATUS_OBF) == 0 || (st & KBC_STATUS_AUX_OBF) == 0 {
            break;
        }
        let _ = inb(PORT_KBC_DATA);
    }
}

unsafe fn kbc_write_cmd(cmd: u8) -> bool {
    if !kbc_wait_input_clear(IO_WAIT_TIMEOUT) {
        return false;
    }
    outb(PORT_KBC_CMD, cmd);
    true
}

unsafe fn kbc_write_data(val: u8) -> bool {
    if !kbc_wait_input_clear(IO_WAIT_TIMEOUT) {
        return false;
    }
    outb(PORT_KBC_DATA, val);
    true
}

unsafe fn aux_write(val: u8) -> bool {
    if !kbc_write_cmd(KBC_CMD_WRITE_AUX) {
        return false;
    }
    kbc_write_data(val)
}

unsafe fn aux_send_cmd_expect_ack(cmd: u8) -> bool {
    if !aux_write(cmd) {
        return false;
    }
    matches!(kbc_wait_aux_byte(IO_WAIT_TIMEOUT), Some(PS2_RESP_ACK))
}

unsafe fn aux_set_sample_rate(rate: u8) -> bool {
    if !aux_send_cmd_expect_ack(PS2_CMD_SET_SAMPLE_RATE) {
        return false;
    }
    aux_send_cmd_expect_ack(rate)
}

unsafe fn aux_read_id() -> Option<u8> {
    if !aux_send_cmd_expect_ack(PS2_CMD_READ_ID) {
        return None;
    }
    kbc_wait_aux_byte(IO_WAIT_TIMEOUT)
}

/// Initializes the i8042 PS/2 auxiliary port (mouse & PS/2-compatible laptop touchpads):
/// enables AUX port (`0xA8`), enables AUX clock in Compaq config (`0x20`/`0x60`), resets (`0xFF`),
/// applies `1:1` scaling (`0xE6`), negotiates IntelliMouse wheel (`ID=3/4`), and enables data (`0xF4`).
unsafe fn init_i8042_aux_mouse() -> Option<u8> {
    kbc_drain_aux();

    if !kbc_write_cmd(KBC_CMD_ENABLE_AUX) {
        return None;
    }

    if !kbc_write_cmd(KBC_CMD_READ_CFG) {
        return None;
    }
    let mut cfg = if kbc_wait_output_ready(IO_WAIT_TIMEOUT) {
        inb(PORT_KBC_DATA)
    } else {
        return None;
    };
    cfg &= !0x20; // Enable AUX clock
    cfg &= !0x10; // Keep keyboard clock enabled
    cfg &= !0x02; // Polling mode (mask IRQ12)
    if !kbc_write_cmd(KBC_CMD_WRITE_CFG) {
        return None;
    }
    if !kbc_write_data(cfg) {
        return None;
    }

    kbc_drain_aux();

    if aux_write(PS2_CMD_RESET) {
        let mut saw_bat = false;
        for _ in 0..4 {
            match kbc_wait_aux_byte(RESET_WAIT_TIMEOUT) {
                Some(PS2_RESP_ACK) => {}
                Some(PS2_RESP_SELF_TEST_OK) => saw_bat = true,
                Some(_) if saw_bat => break,
                None => break,
                _ => {}
            }
        }
    }

    let _ = aux_send_cmd_expect_ack(PS2_CMD_SET_DEFAULTS);
    let _ = aux_send_cmd_expect_ack(PS2_CMD_SET_SCALING_1_1);

    let mut mouse_id: u8 = 0;
    if aux_set_sample_rate(200) && aux_set_sample_rate(100) && aux_set_sample_rate(80) {
        if let Some(id) = aux_read_id() {
            mouse_id = id;
            if id == 3 && aux_set_sample_rate(200) && aux_set_sample_rate(200) && aux_set_sample_rate(80) {
                if let Some(id2) = aux_read_id() {
                    if id2 == 4 {
                        mouse_id = 4;
                    }
                }
            }
        }
    }

    let _ = aux_set_sample_rate(100);
    if !aux_send_cmd_expect_ack(PS2_CMD_ENABLE_DATA) {
        kbc_drain_aux();
        if !aux_send_cmd_expect_ack(PS2_CMD_ENABLE_DATA) {
            return None;
        }
    }

    // Enable AUX IRQ12 delivery now that init ACK negotiation completed,
    // allowing the generic Ring-0 IRQ12 wake flag to break idle `hlt`.
    if kbc_write_cmd(KBC_CMD_READ_CFG) && kbc_wait_output_ready(IO_WAIT_TIMEOUT) {
        let mut live_cfg = inb(PORT_KBC_DATA);
        live_cfg |= 0x02;
        if kbc_write_cmd(KBC_CMD_WRITE_CFG) {
            let _ = kbc_write_data(live_cfg);
        }
    }

    Some(mouse_id)
}

unsafe fn poll_i2c_hid_mmio(mmio_base: u64, slave_addr: u16, buf: &mut [u8; 64]) -> usize {
    if mmio_base < 0x1000 {
        return 0;
    }
    if (mmio_read32(mmio_base, IC_ENABLE) & 0x1) == 0 {
        mmio_write32(mmio_base, IC_TAR, (slave_addr & 0x03FF) as u32);
        mmio_write32(mmio_base, IC_ENABLE, 1);
    }
    if mmio_read32(mmio_base, IC_RXFLR) == 0 {
        if (mmio_read32(mmio_base, IC_STATUS) & IC_STATUS_TFNF) != 0 {
            mmio_write32(mmio_base, IC_DATA_CMD, (I2C_HID_INPUT_REG & 0xFF) as u32);
            mmio_write32(mmio_base, IC_DATA_CMD, ((I2C_HID_INPUT_REG >> 8) & 0xFF) as u32);
            for i in 0..16 {
                let cmd = (1 << 8) | if i == 15 { 1 << 9 } else { 0 };
                mmio_write32(mmio_base, IC_DATA_CMD, cmd);
            }
        }
        return 0;
    }
    let mut count = 0usize;
    while count < 64 && (mmio_read32(mmio_base, IC_STATUS) & IC_STATUS_RFNE) != 0 {
        buf[count] = (mmio_read32(mmio_base, IC_DATA_CMD) & 0xFF) as u8;
        count += 1;
    }
    if count >= 14 {
        let declared_len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        if declared_len >= 14 && declared_len <= count {
            return declared_len;
        }
    }
    0
}

unsafe fn poll_ps2_aux_port(bss: &mut StaticDriverBss) {
    let mut read_any = false;
    let pkt_len = bss.ps2_packet_len.clamp(3, 4);

    for _ in 0..32 {
        let status = inb(PORT_KBC_STATUS);
        // Never consume keyboard bytes (AUX_OBF bit 0x20 + OBF bit 0x01 must both be set)
        if (status & (KBC_STATUS_OBF | KBC_STATUS_AUX_OBF)) != (KBC_STATUS_OBF | KBC_STATUS_AUX_OBF) {
            break;
        }
        read_any = true;
        bss.ps2_idle_polls = 0;

        let byte = inb(PORT_KBC_DATA);
        if bss.ps2_byte_idx == 0 && (byte & 0x08) == 0 {
            continue;
        }
        if bss.ps2_byte_idx < bss.ps2_packet_buf.len() {
            bss.ps2_packet_buf[bss.ps2_byte_idx] = byte;
        }
        bss.ps2_byte_idx += 1;

        if bss.ps2_byte_idx >= pkt_len {
            bss.ps2_byte_idx = 0;
            let flags = bss.ps2_packet_buf[0];
            // Validate bit 3 (sync marker); clamp X/Y overflow (0xC0) smoothly instead of dropping.
            if (flags & 0x08) == 0 {
                continue;
            }
            let dx = if (flags & 0x40) != 0 {
                if (flags & 0x10) != 0 { -127i16 } else { 127i16 }
            } else {
                let mut v = bss.ps2_packet_buf[1] as i16;
                if (flags & 0x10) != 0 {
                    v |= -256i16;
                }
                v.clamp(-127, 127)
            };
            let dy_raw = if (flags & 0x80) != 0 {
                if (flags & 0x20) != 0 { -127i16 } else { 127i16 }
            } else {
                let mut v = bss.ps2_packet_buf[2] as i16;
                if (flags & 0x20) != 0 {
                    v |= -256i16;
                }
                v.clamp(-127, 127)
            };
            let dy = (-dy_raw).clamp(-127, 127);

            let wheel: i8 = if pkt_len == 4 {
                let b3 = bss.ps2_packet_buf[3];
                if bss.ps2_mouse_id == 4 {
                    let z4 = (b3 & 0x0F) as i8;
                    if (z4 & 0x08) != 0 { z4 | !0x0F } else { z4 }
                } else {
                    b3 as i8
                }
            } else {
                0
            };

            hybrid_input_push_ps2_wheel(dx, dy, wheel, flags & 0x07);
        }
    }

    if !read_any && bss.ps2_byte_idx > 0 {
        bss.ps2_idle_polls = bss.ps2_idle_polls.saturating_add(1);
        if bss.ps2_idle_polls > 64 {
            bss.ps2_byte_idx = 0;
            bss.ps2_idle_polls = 0;
        }
    }
}

/// Non-destructively drains pending relative USB xHCI HID events from the canonical `AsutraInputRing`.
unsafe fn poll_usb_hid_ring(bss: &mut StaticDriverBss) {
    let usb_addr = bss.ctx.usb_ring_base;
    if usb_addr < 0x1000 || (usb_addr & 0xFFF) != 0 {
        return;
    }
    let usb_ring = &*(usb_addr as *const AsutraInputRing);
    if usb_ring.magic != AsutraInputRing::INPUT_MAGIC {
        return;
    }
    let max_x = usb_ring.screen_width.saturating_sub(1).max(1) as u16;
    let max_y = usb_ring.screen_height.saturating_sub(1).max(1) as u16;
    hybrid_input_set_bounds(
        usb_ring.screen_width.max(64) as i32,
        usb_ring.screen_height.max(64) as i32,
    );
    let mut pending_abs: Option<(u16, u16, u8)> = None;
    for _ in 0..64 {
        let Some(ev) = usb_ring.try_peek_at(&mut bss.usb_ring_cursor) else {
            break;
        };
        if ev.kind == InputEventKind::MouseMove as u16 && ev._pad == INPUT_FLAG_ABSOLUTE {
            let btn = ev.buttons & 0x07;
            if let Some((_, _, prev_btn)) = pending_abs {
                if prev_btn != btn {
                    let (px, py, pb) = pending_abs.take().unwrap();
                    let _ = hybrid_input_push_usb_abs(px, py, max_x, max_y, pb);
                }
            }
            pending_abs = Some((ev.dx.max(0) as u16, ev.dy.max(0) as u16, btn));
        } else {
            if let Some((px, py, pb)) = pending_abs.take() {
                let _ = hybrid_input_push_usb_abs(px, py, max_x, max_y, pb);
            }
            if ev.kind == InputEventKind::MouseMove as u16
                || ev.kind == InputEventKind::MouseButton as u16
            {
                if ev._pad == INPUT_FLAG_ABSOLUTE {
                    let _ = hybrid_input_push_usb_abs(
                        ev.dx.max(0) as u16,
                        ev.dy.max(0) as u16,
                        max_x,
                        max_y,
                        ev.buttons & 0x07,
                    );
                } else {
                    hybrid_input_push_usb_hid(ev.dx, ev.dy, ev.buttons & 0x07);
                }
            } else if ev.kind == InputEventKind::KeyPress as u16 {
                let _ = hybrid_input_push_scancode((ev.hid_usage & 0x7F) as u8);
            } else if ev.kind == InputEventKind::KeyRelease as u16 {
                let _ = hybrid_input_push_scancode(((ev.hid_usage & 0x7F) as u8) | 0x80);
            }
        }
    }
    if let Some((px, py, pb)) = pending_abs.take() {
        let _ = hybrid_input_push_usb_abs(px, py, max_x, max_y, pb);
    }
}

#[inline]
fn clamp_i8(v: i16) -> i8 {
    if v > 127 {
        127
    } else if v < -127 {
        -127
    } else {
        v as i8
    }
}

/// Emits canonical 24-byte `AsutraInputEvent` records into `AsutraInputRing` (or kernel push callback).
unsafe fn publish_to_aima_ring(
    ring_addr: u64,
    push_cb: Option<PushInputEventFn>,
    pkt: &UnifiedInputPacket,
    prev_buttons: u8,
) -> usize {
    let mut emitted = 0usize;
    let direct_ring = if ring_addr >= 0x1000 && (ring_addr & 0xFFF) == 0 {
        let ring = &*(ring_addr as *const AsutraInputRing);
        if ring.magic == AsutraInputRing::INPUT_MAGIC {
            Some(ring)
        } else {
            None
        }
    } else {
        None
    };

    let emit = |ev: AsutraInputEvent| -> bool {
        if let Some(ring) = direct_ring {
            ring.push_event(ev).is_ok()
        } else if let Some(cb) = push_cb {
            cb(&ev) == 0
        } else {
            false
        }
    };

    if pkt.dx != 0 || pkt.dy != 0 {
        let mut ev = AsutraInputEvent::EMPTY;
        ev.kind = InputEventKind::MouseMove as u16;
        ev.buttons = pkt.buttons;
        ev.dx = pkt.dx;
        ev.dy = pkt.dy;
        if emit(ev) {
            emitted += 1;
        }
    }

    if pkt.buttons != prev_buttons {
        let mut ev = AsutraInputEvent::EMPTY;
        ev.kind = InputEventKind::MouseButton as u16;
        ev.hid_usage = pkt.buttons as u16;
        ev.buttons = pkt.buttons;
        if emit(ev) {
            emitted += 1;
        }
    }

    if pkt.scroll_v != 0 {
        let mut ev = AsutraInputEvent::EMPTY;
        ev.kind = InputEventKind::MouseScroll as u16;
        ev.buttons = pkt.buttons;
        ev.wheel = clamp_i8(pkt.scroll_v);
        if emit(ev) {
            emitted += 1;
        }
    }

    emitted
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(ctx_ptr: *const HybridInputBootContext) -> i32 {
    let bss = unsafe { &mut *core::ptr::addr_of_mut!(DRIVER_BSS) };
    if !ctx_ptr.is_null() && (ctx_ptr as usize) >= 0x1000 {
        bss.ctx = unsafe { core::ptr::read_unaligned(ctx_ptr) };
    }
    bss.usb_ring_cursor = 0;
    bss.prev_buttons = 0;
    bss.initialized = true;
    0
}

#[no_mangle]
#[link_section = ".text.adm_poll_cycle"]
pub extern "C" fn adm_poll_cycle() -> i32 {
    let bss = unsafe { &mut *core::ptr::addr_of_mut!(DRIVER_BSS) };
    if !bss.initialized {
        return -1;
    }
    hybrid_input_set_tsc(read_tsc());
    unsafe {
        if bss.ctx.i2c_enabled != 0 && bss.ctx.i2c_mmio_base >= 0x1000 {
            let report_len = poll_i2c_hid_mmio(
                bss.ctx.i2c_mmio_base,
                bss.ctx.i2c_slave_addr,
                &mut bss.i2c_report_buf,
            );
            if report_len >= 14 {
                hybrid_input_push_i2c_hid(bss.i2c_report_buf.as_ptr(), report_len);
            }
        }
        if bss.ctx.ps2_enabled != 0 {
            poll_ps2_aux_port(bss);
        }
        if bss.ctx.usb_ring_base >= 0x1000 {
            poll_usb_hid_ring(bss);
        }
        let _ = hybrid_input_tick_repeat(1);
        let mut out_pkt = core::mem::zeroed::<UnifiedInputPacket>();
        if hybrid_input_flush(&mut out_pkt as *mut UnifiedInputPacket) == 0
            && (out_pkt.dx != 0
                || out_pkt.dy != 0
                || out_pkt.scroll_v != 0
                || out_pkt.scroll_h != 0
                || out_pkt.buttons != bss.prev_buttons)
        {
            let emitted = publish_to_aima_ring(
                bss.ctx.aima_input_ring_addr,
                bss.push_input_event,
                &out_pkt,
                bss.prev_buttons,
            );
            bss.prev_buttons = out_pkt.buttons;
            return if emitted > 0 { emitted as i32 } else { 0 };
        }
    }
    0
}

extern "C" fn adm_input_poll_trampoline() -> usize {
    let rc = adm_poll_cycle();
    if rc > 0 {
        rc as usize
    } else {
        0
    }
}

type AdmModuleFn = extern "C" fn(*mut DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmModuleFn; 2] = [module_init, module_unload];

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx_ptr: *mut DriverContext) -> i64 {
    if !is_valid_user_ptr(ctx_ptr) {
        return -1;
    }
    let ctx = unsafe { &mut *ctx_ptr };
    if ctx.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }
    let ccap = ctx.console_cap.handle;

    let i2c_base = if ctx.mmio_cap.is_valid() && ctx.mmio_cap.base_vaddr >= 0x1000 {
        ctx.mmio_cap.base_vaddr
    } else {
        0
    };
    let i2c_ok = if i2c_base >= 0x1000 {
        unsafe { mmio_read32(i2c_base, IC_COMP_TYPE) == DW_I2C_COMP_TYPE }
    } else {
        false
    };

    let ps2_id = unsafe { init_i8042_aux_mouse() };

    let bss = unsafe { &mut *core::ptr::addr_of_mut!(DRIVER_BSS) };
    bss.ctx = HybridInputBootContext {
        i2c_mmio_base: if i2c_ok { i2c_base } else { 0 },
        i2c_slave_addr: 0x002C,
        i2c_enabled: if i2c_ok { 1 } else { 0 },
        ps2_enabled: if ps2_id.is_some() { 1 } else { 0 },
        usb_ring_base: 0,
        aima_input_ring_addr: 0,
        aima_ring_capacity: abanto_abi::input_ring::ASUTRA_INPUT_RING_CAPACITY as u32,
        _reserved: 0,
    };
    bss.ps2_byte_idx = 0;
    bss.ps2_idle_polls = 0;
    bss.ps2_mouse_id = ps2_id.unwrap_or(0);
    bss.ps2_packet_len = if bss.ps2_mouse_id == 3 || bss.ps2_mouse_id == 4 { 4 } else { 3 };
    bss.push_input_event = ctx.push_input_event;
    bss.usb_ring_cursor = 0;
    bss.prev_buttons = 0;
    if ctx.screen_width >= 64 && ctx.screen_height >= 64 {
        hybrid_input_set_bounds(ctx.screen_width as i32, ctx.screen_height as i32);
    }
    bss.initialized = true;

    ctx.driver_rev = 1;
    ctx.driver_name = [0u8; 32];
    let n = DRIVER_LABEL.len().min(32);
    ctx.driver_name[..n].copy_from_slice(&DRIVER_LABEL[..n]);
    ctx.input_poll_fn = Some(adm_input_poll_trampoline);
    ctx.status_flags = 0x3;

    if ccap != 0 {
        let msg: &[u8] = match (ps2_id, i2c_ok) {
            (Some(3), true) | (Some(4), true) => {
                b"[HYBRID-INPUT] hybrid_input.adm online (PS/2 wheel + I2C-HID touchpad + 1:1/Q8.8).\n"
            }
            (Some(_), true) => {
                b"[HYBRID-INPUT] hybrid_input.adm online (PS/2 AUX + I2C-HID touchpad + 1:1/Q8.8).\n"
            }
            (Some(3), false) | (Some(4), false) => {
                b"[HYBRID-INPUT] hybrid_input.adm online (PS/2 IntelliMouse wheel + touchpad).\n"
            }
            (Some(_), false) => {
                b"[HYBRID-INPUT] hybrid_input.adm online (PS/2 AUX mouse/touchpad active).\n"
            }
            (None, true) => {
                b"[HYBRID-INPUT] hybrid_input.adm online (DesignWare I2C-HID touchpad active).\n"
            }
            (None, false) => {
                b"[HYBRID-INPUT] hybrid_input.adm online (no PS/2 AUX/I2C-HID hardware; USB HID active).\n"
            }
        };
        let _ = sys_console_write(ccap, msg);
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx_ptr: *mut DriverContext) -> i64 {
    let bss = unsafe { &mut *core::ptr::addr_of_mut!(DRIVER_BSS) };
    if bss.initialized && bss.ctx.ps2_enabled != 0 {
        let _ = unsafe { aux_send_cmd_expect_ack(PS2_CMD_DISABLE_DATA) };
    }
    bss.initialized = false;
    bss.push_input_event = None;
    if is_valid_user_ptr(ctx_ptr) {
        let ctx = unsafe { &mut *ctx_ptr };
        if ctx.abi_magic == ABANTO_ABI_MAGIC {
            ctx.input_poll_fn = None;
            ctx.status_flags = 0;
        }
    }
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) };
    }
}
