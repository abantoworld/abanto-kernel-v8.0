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
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};
use driver_hybrid_input::{
    hybrid_input_flush, hybrid_input_push_i2c_hid, hybrid_input_push_ps2,
    hybrid_input_push_usb_hid, UnifiedInputPacket,
};

const DRIVER_LABEL: &[u8] = b"hybrid_input";

const IC_TAR: usize = 0x04;
const IC_DATA_CMD: usize = 0x10;
const IC_STATUS: usize = 0x70;
const IC_RXFLR: usize = 0x78;
const IC_ENABLE: usize = 0x6C;

const IC_STATUS_RFNE: u32 = 1 << 3;
const IC_STATUS_TFNF: u32 = 1 << 1;
const I2C_HID_INPUT_REG: u16 = 0x0003;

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
    for _ in 0..16 {
        let status = inb(0x64);
        // Never consume keyboard bytes (AUX_OBF bit 0x20 must also be set before reading 0x60)
        if (status & 0x21) != 0x21 {
            break;
        }
        let byte = inb(0x60);
        if bss.ps2_byte_idx == 0 && (byte & 0x08) == 0 {
            continue;
        }
        bss.ps2_packet_buf[bss.ps2_byte_idx] = byte;
        bss.ps2_byte_idx += 1;
        if bss.ps2_byte_idx == 3 {
            bss.ps2_byte_idx = 0;
            let flags = bss.ps2_packet_buf[0];
            let raw_dx = bss.ps2_packet_buf[1] as i8 as i16;
            let raw_dy = -(bss.ps2_packet_buf[2] as i8 as i16);
            hybrid_input_push_ps2(raw_dx, raw_dy, flags & 0x07);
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
    for _ in 0..16 {
        let Some(ev) = usb_ring.try_peek_at(&mut bss.usb_ring_cursor) else {
            break;
        };
        if (ev.kind == InputEventKind::MouseMove as u16
            || ev.kind == InputEventKind::MouseButton as u16)
            && ev._pad != INPUT_FLAG_ABSOLUTE
        {
            hybrid_input_push_usb_hid(ev.dx, ev.dy, ev.buttons & 0x07);
        }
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
    let bss = unsafe { &mut *core::ptr::addr_of_mut!(DRIVER_BSS) };
    bss.ctx = HybridInputBootContext {
        i2c_mmio_base: if ctx.mmio_cap.is_valid() && ctx.mmio_cap.base_vaddr >= 0x1000 {
            ctx.mmio_cap.base_vaddr
        } else {
            0
        },
        i2c_slave_addr: 0x002C,
        i2c_enabled: if ctx.mmio_cap.is_valid() && ctx.mmio_cap.base_vaddr >= 0x1000 {
            1
        } else {
            0
        },
        ps2_enabled: 1,
        usb_ring_base: 0,
        aima_input_ring_addr: 0,
        aima_ring_capacity: abanto_abi::input_ring::ASUTRA_INPUT_RING_CAPACITY as u32,
        _reserved: 0,
    };
    bss.push_input_event = ctx.push_input_event;
    bss.usb_ring_cursor = 0;
    bss.prev_buttons = 0;
    bss.initialized = true;

    ctx.driver_rev = 1;
    ctx.driver_name = [0u8; 32];
    let n = DRIVER_LABEL.len().min(32);
    ctx.driver_name[..n].copy_from_slice(&DRIVER_LABEL[..n]);
    ctx.input_poll_fn = Some(adm_input_poll_trampoline);
    ctx.status_flags = 0x3;
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx_ptr: *mut DriverContext) -> i64 {
    let bss = unsafe { &mut *core::ptr::addr_of_mut!(DRIVER_BSS) };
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
