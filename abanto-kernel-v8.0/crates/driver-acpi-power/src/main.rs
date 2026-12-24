//! ABANTO ACPI / Power Management Driver Module (`acpi_power.adm`, module_id = 211)
//!
//! 100% `#![no_std]` Ring-3 `.adm` power driver implementing:
//! - `POWER_MODE_RESTART` (1): PCI Reset (`0xCF9` <- `0x02`/`0x06`) + FADT reset port + 8042 KBC (`0x64` <- `0xFE`)
//! - `POWER_MODE_OFF` (2): ACPI FADT `PM1a_CNT_BLK` / `PM1b_CNT_BLK` S5 sleep-enable + QEMU/Bochs (`0x604`, `0xB004`) + VBox (`0x4004`)
//! - `POWER_MODE_SLEEP` (3): Low-power suspend wait loop waking cleanly on PS/2, COM1 serial, or xHCI USB input

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::capability::{CapabilityKind, CapabilityRights};
use abanto_abi::module_lifecycle::{
    DriverContext, POWER_MODE_OFF, POWER_MODE_RESTART, POWER_MODE_SLEEP,
};
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_yield};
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

const PORT_KBC_CMD_STATUS: u16 = 0x64;
const PORT_KBC_DATA: u16 = 0x60;
const PORT_COM1_DATA: u16 = 0x3F8;
const PORT_COM1_LSR: u16 = 0x3FD;
const PORT_PCI_RESET: u16 = 0xCF9;
const PORT_QEMU_ACPI_PM: u16 = 0x604;
const PORT_BOCHS_PM: u16 = 0xB004;
const PORT_VBOX_PM: u16 = 0x4004;

#[repr(C)]
#[derive(Copy, Clone)]
struct PowerDriverState {
    initialized: bool,
    has_pm_cap: bool,
    slp_typ_s3: u8,
    slp_typ_s5: u8,
    pm1a_cnt_blk: u16,
    pm1b_cnt_blk: u16,
    reset_port: u16,
    console_cap: u64,
}

static mut POWER_STATE: PowerDriverState = PowerDriverState {
    initialized: false,
    has_pm_cap: false,
    slp_typ_s3: 1,
    slp_typ_s5: 0,
    pm1a_cnt_blk: 0,
    pm1b_cnt_blk: 0,
    reset_port: PORT_PCI_RESET,
    console_cap: 0,
};

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    }
    value
}

#[inline]
unsafe fn outb(port: u16, value: u8) {
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn outw(port: u16, value: u16) {
    unsafe {
        core::arch::asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn io_wait() {
    unsafe {
        outb(0x80, 0);
    }
}

#[inline]
fn log(console_cap: u64, msg: &[u8]) {
    if console_cap != 0 {
        let _ = sys_console_write(console_cap, msg);
    }
}

fn push_hex_u16(buf: &mut [u8], pos: &mut usize, val: u16) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for shift in [12u32, 8, 4, 0] {
        if *pos < buf.len() {
            buf[*pos] = HEX[((val >> shift) & 0xF) as usize];
            *pos += 1;
        }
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

fn cpu_pause_spins(spins: u32) {
    for _ in 0..spins {
        unsafe {
            core::arch::asm!("pause", options(nomem, nostack, preserves_flags));
        }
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
    if !d.pm_io_cap.is_valid()
        || !matches!(d.pm_io_cap.kind, CapabilityKind::PowerControl)
        || !d.pm_io_cap.rights.contains(CapabilityRights::POWER_CONTROL)
    {
        log(ccap, b"[ACPI-PWR] Missing PowerControl capability token.\n");
        return -3;
    }

    let st = unsafe { &mut *core::ptr::addr_of_mut!(POWER_STATE) };
    st.pm1a_cnt_blk = d.acpi_pm1a_cnt_blk;
    st.pm1b_cnt_blk = d.acpi_pm1b_cnt_blk;
    st.slp_typ_s3 = d.acpi_slp_typa_s3;
    st.slp_typ_s5 = d.acpi_slp_typa_s5;
    st.reset_port = if d.acpi_reset_port != 0 {
        d.acpi_reset_port
    } else {
        PORT_PCI_RESET
    };
    st.console_cap = ccap;
    st.has_pm_cap = true;
    st.initialized = true;

    let reg_rc = d.register_power_driver(power_control);
    if reg_rc < 0 {
        st.initialized = false;
        log(ccap, b"[ACPI-PWR] Kernel rejected power handler registration.\n");
        return reg_rc as i64;
    }
    d.status_flags |= 1;

    let mut msg = [0u8; 112];
    let mut n = 0usize;
    push_bytes(&mut msg, &mut n, b"[ACPI-PWR] acpi_power.adm online (PM1a=0x");
    push_hex_u16(&mut msg, &mut n, st.pm1a_cnt_blk);
    push_bytes(&mut msg, &mut n, b" S5=");
    if n < msg.len() {
        msg[n] = b'0' + (st.slp_typ_s5 & 0x07);
        n += 1;
    }
    push_bytes(&mut msg, &mut n, b" Reset=0x");
    push_hex_u16(&mut msg, &mut n, st.reset_port);
    push_bytes(&mut msg, &mut n, b").\n");
    log(ccap, &msg[..n]);
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(POWER_STATE) };
    let ccap = st.console_cap;
    st.initialized = false;
    st.has_pm_cap = false;

    if !ctx.is_null() {
        let d = unsafe { &mut *ctx };
        d.unregister_power_driver();
        d.status_flags &= !1;
    }

    log(ccap, b"[ACPI-PWR] Unloaded acpi_power.adm power handler.\n");
    0
}

#[no_mangle]
pub extern "C" fn power_control(mode: u64) -> i64 {
    let st = unsafe { *core::ptr::addr_of!(POWER_STATE) };
    if !st.initialized || !st.has_pm_cap {
        return -2;
    }

    match mode {
        POWER_MODE_RESTART => {
            log(
                st.console_cap,
                b"[ACPI-PWR] Restarting system via PCI 0xCF9 / 8042 KBC...\n",
            );
            unsafe {
                outb(PORT_PCI_RESET, 0x02);
                io_wait();
                outb(PORT_PCI_RESET, 0x06);
                io_wait();
                if st.reset_port != 0 && st.reset_port != PORT_PCI_RESET {
                    outb(st.reset_port, 0x06);
                    io_wait();
                }

                // Fallback 8042 Keyboard Controller CPU Reset pulse
                for _ in 0..10_000 {
                    if (inb(PORT_KBC_CMD_STATUS) & 0x02) == 0 {
                        break;
                    }
                    core::arch::asm!("pause", options(nomem, nostack, preserves_flags));
                }
                outb(PORT_KBC_CMD_STATUS, 0xFE);
            }
            cpu_pause_spins(250_000);
            0
        }
        POWER_MODE_OFF => {
            log(
                st.console_cap,
                b"[ACPI-PWR] Powering off system via ACPI S5 / PM I/O...\n",
            );
            let slp_en: u16 = (((st.slp_typ_s5 as u16) & 0x07) << 10) | (1u16 << 13);
            unsafe {
                if st.pm1a_cnt_blk != 0 {
                    outw(st.pm1a_cnt_blk, slp_en);
                    io_wait();
                }
                if st.pm1b_cnt_blk != 0 {
                    outw(st.pm1b_cnt_blk, slp_en);
                    io_wait();
                }
                // QEMU PIIX4 ACPI / Bochs / VirtualBox soft-off fallback ports
                outw(PORT_QEMU_ACPI_PM, 0x2000);
                io_wait();
                outw(PORT_BOCHS_PM, 0x2000);
                io_wait();
                outw(PORT_VBOX_PM, 0x3400);
            }
            cpu_pause_spins(250_000);
            0
        }
        POWER_MODE_SLEEP => {
            log(
                st.console_cap,
                b"[ACPI-PWR] Sleep mode active (press any key or click/move mouse to wake)...\n",
            );
            // Settle brief key/mouse release tail before latching wake wait
            cpu_pause_spins(300_000);
            unsafe {
                for _ in 0..32 {
                    if (inb(PORT_KBC_CMD_STATUS) & 0x01) == 0 {
                        break;
                    }
                    let _ = inb(PORT_KBC_DATA);
                }
                for _ in 0..32 {
                    if (inb(PORT_COM1_LSR) & 0x01) == 0 {
                        break;
                    }
                    let _ = inb(PORT_COM1_DATA);
                }
            }
            for _ in 0..4 {
                let _ = sys_yield();
            }

            let mut iter: u32 = 0;
            loop {
                let ps2_ready = unsafe { (inb(PORT_KBC_CMD_STATUS) & 0x01) != 0 };
                let ser_ready = unsafe { (inb(PORT_COM1_LSR) & 0x01) != 0 };
                if ps2_ready || ser_ready {
                    break;
                }
                if (iter & 0x3FF) == 0 && sys_yield() > 0 {
                    break;
                }
                iter = iter.wrapping_add(1);
                unsafe {
                    core::arch::asm!("pause", options(nomem, nostack, preserves_flags));
                }
            }

            log(st.console_cap, b"[ACPI-PWR] System resumed from Sleep.\n");
            0
        }
        _ => -1,
    }
}
