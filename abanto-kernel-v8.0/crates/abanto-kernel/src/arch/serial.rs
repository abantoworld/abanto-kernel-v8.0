//! 16550 UART (COM1 0x3F8) Hardware Serial Console

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

const COM1_PORT: u16 = 0x3F8;
static SERIAL_SPINLOCK: AtomicBool = AtomicBool::new(false);

#[inline(always)]
pub unsafe fn outb(port: u16, val: u8) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (port, val);
}

#[inline(always)]
pub unsafe fn inb(port: u16) -> u8 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let val: u8;
        core::arch::asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags));
        val
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = port;
        0
    }
}

#[inline(always)]
pub unsafe fn outl(port: u16, val: u32) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (port, val);
}

#[inline(always)]
pub unsafe fn inl(port: u16) -> u32 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let val: u32;
        core::arch::asm!("in eax, dx", out("eax") val, in("dx") port, options(nomem, nostack, preserves_flags));
        val
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = port;
        0
    }
}

pub fn init_com1() {
    unsafe {
        outb(COM1_PORT + 1, 0x00); // Disable interrupts
        outb(COM1_PORT + 3, 0x80); // Enable DLAB (set baud rate divisor)
        outb(COM1_PORT + 0, 0x01); // 115200 baud (divisor = 1)
        outb(COM1_PORT + 1, 0x00);
        outb(COM1_PORT + 3, 0x03); // 8 bits, no parity, one stop bit
        outb(COM1_PORT + 2, 0xC7); // Enable FIFO, clear, 14-byte threshold
        outb(COM1_PORT + 4, 0x0B); // IRQs enabled, RTS/DSR set
    }
}

pub fn write_byte(byte: u8) {
    unsafe {
        while (inb(COM1_PORT + 5) & 0x20) == 0 {
            core::hint::spin_loop();
        }
        outb(COM1_PORT, byte);
    }
}

pub fn read_byte_nonblocking() -> Option<u8> {
    unsafe {
        if (inb(COM1_PORT + 5) & 0x01) != 0 {
            Some(inb(COM1_PORT))
        } else {
            None
        }
    }
}

pub fn write_bytes(bytes: &[u8]) {
    while SERIAL_SPINLOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    for &b in bytes {
        if b == b'\n' {
            write_byte(b'\r');
        }
        write_byte(b);
    }
    SERIAL_SPINLOCK.store(false, Ordering::Release);
}

pub struct SerialWriter;

impl Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_bytes(s.as_bytes());
        Ok(())
    }
}

#[macro_export]
macro_rules! kprintln {
    ($($arg:tt)*) => {{
        use core::fmt::Write;
        let _ = core::writeln!($crate::arch::serial::SerialWriter, $($arg)*);
    }};
}
