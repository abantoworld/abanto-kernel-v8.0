#![no_std]
#![allow(dead_code)]

//! ABANTO-KERNEL v8.0 — Unified Hybrid Input Core (`#![no_std]`, Zero-Heap Static BSS)

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InputSourceKind {
    None = 0,
    Ps2Aux = 1,
    UsbXhciHid = 2,
    I2cHidPtp = 3,
}

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

pub const INPUT_EVENT_RING_CAP: usize = 64;

pub const MOD_LSHIFT: u8 = 1 << 0;
pub const MOD_RSHIFT: u8 = 1 << 1;
pub const MOD_LCTRL: u8 = 1 << 2;
pub const MOD_RCTRL: u8 = 1 << 3;
pub const MOD_LALT: u8 = 1 << 4;
pub const MOD_RALT: u8 = 1 << 5;
pub const MOD_LSUPER: u8 = 1 << 6;
pub const MOD_RSUPER: u8 = 1 << 7;

pub const MOD_SHIFT: u8 = MOD_LSHIFT | MOD_RSHIFT;
pub const MOD_CTRL: u8 = MOD_LCTRL | MOD_RCTRL;
pub const MOD_ALT: u8 = MOD_LALT | MOD_RALT;
pub const MOD_SUPER: u8 = MOD_LSUPER | MOD_RSUPER;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InputEventType {
    None = 0,
    Pointer = 1,
    KeyPress = 2,
    KeyRelease = 3,
    KeyRepeat = 4,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PointerEvent {
    pub x_q8: i32,
    pub y_q8: i32,
    pub dx_q8: i32,
    pub dy_q8: i32,
    pub scroll_v: i16,
    pub scroll_h: i16,
    pub buttons: u8,
    pub fingers: u8,
    pub source: u8,
    pub _pad: u8,
}

impl PointerEvent {
    pub const EMPTY: Self = Self {
        x_q8: 0,
        y_q8: 0,
        dx_q8: 0,
        dy_q8: 0,
        scroll_v: 0,
        scroll_h: 0,
        buttons: 0,
        fingers: 0,
        source: 0,
        _pad: 0,
    };
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InputEvent {
    pub kind: u8,
    pub modifiers: u8,
    pub scancode: u8,
    pub ascii: u8,
    pub keycode: u16,
    pub buttons: u8,
    pub fingers: u8,
    pub source: u8,
    pub _pad: u8,
    pub scroll_v: i16,
    pub scroll_h: i16,
    pub x_q8: i32,
    pub y_q8: i32,
    pub dx_q8: i32,
    pub dy_q8: i32,
}

impl InputEvent {
    pub const EMPTY: Self = Self {
        kind: InputEventType::None as u8,
        modifiers: 0,
        scancode: 0,
        ascii: 0,
        keycode: 0,
        buttons: 0,
        fingers: 0,
        source: 0,
        _pad: 0,
        scroll_v: 0,
        scroll_h: 0,
        x_q8: 0,
        y_q8: 0,
        dx_q8: 0,
        dy_q8: 0,
    };
}

/// Lock-free, fixed-size SPSC ring buffer (`[InputEvent; 64]`, zero heap).
#[repr(C)]
pub struct InputEventRing64 {
    head: AtomicUsize,
    tail: AtomicUsize,
    buf: UnsafeCell<[InputEvent; INPUT_EVENT_RING_CAP]>,
}

unsafe impl Sync for InputEventRing64 {}

impl InputEventRing64 {
    pub const fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            buf: UnsafeCell::new([InputEvent::EMPTY; INPUT_EVENT_RING_CAP]),
        }
    }

    #[inline]
    pub fn push(&self, ev: InputEvent) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let next = (head + 1) & (INPUT_EVENT_RING_CAP - 1);
        if next == tail {
            return false;
        }
        unsafe {
            let slots = &mut *self.buf.get();
            slots[head] = ev;
        }
        self.head.store(next, Ordering::Release);
        true
    }

    #[inline]
    pub fn pop(&self) -> Option<InputEvent> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let ev = unsafe {
            let slots = &*self.buf.get();
            slots[tail]
        };
        let next = (tail + 1) & (INPUT_EVENT_RING_CAP - 1);
        self.tail.store(next, Ordering::Release);
        Some(ev)
    }

    #[inline]
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        head.wrapping_sub(tail) & (INPUT_EVENT_RING_CAP - 1)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn clear(&self) {
        let head = self.head.load(Ordering::Acquire);
        self.tail.store(head, Ordering::Release);
    }

    /// Drains consecutive `Pointer` move events with unchanged buttons and zero scroll
    /// into a single final event with latest `(x_q8, y_q8)` and summed `(dx_q8, dy_q8)`.
    /// Stops before any key, scroll, or button transition so discrete events are never lost.
    pub fn drain_coalesced_pointer(&self) -> Option<InputEvent> {
        let mut latest = self.pop()?;
        if latest.kind != InputEventType::Pointer as u8
            || latest.scroll_v != 0
            || latest.scroll_h != 0
        {
            return Some(latest);
        }
        for _ in 0..(INPUT_EVENT_RING_CAP - 1) {
            let tail = self.tail.load(Ordering::Relaxed);
            let head = self.head.load(Ordering::Acquire);
            if tail == head {
                break;
            }
            let next_ev = unsafe {
                let slots = &*self.buf.get();
                slots[tail]
            };
            if next_ev.kind != InputEventType::Pointer as u8
                || next_ev.buttons != latest.buttons
                || next_ev.scroll_v != 0
                || next_ev.scroll_h != 0
            {
                break;
            }
            let next_tail = (tail + 1) & (INPUT_EVENT_RING_CAP - 1);
            self.tail.store(next_tail, Ordering::Release);
            latest.x_q8 = next_ev.x_q8;
            latest.y_q8 = next_ev.y_q8;
            latest.dx_q8 = latest.dx_q8.saturating_add(next_ev.dx_q8);
            latest.dy_q8 = latest.dy_q8.saturating_add(next_ev.dy_q8);
            latest.fingers = next_ev.fingers;
            latest.source = next_ev.source;
        }
        Some(latest)
    }
}

/// Deterministic PS/2 Set-1 keyboard decoder with modifier tracking and key-repeat.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyboardState {
    pub modifiers: u8,
    pub e0_prefix: bool,
    pub repeat_scancode: u8,
    pub _pad: u8,
    pub repeat_keycode: u16,
    pub repeat_ascii: u8,
    pub repeat_active: u8,
    pub repeat_ticks: u32,
    pub repeat_delay: u32,
    pub repeat_rate: u32,
}

impl KeyboardState {
    pub const fn new() -> Self {
        Self {
            modifiers: 0,
            e0_prefix: false,
            repeat_scancode: 0,
            _pad: 0,
            repeat_keycode: 0,
            repeat_ascii: 0,
            repeat_active: 0,
            repeat_ticks: 0,
            repeat_delay: 18,
            repeat_rate: 3,
        }
    }

    pub fn scancode_to_keycode_ascii(sc: u8, e0: bool, shift: bool) -> (u16, u8) {
        if e0 {
            return match sc {
                0x48 => (0xE048, 0), // Up
                0x50 => (0xE050, 0), // Down
                0x4B => (0xE04B, 0), // Left
                0x4D => (0xE04D, 0), // Right
                0x47 => (0xE047, 0), // Home
                0x4F => (0xE04F, 0), // End
                0x49 => (0xE049, 0), // PageUp
                0x51 => (0xE051, 0), // PageDown
                0x53 => (0xE053, 0x7F), // Delete
                0x1C => (0xE01C, b'\n'), // Keypad Enter
                _ => (0xE000u16 | sc as u16, 0),
            };
        }
        let ascii = match sc {
            0x01 => 0x1B, // Esc
            0x02 => if shift { b'!' } else { b'1' },
            0x03 => if shift { b'@' } else { b'2' },
            0x04 => if shift { b'#' } else { b'3' },
            0x05 => if shift { b'$' } else { b'4' },
            0x06 => if shift { b'%' } else { b'5' },
            0x07 => if shift { b'^' } else { b'6' },
            0x08 => if shift { b'&' } else { b'7' },
            0x09 => if shift { b'*' } else { b'8' },
            0x0A => if shift { b'(' } else { b'9' },
            0x0B => if shift { b')' } else { b'0' },
            0x0C => if shift { b'_' } else { b'-' },
            0x0D => if shift { b'+' } else { b'=' },
            0x0E => 0x08, // Backspace
            0x0F => b'\t',
            0x10 => if shift { b'Q' } else { b'q' },
            0x11 => if shift { b'W' } else { b'w' },
            0x12 => if shift { b'E' } else { b'e' },
            0x13 => if shift { b'R' } else { b'r' },
            0x14 => if shift { b'T' } else { b't' },
            0x15 => if shift { b'Y' } else { b'y' },
            0x16 => if shift { b'U' } else { b'u' },
            0x17 => if shift { b'I' } else { b'i' },
            0x18 => if shift { b'O' } else { b'o' },
            0x19 => if shift { b'P' } else { b'p' },
            0x1A => if shift { b'{' } else { b'[' },
            0x1B => if shift { b'}' } else { b']' },
            0x1C => b'\n',
            0x1E => if shift { b'A' } else { b'a' },
            0x1F => if shift { b'S' } else { b's' },
            0x20 => if shift { b'D' } else { b'd' },
            0x21 => if shift { b'F' } else { b'f' },
            0x22 => if shift { b'G' } else { b'g' },
            0x23 => if shift { b'H' } else { b'h' },
            0x24 => if shift { b'J' } else { b'j' },
            0x25 => if shift { b'K' } else { b'k' },
            0x26 => if shift { b'L' } else { b'l' },
            0x27 => if shift { b':' } else { b';' },
            0x28 => if shift { b'"' } else { b'\'' },
            0x29 => if shift { b'~' } else { b'`' },
            0x2B => if shift { b'|' } else { b'\\' },
            0x2C => if shift { b'Z' } else { b'z' },
            0x2D => if shift { b'X' } else { b'x' },
            0x2E => if shift { b'C' } else { b'c' },
            0x2F => if shift { b'V' } else { b'v' },
            0x30 => if shift { b'B' } else { b'b' },
            0x31 => if shift { b'N' } else { b'n' },
            0x32 => if shift { b'M' } else { b'm' },
            0x33 => if shift { b'<' } else { b',' },
            0x34 => if shift { b'>' } else { b'.' },
            0x35 => if shift { b'?' } else { b'/' },
            0x39 => b' ',
            _ => 0,
        };
        (sc as u16, ascii)
    }

    pub fn process_scancode(&mut self, byte: u8) -> Option<InputEvent> {
        if byte == 0xE0 {
            self.e0_prefix = true;
            return None;
        }
        let e0 = self.e0_prefix;
        self.e0_prefix = false;
        let released = (byte & 0x80) != 0;
        let sc = byte & 0x7F;

        let mod_bit = match (e0, sc) {
            (false, 0x2A) => MOD_LSHIFT,
            (false, 0x36) => MOD_RSHIFT,
            (false, 0x1D) => MOD_LCTRL,
            (true, 0x1D) => MOD_RCTRL,
            (false, 0x38) => MOD_LALT,
            (true, 0x38) => MOD_RALT,
            (true, 0x5B) => MOD_LSUPER,
            (true, 0x5C) => MOD_RSUPER,
            _ => 0,
        };
        if mod_bit != 0 {
            if released {
                self.modifiers &= !mod_bit;
            } else {
                self.modifiers |= mod_bit;
            }
        }

        let shift = (self.modifiers & MOD_SHIFT) != 0;
        let (keycode, ascii) = Self::scancode_to_keycode_ascii(sc, e0, shift);
        let is_repeat = !released
            && mod_bit == 0
            && self.repeat_active != 0
            && self.repeat_scancode == sc
            && self.repeat_keycode == keycode;

        if released {
            if self.repeat_active != 0 && self.repeat_keycode == keycode {
                self.repeat_active = 0;
                self.repeat_ticks = 0;
            }
        } else if mod_bit == 0 {
            self.repeat_scancode = sc;
            self.repeat_keycode = keycode;
            self.repeat_ascii = ascii;
            self.repeat_active = 1;
            if !is_repeat {
                self.repeat_ticks = 0;
            }
        }

        let mut ev = InputEvent::EMPTY;
        ev.kind = if released {
            InputEventType::KeyRelease as u8
        } else if is_repeat {
            InputEventType::KeyRepeat as u8
        } else {
            InputEventType::KeyPress as u8
        };
        ev.modifiers = self.modifiers;
        ev.scancode = sc;
        ev.keycode = keycode;
        ev.ascii = ascii;
        ev.source = InputSourceKind::Ps2Aux as u8;
        Some(ev)
    }

    pub fn tick_repeat(&mut self, elapsed_ticks: u32) -> Option<InputEvent> {
        if self.repeat_active == 0 || elapsed_ticks == 0 {
            return None;
        }
        self.repeat_ticks = self.repeat_ticks.saturating_add(elapsed_ticks);
        if self.repeat_ticks < self.repeat_delay {
            return None;
        }
        let step = self.repeat_rate.max(1);
        self.repeat_ticks = self.repeat_delay.saturating_sub(step);
        let mut ev = InputEvent::EMPTY;
        ev.kind = InputEventType::KeyRepeat as u8;
        ev.modifiers = self.modifiers;
        ev.scancode = self.repeat_scancode;
        ev.keycode = self.repeat_keycode;
        ev.ascii = self.repeat_ascii;
        ev.source = InputSourceKind::Ps2Aux as u8;
        Some(ev)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UnifiedInputPacket {
    pub dx: i16,
    pub dy: i16,
    pub scroll_v: i16,
    pub scroll_h: i16,
    pub buttons: u8,
    pub fingers: u8,
    pub source: u8,
    pub _pad: u8,
}

#[repr(C)]
pub struct HybridInputCoalescer {
    pub acc_dx: i32,
    pub acc_dy: i32,
    pub acc_scroll_v: i32,
    pub acc_scroll_h: i32,
    pub buttons: u8,
    pub fingers: u8,
    pub last_source: u8,
    pub pending_events: u32,
    pub prev_touch_x: i32,
    pub prev_touch_y: i32,
    pub touch_active: bool,
    pub tap_ticks: u32,
    pub tap_moved: bool,
    pub subpixel_rem_x: i32,
    pub subpixel_rem_y: i32,
    pub touch_rem_x: i32,
    pub touch_rem_y: i32,
    pub last_tsc: u64,
    pub pending_dt_cycles: u64,
    pub tap_release_pending: bool,
    pub pointer_x_q8: i32,
    pub pointer_y_q8: i32,
    pub screen_w: i32,
    pub screen_h: i32,
}

impl HybridInputCoalescer {
    pub const fn new() -> Self {
        Self {
            acc_dx: 0,
            acc_dy: 0,
            acc_scroll_v: 0,
            acc_scroll_h: 0,
            buttons: 0,
            fingers: 0,
            last_source: 0,
            pending_events: 0,
            prev_touch_x: 0,
            prev_touch_y: 0,
            touch_active: false,
            tap_ticks: 0,
            tap_moved: false,
            subpixel_rem_x: 0,
            subpixel_rem_y: 0,
            touch_rem_x: 0,
            touch_rem_y: 0,
            last_tsc: 0,
            pending_dt_cycles: 0,
            tap_release_pending: false,
            pointer_x_q8: 640 * 256,
            pointer_y_q8: 400 * 256,
            screen_w: 1280,
            screen_h: 800,
        }
    }

    #[inline]
    pub fn set_screen_bounds(&mut self, width: i32, height: i32) {
        let w = width.max(64);
        let h = height.max(64);
        self.screen_w = w;
        self.screen_h = h;
        let max_x = (w - 1) * 256;
        let max_y = (h - 1) * 256;
        self.pointer_x_q8 = self.pointer_x_q8.clamp(0, max_x);
        self.pointer_y_q8 = self.pointer_y_q8.clamp(0, max_y);
    }

    #[inline]
    pub fn to_pointer_event(&mut self, pkt: &UnifiedInputPacket) -> PointerEvent {
        let dx_q8 = (pkt.dx as i32).saturating_mul(256);
        let dy_q8 = (pkt.dy as i32).saturating_mul(256);
        let max_x = (self.screen_w - 1).max(0).saturating_mul(256);
        let max_y = (self.screen_h - 1).max(0).saturating_mul(256);
        self.pointer_x_q8 = self.pointer_x_q8.saturating_add(dx_q8).clamp(0, max_x);
        self.pointer_y_q8 = self.pointer_y_q8.saturating_add(dy_q8).clamp(0, max_y);
        PointerEvent {
            x_q8: self.pointer_x_q8,
            y_q8: self.pointer_y_q8,
            dx_q8,
            dy_q8,
            scroll_v: pkt.scroll_v,
            scroll_h: pkt.scroll_h,
            buttons: pkt.buttons,
            fingers: pkt.fingers,
            source: pkt.source,
            _pad: 0,
        }
    }

    #[inline]
    pub fn set_timestamp_tsc(&mut self, tsc: u64) {
        self.pending_dt_cycles = if self.last_tsc != 0 && tsc > self.last_tsc {
            tsc - self.last_tsc
        } else {
            0
        };
        self.last_tsc = tsc;
    }

    /// Velocity-based smooth S-curve pointer acceleration (Q8.8 fixed-point, GPR-only).
    /// Blends `rdtsc` cycle delta with report magnitude:
    /// 0.85x micro-precision -> 1.00x normal -> smooth ease to 1.85x fast flick.
    #[inline]
    pub fn accelerate_q8_velocity(raw_delta: i32, dt_cycles: u64, rem: &mut i32) -> i32 {
        if raw_delta == 0 {
            return 0;
        }
        // Reset accumulated subpixel fraction when direction reverses to avoid snap-back
        if (raw_delta > 0 && *rem < 0) || (raw_delta < 0 && *rem > 0) {
            *rem = 0;
        }
        let abs_d = raw_delta.abs().min(64);
        let eff_speed: i32 = if dt_cycles == 0 {
            abs_d
        } else {
            let clamped_dt = dt_cycles.clamp(250_000, 100_000_000);
            let vel_units = ((abs_d as u64).saturating_mul(8_000_000) / clamped_dt).min(64) as i32;
            ((abs_d * 2) + vel_units) / 3
        };
        let gain_q8: i32 = if eff_speed <= 0 {
            218 // 0.85x micro-precision
        } else if eff_speed == 1 {
            237 // 0.93x
        } else if eff_speed == 2 {
            256 // 1.00x normal
        } else if eff_speed <= 12 {
            // Gentle ease-in: 1.00x -> 1.31x
            256 + (eff_speed - 2) * 8
        } else if eff_speed <= 24 {
            // Smooth mid-range acceleration: 1.31x -> 1.73x
            336 + (eff_speed - 12) * 9
        } else {
            // Ease-out cap at 1.85x (474)
            (444 + (eff_speed - 24) * 3).min(474)
        };
        let clamped_raw = raw_delta.clamp(-127, 127);
        let scaled = (clamped_raw * gain_q8) + *rem;
        let whole = scaled / 256;
        *rem = scaled - (whole * 256);
        whole
    }

    pub fn push_relative(&mut self, dx: i16, dy: i16, buttons: u8, src: InputSourceKind) {
        let dt = self.pending_dt_cycles;
        let ax = Self::accelerate_q8_velocity(dx as i32, dt, &mut self.subpixel_rem_x);
        let ay = Self::accelerate_q8_velocity(dy as i32, dt, &mut self.subpixel_rem_y);
        self.acc_dx = self.acc_dx.saturating_add(ax);
        self.acc_dy = self.acc_dy.saturating_add(ay);
        self.buttons = buttons;
        self.last_source = src as u8;
        self.pending_events = self.pending_events.saturating_add(1);
    }

    pub fn push_relative_wheel(
        &mut self,
        dx: i16,
        dy: i16,
        wheel: i8,
        buttons: u8,
        src: InputSourceKind,
    ) {
        let dt = self.pending_dt_cycles;
        let ax = Self::accelerate_q8_velocity(dx as i32, dt, &mut self.subpixel_rem_x);
        let ay = Self::accelerate_q8_velocity(dy as i32, dt, &mut self.subpixel_rem_y);
        self.acc_dx = self.acc_dx.saturating_add(ax);
        self.acc_dy = self.acc_dy.saturating_add(ay);
        if wheel != 0 {
            self.acc_scroll_v = self.acc_scroll_v.saturating_add(wheel as i32);
        }
        self.buttons = buttons;
        self.last_source = src as u8;
        self.pending_events = self.pending_events.saturating_add(1);
    }

    /// Maps absolute pointer coordinates (e.g., USB HID Tablet `0..=32767`) 1:1
    /// onto `screen_w x screen_h` in Q8.8 fixed-point with zero floating-point ops.
    pub fn push_absolute(
        &mut self,
        raw_x: u16,
        raw_y: u16,
        abs_max_x: u16,
        abs_max_y: u16,
        buttons: u8,
        src: InputSourceKind,
    ) -> PointerEvent {
        let max_src_x = abs_max_x.max(1) as u64;
        let max_src_y = abs_max_y.max(1) as u64;
        let target_x = (self.screen_w.max(1) - 1) as u64;
        let target_y = (self.screen_h.max(1) - 1) as u64;
        let rx = (raw_x as u64).min(max_src_x);
        let ry = (raw_y as u64).min(max_src_y);
        let nx_q8 = ((rx * target_x * 256) / max_src_x).min(target_x * 256) as i32;
        let ny_q8 = ((ry * target_y * 256) / max_src_y).min(target_y * 256) as i32;
        let dx_q8 = nx_q8.saturating_sub(self.pointer_x_q8);
        let dy_q8 = ny_q8.saturating_sub(self.pointer_y_q8);
        self.pointer_x_q8 = nx_q8;
        self.pointer_y_q8 = ny_q8;
        self.buttons = buttons;
        self.last_source = src as u8;
        PointerEvent {
            x_q8: nx_q8,
            y_q8: ny_q8,
            dx_q8,
            dy_q8,
            scroll_v: 0,
            scroll_h: 0,
            buttons,
            fingers: 0,
            source: src as u8,
            _pad: 0,
        }
    }

    pub fn push_i2c_hid_frame(&mut self, report: &[u8]) {
        let Some(&flags) = report.get(2) else { return };
        let tip = (flags & 0x01) != 0;
        let contacts = (*report.get(11).unwrap_or(&if tip { 1 } else { 0 })) & 0x0F;
        let btn_byte = *report.get(12).unwrap_or(&0) & 0x07;

        let (Some(&x0), Some(&x1), Some(&y0), Some(&y1)) =
            (report.get(4), report.get(5), report.get(6), report.get(7))
        else {
            return;
        };
        let raw_x = u16::from_le_bytes([x0, x1]) as i32;
        let raw_y = u16::from_le_bytes([y0, y1]) as i32;

        let was_two_finger = self.fingers >= 2;
        self.last_source = InputSourceKind::I2cHidPtp as u8;
        self.fingers = contacts;

        if tip && contacts > 0 {
            if !self.touch_active {
                self.touch_active = true;
                self.prev_touch_x = raw_x;
                self.prev_touch_y = raw_y;
                self.tap_ticks = 0;
                self.tap_moved = false;
                self.touch_rem_x = 0;
                self.touch_rem_y = 0;
            } else {
                let raw_dx = raw_x - self.prev_touch_x;
                let raw_dy = raw_y - self.prev_touch_y;
                if (raw_dx > 0 && self.touch_rem_x < 0) || (raw_dx < 0 && self.touch_rem_x > 0) {
                    self.touch_rem_x = 0;
                }
                if (raw_dy > 0 && self.touch_rem_y < 0) || (raw_dy < 0 && self.touch_rem_y > 0) {
                    self.touch_rem_y = 0;
                }
                let total_x = raw_dx + self.touch_rem_x;
                let total_y = raw_dy + self.touch_rem_y;
                let step_x = total_x / 4;
                let step_y = total_y / 4;
                self.touch_rem_x = total_x - step_x * 4;
                self.touch_rem_y = total_y - step_y * 4;
                self.prev_touch_x = raw_x;
                self.prev_touch_y = raw_y;
                self.tap_ticks = self.tap_ticks.saturating_add(1);
                if step_x.abs() > 1 || step_y.abs() > 1 {
                    self.tap_moved = true;
                }
                if contacts >= 2 {
                    self.acc_scroll_v = self.acc_scroll_v.saturating_add(step_y >> 1);
                    self.acc_scroll_h = self.acc_scroll_h.saturating_add(step_x >> 1);
                } else {
                    let dt = self.pending_dt_cycles;
                    let ax = Self::accelerate_q8_velocity(step_x, dt, &mut self.subpixel_rem_x);
                    let ay = Self::accelerate_q8_velocity(step_y, dt, &mut self.subpixel_rem_y);
                    self.acc_dx = self.acc_dx.saturating_add(ax);
                    self.acc_dy = self.acc_dy.saturating_add(ay);
                }
            }
            self.buttons = btn_byte;
            self.pending_events = self.pending_events.saturating_add(1);
        } else if self.touch_active {
            if !self.tap_moved && self.tap_ticks <= 18 {
                self.buttons = btn_byte | if was_two_finger { 0x02 } else { 0x01 };
                self.tap_release_pending = true;
            } else {
                self.buttons = btn_byte;
                self.tap_release_pending = false;
            }
            self.touch_active = false;
            self.fingers = 0;
            self.subpixel_rem_x = 0;
            self.subpixel_rem_y = 0;
            self.touch_rem_x = 0;
            self.touch_rem_y = 0;
            self.pending_events = self.pending_events.saturating_add(1);
        } else if self.tap_release_pending {
            self.buttons = btn_byte;
            self.tap_release_pending = false;
            self.pending_events = self.pending_events.saturating_add(1);
        }
    }

    pub fn flush(&mut self) -> Option<UnifiedInputPacket> {
        if self.pending_events == 0 {
            if self.tap_release_pending {
                self.buttons = 0;
                self.tap_release_pending = false;
            } else {
                return None;
            }
        }
        let clamp16 = |v: i32| -> i16 {
            if v > i16::MAX as i32 {
                i16::MAX
            } else if v < i16::MIN as i32 {
                i16::MIN
            } else {
                v as i16
            }
        };
        let pkt = UnifiedInputPacket {
            dx: clamp16(self.acc_dx),
            dy: clamp16(self.acc_dy),
            scroll_v: clamp16(self.acc_scroll_v),
            scroll_h: clamp16(self.acc_scroll_h),
            buttons: self.buttons,
            fingers: self.fingers,
            source: self.last_source,
            _pad: 0,
        };
        self.acc_dx = 0;
        self.acc_dy = 0;
        self.acc_scroll_v = 0;
        self.acc_scroll_h = 0;
        self.pending_events = 0;
        Some(pkt)
    }
}

static mut COALESCER: HybridInputCoalescer = HybridInputCoalescer::new();
static mut KEYBOARD: KeyboardState = KeyboardState::new();
pub static INPUT_EVENT_RING: InputEventRing64 = InputEventRing64::new();

#[no_mangle]
pub extern "C" fn hybrid_input_set_tsc(tsc: u64) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    c.set_timestamp_tsc(tsc);
}

#[no_mangle]
pub extern "C" fn hybrid_input_set_bounds(width: i32, height: i32) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    c.set_screen_bounds(width, height);
}

#[no_mangle]
pub extern "C" fn hybrid_input_push_ps2(dx: i16, dy: i16, buttons: u8) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    c.push_relative(dx, dy, buttons, InputSourceKind::Ps2Aux);
}

#[no_mangle]
pub extern "C" fn hybrid_input_push_ps2_wheel(dx: i16, dy: i16, wheel: i8, buttons: u8) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    c.push_relative_wheel(dx, dy, wheel, buttons, InputSourceKind::Ps2Aux);
}

#[no_mangle]
pub extern "C" fn hybrid_input_push_usb_hid(dx: i16, dy: i16, buttons: u8) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    c.push_relative(dx, dy, buttons, InputSourceKind::UsbXhciHid);
}

#[no_mangle]
pub extern "C" fn hybrid_input_push_usb_abs(
    raw_x: u16,
    raw_y: u16,
    abs_max_x: u16,
    abs_max_y: u16,
    buttons: u8,
) -> i32 {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    let pe = c.push_absolute(
        raw_x,
        raw_y,
        abs_max_x,
        abs_max_y,
        buttons,
        InputSourceKind::UsbXhciHid,
    );
    let kb = unsafe { &*core::ptr::addr_of!(KEYBOARD) };
    let mut ev = InputEvent::EMPTY;
    ev.kind = InputEventType::Pointer as u8;
    ev.modifiers = kb.modifiers;
    ev.buttons = pe.buttons;
    ev.fingers = pe.fingers;
    ev.source = pe.source;
    ev.x_q8 = pe.x_q8;
    ev.y_q8 = pe.y_q8;
    ev.dx_q8 = pe.dx_q8;
    ev.dy_q8 = pe.dy_q8;
    if INPUT_EVENT_RING.push(ev) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn hybrid_input_push_i2c_hid(report_ptr: *const u8, len: usize) {
    if report_ptr.is_null() || len < 13 || len > 64 {
        return;
    }
    let slice = unsafe { core::slice::from_raw_parts(report_ptr, len) };
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    c.push_i2c_hid_frame(slice);
}

#[no_mangle]
pub extern "C" fn hybrid_input_push_scancode(scancode: u8) -> i32 {
    let kb = unsafe { &mut *core::ptr::addr_of_mut!(KEYBOARD) };
    if let Some(ev) = kb.process_scancode(scancode) {
        if INPUT_EVENT_RING.push(ev) {
            return 0;
        }
        return -1;
    }
    1
}

#[no_mangle]
pub extern "C" fn hybrid_input_tick_repeat(elapsed_ticks: u32) -> i32 {
    let kb = unsafe { &mut *core::ptr::addr_of_mut!(KEYBOARD) };
    if let Some(ev) = kb.tick_repeat(elapsed_ticks) {
        if INPUT_EVENT_RING.push(ev) {
            return 0;
        }
        return -1;
    }
    1
}

#[no_mangle]
pub extern "C" fn hybrid_input_poll_event(out_ev: *mut InputEvent) -> i32 {
    if out_ev.is_null() {
        return -1;
    }
    if let Some(ev) = INPUT_EVENT_RING.pop() {
        unsafe { core::ptr::write_unaligned(out_ev, ev) };
        0
    } else {
        1
    }
}

#[no_mangle]
pub extern "C" fn hybrid_input_flush(out_pkt: *mut UnifiedInputPacket) -> i32 {
    if out_pkt.is_null() {
        return -1;
    }
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    if let Some(pkt) = c.flush() {
        let pe = c.to_pointer_event(&pkt);
        let kb = unsafe { &*core::ptr::addr_of!(KEYBOARD) };
        let mut ev = InputEvent::EMPTY;
        ev.kind = InputEventType::Pointer as u8;
        ev.modifiers = kb.modifiers;
        ev.buttons = pe.buttons;
        ev.fingers = pe.fingers;
        ev.source = pe.source;
        ev.scroll_v = pe.scroll_v;
        ev.scroll_h = pe.scroll_h;
        ev.x_q8 = pe.x_q8;
        ev.y_q8 = pe.y_q8;
        ev.dx_q8 = pe.dx_q8;
        ev.dy_q8 = pe.dy_q8;
        let _ = INPUT_EVENT_RING.push(ev);
        unsafe { core::ptr::write_unaligned(out_pkt, pkt) };
        0
    } else {
        1
    }
}
