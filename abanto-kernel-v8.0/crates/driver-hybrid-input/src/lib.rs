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
        }
    }

    /// Natural Windows/Linux pointer acceleration curve (Q8.8 fixed-point)
    #[inline]
    fn accelerate_q8(raw_delta: i32, rem: &mut i32) -> i32 {
        let abs_d = raw_delta.abs();
        let gain_q8: i32 = if abs_d <= 2 {
            256 // 1.0x (pixel-accurate micro-movement)
        } else if abs_d <= 8 {
            346 // 1.35x (smooth natural glide)
        } else {
            512 // 2.0x (capped fast swipe)
        };
        let scaled = (raw_delta * gain_q8) + *rem;
        let whole = scaled >> 8;
        *rem = scaled - (whole << 8);
        whole
    }

    pub fn push_relative(&mut self, dx: i16, dy: i16, buttons: u8, src: InputSourceKind) {
        let ax = Self::accelerate_q8(dx as i32, &mut self.subpixel_rem_x);
        let ay = Self::accelerate_q8(dy as i32, &mut self.subpixel_rem_y);
        self.acc_dx = self.acc_dx.saturating_add(ax);
        self.acc_dy = self.acc_dy.saturating_add(ay);
        self.buttons = buttons;
        self.last_source = src as u8;
        self.pending_events = self.pending_events.saturating_add(1);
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
            } else {
                let step_x = (raw_x - self.prev_touch_x) >> 2;
                let step_y = (raw_y - self.prev_touch_y) >> 2;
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
                    let ax = Self::accelerate_q8(step_x, &mut self.subpixel_rem_x);
                    let ay = Self::accelerate_q8(step_y, &mut self.subpixel_rem_y);
                    self.acc_dx = self.acc_dx.saturating_add(ax);
                    self.acc_dy = self.acc_dy.saturating_add(ay);
                }
            }
            self.buttons = btn_byte;
            self.pending_events = self.pending_events.saturating_add(1);
        } else if self.touch_active {
            if !self.tap_moved && self.tap_ticks <= 18 {
                self.buttons = btn_byte | if was_two_finger { 0x02 } else { 0x01 };
            } else {
                self.buttons = btn_byte;
            }
            self.touch_active = false;
            self.fingers = 0;
            self.subpixel_rem_x = 0;
            self.subpixel_rem_y = 0;
            self.pending_events = self.pending_events.saturating_add(1);
        }
    }

    pub fn flush(&mut self) -> Option<UnifiedInputPacket> {
        if self.pending_events == 0 {
            return None;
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

#[no_mangle]
pub extern "C" fn hybrid_input_push_ps2(dx: i16, dy: i16, buttons: u8) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    c.push_relative(dx, dy, buttons, InputSourceKind::Ps2Aux);
}

#[no_mangle]
pub extern "C" fn hybrid_input_push_usb_hid(dx: i16, dy: i16, buttons: u8) {
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    c.push_relative(dx, dy, buttons, InputSourceKind::UsbXhciHid);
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
pub extern "C" fn hybrid_input_flush(out_pkt: *mut UnifiedInputPacket) -> i32 {
    if out_pkt.is_null() {
        return -1;
    }
    let c = unsafe { &mut *core::ptr::addr_of_mut!(COALESCER) };
    if let Some(pkt) = c.flush() {
        unsafe { core::ptr::write_unaligned(out_pkt, pkt) };
        0
    } else {
        1
    }
}
