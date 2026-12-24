//! Lock-Free Shared Input Event Ring (`AsutraInputRing`)
//!
//! Shared zero-copy page mapped between `abanto-kernel.akb` (producer: xHCI USB 3.0 HID driver)
//! and Ring-3 consumers (`asutra-gui.aui` and `abanto-os.aos`).

use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

pub const ASUTRA_INPUT_RING_CAPACITY: usize = 128;
const INPUT_RING_MASK: u32 = (ASUTRA_INPUT_RING_CAPACITY as u32) - 1;
/// Flag stored in `AsutraInputEvent._pad` indicating `dx`/`dy` hold absolute screen coordinates.
pub const INPUT_FLAG_ABSOLUTE: u32 = 0x4142_5301;

#[repr(u16)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum InputEventKind {
    None = 0,
    KeyPress = 1,
    KeyRelease = 2,
    MouseMove = 3,
    MouseButton = 4,
    MouseScroll = 5,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct AsutraInputEvent {
    pub seq: u64,
    pub kind: u16,
    /// USB HID Usage ID (Boot Keyboard page 0x07) or button mask.
    pub hid_usage: u16,
    /// Translated ASCII byte (0 if non-printable key).
    pub ascii: u8,
    /// Modifier bitmask: bit0=LCtrl, bit1=LShift, bit2=LAlt, bit3=LMeta.
    pub modifiers: u8,
    /// Mouse button bitmask: bit0=Left, bit1=Right, bit2=Middle.
    pub buttons: u8,
    /// Mouse scroll wheel delta.
    pub wheel: i8,
    /// Relative mouse delta X / absolute clamped X.
    pub dx: i16,
    /// Relative mouse delta Y / absolute clamped Y.
    pub dy: i16,
    pub _pad: u32,
}

impl AsutraInputEvent {
    pub const EMPTY: Self = Self {
        seq: 0,
        kind: InputEventKind::None as u16,
        hid_usage: 0,
        ascii: 0,
        modifiers: 0,
        buttons: 0,
        wheel: 0,
        dx: 0,
        dy: 0,
        _pad: 0,
    };
}

#[repr(C, align(64))]
pub struct InputCursorSlot {
    pub value: AtomicU32,
    _pad: [u8; 60],
}

impl InputCursorSlot {
    pub const fn new(initial: u32) -> Self {
        Self {
            value: AtomicU32::new(initial),
            _pad: [0u8; 60],
        }
    }
}

/// Zero-copy shared 4KiB input ring buffer + live pointer state.
#[repr(C, align(4096))]
pub struct AsutraInputRing {
    pub magic: u64,
    pub capacity: u32,
    pub screen_width: u32,
    pub screen_height: u32,
    pub buttons: AtomicU32,
    pub cursor_x: AtomicI32,
    pub cursor_y: AtomicI32,
    pub event_seq: AtomicU64,
    pub xhci_ports_active: AtomicU32,
    pub _hdr_pad: [u8; 20],
    /// Producer index (`abanto-kernel` xHCI driver).
    pub tail: InputCursorSlot,
    /// Consumer index (`asutra-gui` / `abanto-os`).
    pub head: InputCursorSlot,
    pub slots: [AsutraInputEvent; ASUTRA_INPUT_RING_CAPACITY],
}

impl AsutraInputRing {
    pub const INPUT_MAGIC: u64 = 0x474E_5249_5453_5541; // "AUSATRNG"-variant "AUSTIRNG"

    pub fn init_in_place(&mut self, width: u32, height: u32) {
        self.magic = Self::INPUT_MAGIC;
        self.capacity = ASUTRA_INPUT_RING_CAPACITY as u32;
        self.screen_width = width.max(1);
        self.screen_height = height.max(1);
        self.buttons = AtomicU32::new(0);
        self.cursor_x = AtomicI32::new((width / 2) as i32);
        self.cursor_y = AtomicI32::new((height / 2) as i32);
        self.event_seq = AtomicU64::new(1);
        self.xhci_ports_active = AtomicU32::new(0);
        self._hdr_pad = [0u8; 20];
        self.tail = InputCursorSlot::new(0);
        self.head = InputCursorSlot::new(0);
        let mut i = 0;
        while i < ASUTRA_INPUT_RING_CAPACITY {
            self.slots[i] = AsutraInputEvent::EMPTY;
            i += 1;
        }
    }

    /// Producer push (called by `abanto-kernel` or registered `.adm` input drivers).
    pub fn push_event(&self, mut ev: AsutraInputEvent) -> Result<(), ()> {
        let tail = self.tail.value.load(Ordering::Relaxed);
        let head = self.head.value.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= ASUTRA_INPUT_RING_CAPACITY as u32 {
            // Drop oldest by advancing head? No, strict SPSC drops new event on overflow.
            return Err(());
        }
        ev.seq = self.event_seq.fetch_add(1, Ordering::Relaxed);

        if ev.kind == InputEventKind::MouseMove as u16 || ev.kind == InputEventKind::MouseButton as u16 {
            let max_x = (self.screen_width as i32).saturating_sub(1);
            let max_y = (self.screen_height as i32).saturating_sub(1);
            let (nx, ny) = if ev._pad == INPUT_FLAG_ABSOLUTE {
                ((ev.dx as i32).clamp(0, max_x), (ev.dy as i32).clamp(0, max_y))
            } else {
                (
                    (self.cursor_x.load(Ordering::Relaxed) + ev.dx as i32).clamp(0, max_x),
                    (self.cursor_y.load(Ordering::Relaxed) + ev.dy as i32).clamp(0, max_y),
                )
            };
            self.cursor_x.store(nx, Ordering::Release);
            self.cursor_y.store(ny, Ordering::Release);
            self.buttons.store(ev.buttons as u32, Ordering::Release);
        }

        let idx = (tail & INPUT_RING_MASK) as usize;
        unsafe {
            let slot_ptr = self.slots.as_ptr().add(idx) as *mut AsutraInputEvent;
            core::ptr::write_volatile(slot_ptr, ev);
        }
        self.tail.value.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Consumer pop (called by `asutra-gui.aui` or `abanto-os.aos` in Ring-3).
    pub fn try_pop(&self) -> Option<AsutraInputEvent> {
        let head = self.head.value.load(Ordering::Relaxed);
        let tail = self.tail.value.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = (head & INPUT_RING_MASK) as usize;
        let ev = unsafe {
            let slot_ptr = self.slots.as_ptr().add(idx);
            core::ptr::read_volatile(slot_ptr)
        };
        self.head.value.store(head.wrapping_add(1), Ordering::Release);
        Some(ev)
    }

    /// Non-destructive consumer read using a caller-owned cursor.
    /// Avoids racing another consumer (`abanto-os.aos`) that advances `head`.
    pub fn try_peek_at(&self, local_cursor: &mut u32) -> Option<AsutraInputEvent> {
        let tail = self.tail.value.load(Ordering::Acquire);
        let pending = tail.wrapping_sub(*local_cursor);
        if pending == 0 {
            return None;
        }
        // If caller fell behind more than the ring capacity, skip to oldest intact slot.
        if pending > ASUTRA_INPUT_RING_CAPACITY as u32 {
            *local_cursor = tail.wrapping_sub(ASUTRA_INPUT_RING_CAPACITY as u32);
        }
        let idx = (*local_cursor & INPUT_RING_MASK) as usize;
        let ev = unsafe {
            let slot_ptr = self.slots.as_ptr().add(idx);
            core::ptr::read_volatile(slot_ptr)
        };
        *local_cursor = local_cursor.wrapping_add(1);
        Some(ev)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_input_ring_index_in_bounds() {
        let tail: u32 = kani::any();
        let head: u32 = kani::any();
        kani::assume(tail.wrapping_sub(head) < ASUTRA_INPUT_RING_CAPACITY as u32);
        let idx = (tail & INPUT_RING_MASK) as usize;
        assert!(idx < ASUTRA_INPUT_RING_CAPACITY);
    }
}
