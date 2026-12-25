//! Lock-Free SPSC GPU Command Ring (`AsutraCommandRing` & `AsutraGpuCommand`)
//!
//! Shared zero-copy memory page mapped between `asutra-gui.aui` (producer, Ring-3)
//! and `abanto-kernel.akb` GPU backend (consumer, Ring-0).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const ASUTRA_RING_CAPACITY: usize = 256;
const ASUTRA_RING_MASK: u32 = (ASUTRA_RING_CAPACITY as u32) - 1;

/// Magic header for Asutra Shader Bytecode (`"ASBC"`).
pub const ASUTRA_SHADER_MAGIC: u32 = 0x4342_5341;

/// Maximum inline shader bytecode payload per command packet (in bytes).
pub const ASUTRA_SHADER_INLINE_BYTES: usize = 92;

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AsutraOpcode {
    Nop = 0,
    ClearScanout = 1,
    /// Rounded SDF + Glass Alpha + Gradient Panel evaluated via ASBC shader bytecode.
    DrawSpatialPanel = 2,
    DrawComputeQuad = 3,
    UploadShaderProgram = 4,
    /// Hardware-composited cursor sprite at `(x, y)` with button highlight (`primary_color`).
    DrawCursor = 5,
    PresentFlip = 6,
    FenceSignal = 7,
    /// Renders an ASCII glyph run from `payload[..payload_len]` at `(x, y)` with `primary_color` and `flags` scale.
    DrawText = 8,
}

/// Compact 128-byte cache-aligned GPU command descriptor.
#[repr(C, align(64))]
#[derive(Copy, Clone)]
pub struct AsutraGpuCommand {
    pub opcode: u32,
    pub flags: u32,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub primary_color: u32,
    pub secondary_color: u32,
    pub shader_slot: u32,
    pub payload_len: u32,
    pub corner_radius: u16,
    pub alpha: u8,
    pub glow_intensity: u8,
    pub fence_value: u64,
    pub payload: [u8; ASUTRA_SHADER_INLINE_BYTES],
}

impl AsutraGpuCommand {
    pub const ZERO: Self = Self {
        opcode: AsutraOpcode::Nop as u32,
        flags: 0,
        x: 0,
        y: 0,
        width: 0,
        height: 0,
        primary_color: 0,
        secondary_color: 0,
        shader_slot: 0,
        payload_len: 0,
        corner_radius: 0,
        alpha: 255,
        glow_intensity: 0,
        fence_value: 0,
        payload: [0u8; ASUTRA_SHADER_INLINE_BYTES],
    };

    #[inline]
    pub const fn clear_scanout(argb_color: u32) -> Self {
        let mut cmd = Self::ZERO;
        cmd.opcode = AsutraOpcode::ClearScanout as u32;
        cmd.primary_color = argb_color;
        cmd
    }

    #[inline]
    pub const fn draw_spatial_panel(
        x: i32,
        y: i32,
        width: u32,
        height: u32,
        primary_color: u32,
        accent_color: u32,
        shader_slot: u32,
        corner_radius: u16,
        alpha: u8,
    ) -> Self {
        let mut cmd = Self::ZERO;
        cmd.opcode = AsutraOpcode::DrawSpatialPanel as u32;
        cmd.x = x;
        cmd.y = y;
        cmd.width = width;
        cmd.height = height;
        cmd.primary_color = primary_color;
        cmd.secondary_color = accent_color;
        cmd.shader_slot = shader_slot;
        cmd.corner_radius = corner_radius;
        cmd.alpha = alpha;
        cmd
    }

    #[inline]
    pub const fn draw_cursor(x: i32, y: i32, fill_color: u32, border_color: u32) -> Self {
        Self::draw_cursor_shaped(x, y, fill_color, border_color, 0)
    }

    /// Cursor shape encoded in `flags`:
    /// 0=Arrow, 1=Hand, 2=IBeam, 3=ResizeDiag, 4=ResizeEW, 5=ResizeNS.
    #[inline]
    pub const fn draw_cursor_shaped(
        x: i32,
        y: i32,
        fill_color: u32,
        border_color: u32,
        shape: u32,
    ) -> Self {
        let mut cmd = Self::ZERO;
        cmd.opcode = AsutraOpcode::DrawCursor as u32;
        cmd.x = x;
        cmd.y = y;
        cmd.primary_color = fill_color;
        cmd.secondary_color = border_color;
        cmd.flags = shape;
        cmd
    }

    #[inline]
    pub const fn present_flip(fence_value: u64) -> Self {
        let mut cmd = Self::ZERO;
        cmd.opcode = AsutraOpcode::PresentFlip as u32;
        cmd.fence_value = fence_value;
        cmd
    }

    #[inline]
    pub fn draw_text(x: i32, y: i32, fg_argb: u32, scale: u32, text: &[u8]) -> Self {
        let mut cmd = Self::ZERO;
        cmd.opcode = AsutraOpcode::DrawText as u32;
        cmd.x = x;
        cmd.y = y;
        cmd.primary_color = fg_argb;
        cmd.flags = if scale == 0 { 1 } else { scale };
        let len = if text.len() > ASUTRA_SHADER_INLINE_BYTES {
            ASUTRA_SHADER_INLINE_BYTES
        } else {
            text.len()
        };
        cmd.payload_len = len as u32;
        let mut i = 0;
        while i < len {
            cmd.payload[i] = text[i];
            i += 1;
        }
        cmd
    }

    #[inline]
    pub fn upload_shader(shader_slot: u32, bytecode: &[u8]) -> Self {
        let mut cmd = Self::ZERO;
        cmd.opcode = AsutraOpcode::UploadShaderProgram as u32;
        cmd.shader_slot = shader_slot;
        let len = if bytecode.len() > ASUTRA_SHADER_INLINE_BYTES {
            ASUTRA_SHADER_INLINE_BYTES
        } else {
            bytecode.len()
        };
        cmd.payload_len = len as u32;
        let mut i = 0;
        while i < len {
            cmd.payload[i] = bytecode[i];
            i += 1;
        }
        cmd
    }
}

#[repr(C, align(64))]
pub struct RingCursor {
    pub value: AtomicU32,
    _pad: [u8; 60],
}

impl RingCursor {
    pub const fn new(initial: u32) -> Self {
        Self {
            value: AtomicU32::new(initial),
            _pad: [0u8; 60],
        }
    }
}

#[repr(C, align(4096))]
pub struct AsutraCommandRing {
    pub magic: u64,
    pub version: u32,
    pub capacity: u32,
    pub scanout_width: u32,
    pub scanout_height: u32,
    pub scanout_pitch: u32,
    pub scanout_bpp: u32,
    pub completed_fence: AtomicU64,
    pub dropped_packets: AtomicU64,
    _hdr_pad: [u8; 16],
    pub tail: RingCursor,
    pub head: RingCursor,
    pub slots: [AsutraGpuCommand; ASUTRA_RING_CAPACITY],
}

impl AsutraCommandRing {
    pub const RING_MAGIC: u64 = 0x474E_5241_5453_5541;

    pub fn init_in_place(&mut self, width: u32, height: u32, pitch: u32, bpp: u32) {
        self.magic = Self::RING_MAGIC;
        self.version = 2;
        self.capacity = ASUTRA_RING_CAPACITY as u32;
        self.scanout_width = width;
        self.scanout_height = height;
        self.scanout_pitch = pitch;
        self.scanout_bpp = bpp;
        self.completed_fence = AtomicU64::new(0);
        self.dropped_packets = AtomicU64::new(0);
        self._hdr_pad = [0u8; 16];
        self.tail = RingCursor::new(0);
        self.head = RingCursor::new(0);
        let mut i = 0;
        while i < ASUTRA_RING_CAPACITY {
            self.slots[i] = AsutraGpuCommand::ZERO;
            i += 1;
        }
    }

    pub fn try_push(&self, cmd: &AsutraGpuCommand) -> Result<(), ()> {
        let tail = self.tail.value.load(Ordering::Relaxed);
        let head = self.head.value.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= ASUTRA_RING_CAPACITY as u32 {
            self.dropped_packets.fetch_add(1, Ordering::Relaxed);
            return Err(());
        }
        let idx = (tail & ASUTRA_RING_MASK) as usize;
        unsafe {
            let slot_ptr = self.slots.as_ptr().add(idx) as *mut AsutraGpuCommand;
            core::ptr::write_volatile(slot_ptr, *cmd);
        }
        self.tail.value.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    pub fn try_pop(&self) -> Option<AsutraGpuCommand> {
        let head = self.head.value.load(Ordering::Relaxed);
        let tail = self.tail.value.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = (head & ASUTRA_RING_MASK) as usize;
        let cmd = unsafe {
            let slot_ptr = self.slots.as_ptr().add(idx);
            core::ptr::read_volatile(slot_ptr)
        };
        self.head.value.store(head.wrapping_add(1), Ordering::Release);
        Some(cmd)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_ring_index_always_in_bounds() {
        let tail: u32 = kani::any();
        let head: u32 = kani::any();
        kani::assume(tail.wrapping_sub(head) < ASUTRA_RING_CAPACITY as u32);
        let idx = (tail & ASUTRA_RING_MASK) as usize;
        assert!(idx < ASUTRA_RING_CAPACITY);
    }
}
