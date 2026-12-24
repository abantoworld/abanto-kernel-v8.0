//! Zero-Copy Lock-Free Network TX/RX DMA Ring (`AsutraNetRing`)
//!
//! Shared physically-backed pages mapped between `abanto-kernel.akb` (PCIe NIC driver:
//! Intel e1000e / Realtek RTL8169 / VirtIO-Net) and `abanto-os.aos` (Tier-3 Distributed Mesh).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const ASUTRA_NET_RING_CAPACITY: usize = 32;
const NET_RING_MASK: u32 = (ASUTRA_NET_RING_CAPACITY as u32) - 1;
pub const MAX_ETH_FRAME_BYTES: usize = 1536;

/// Custom EtherType for Abanto Distributed Kernel Mesh frames.
pub const ABANTO_MESH_ETHERTYPE: u16 = 0xAB80;

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum NicDriverKind {
    None = 0,
    IntelE1000e = 1,
    RealtekRtl8169 = 2,
    VirtioNet = 3,
}

#[repr(C, align(64))]
#[derive(Copy, Clone)]
pub struct AsutraNetPacket {
    pub len: u16,
    pub flags: u16,
    pub _pad: u32,
    pub frame: [u8; MAX_ETH_FRAME_BYTES],
}

impl AsutraNetPacket {
    pub const EMPTY: Self = Self {
        len: 0,
        flags: 0,
        _pad: 0,
        frame: [0u8; MAX_ETH_FRAME_BYTES],
    };
}

#[repr(C, align(64))]
pub struct NetCursorSlot {
    pub value: AtomicU32,
    _pad: [u8; 60],
}

impl NetCursorSlot {
    pub const fn new(initial: u32) -> Self {
        Self {
            value: AtomicU32::new(initial),
            _pad: [0u8; 60],
        }
    }
}

/// Zero-copy shared TX/RX Ethernet frame ring buffer.
#[repr(C, align(4096))]
pub struct AsutraNetRing {
    pub magic: u64,
    pub nic_kind: u32,
    pub capacity: u32,
    pub mac_addr: [u8; 6],
    pub _mac_pad: u16,
    pub link_up: AtomicU32,
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    pub tx_drops: AtomicU64,
    pub _hdr_pad: [u8; 8],
    /// TX Ring (`abanto-os` producer -> `abanto-kernel` NIC consumer).
    pub tx_tail: NetCursorSlot,
    pub tx_head: NetCursorSlot,
    /// RX Ring (`abanto-kernel` NIC producer -> `abanto-os` consumer).
    pub rx_tail: NetCursorSlot,
    pub rx_head: NetCursorSlot,
    pub tx_slots: [AsutraNetPacket; ASUTRA_NET_RING_CAPACITY],
    pub rx_slots: [AsutraNetPacket; ASUTRA_NET_RING_CAPACITY],
}

impl AsutraNetRing {
    pub const NET_MAGIC: u64 = 0x474E_524E_5453_5541;

    pub fn init_in_place(&mut self, nic_kind: NicDriverKind, mac: [u8; 6], link_up: bool) {
        self.magic = Self::NET_MAGIC;
        self.nic_kind = nic_kind as u32;
        self.capacity = ASUTRA_NET_RING_CAPACITY as u32;
        self.mac_addr = mac;
        self._mac_pad = 0;
        self.link_up = AtomicU32::new(if link_up { 1 } else { 0 });
        self.tx_packets = AtomicU64::new(0);
        self.rx_packets = AtomicU64::new(0);
        self.tx_drops = AtomicU64::new(0);
        self._hdr_pad = [0u8; 8];
        self.tx_tail = NetCursorSlot::new(0);
        self.tx_head = NetCursorSlot::new(0);
        self.rx_tail = NetCursorSlot::new(0);
        self.rx_head = NetCursorSlot::new(0);

        let mut i = 0;
        while i < ASUTRA_NET_RING_CAPACITY {
            self.tx_slots[i] = AsutraNetPacket::EMPTY;
            self.rx_slots[i] = AsutraNetPacket::EMPTY;
            i += 1;
        }
    }

    /// Ring-3 (`abanto-os.aos`) enqueues an Ethernet frame for hardware TX.
    pub fn try_push_tx(&self, frame_bytes: &[u8]) -> Result<(), ()> {
        if frame_bytes.is_empty() || frame_bytes.len() > MAX_ETH_FRAME_BYTES {
            return Err(());
        }
        let tail = self.tx_tail.value.load(Ordering::Relaxed);
        let head = self.tx_head.value.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= ASUTRA_NET_RING_CAPACITY as u32 {
            self.tx_drops.fetch_add(1, Ordering::Relaxed);
            return Err(());
        }
        let idx = (tail & NET_RING_MASK) as usize;
        unsafe {
            let slot = self.tx_slots.as_ptr().add(idx) as *mut AsutraNetPacket;
            (*slot).len = frame_bytes.len() as u16;
            (*slot).flags = 1;
            core::ptr::copy_nonoverlapping(
                frame_bytes.as_ptr(),
                (*slot).frame.as_mut_ptr(),
                frame_bytes.len(),
            );
        }
        self.tx_tail.value.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Ring-0 (`abanto-kernel.akb`) pops an Ethernet frame to transmit via NIC DMA.
    pub fn try_pop_tx(&self, dst: &mut [u8; MAX_ETH_FRAME_BYTES]) -> Option<usize> {
        let head = self.tx_head.value.load(Ordering::Relaxed);
        let tail = self.tx_tail.value.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = (head & NET_RING_MASK) as usize;
        let len = unsafe {
            let slot = self.tx_slots.as_ptr().add(idx);
            let pkt_len = ((*slot).len as usize).min(MAX_ETH_FRAME_BYTES);
            core::ptr::copy_nonoverlapping((*slot).frame.as_ptr(), dst.as_mut_ptr(), pkt_len);
            pkt_len
        };
        self.tx_head.value.store(head.wrapping_add(1), Ordering::Release);
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        Some(len)
    }

    /// Ring-0 (`abanto-kernel.akb`) pushes a received hardware Ethernet frame for `abanto-os`.
    pub fn try_push_rx(&self, frame_bytes: &[u8]) -> Result<(), ()> {
        if frame_bytes.is_empty() || frame_bytes.len() > MAX_ETH_FRAME_BYTES {
            return Err(());
        }
        let tail = self.rx_tail.value.load(Ordering::Relaxed);
        let head = self.rx_head.value.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= ASUTRA_NET_RING_CAPACITY as u32 {
            return Err(());
        }
        let idx = (tail & NET_RING_MASK) as usize;
        unsafe {
            let slot = self.rx_slots.as_ptr().add(idx) as *mut AsutraNetPacket;
            (*slot).len = frame_bytes.len() as u16;
            (*slot).flags = 1;
            core::ptr::copy_nonoverlapping(
                frame_bytes.as_ptr(),
                (*slot).frame.as_mut_ptr(),
                frame_bytes.len(),
            );
        }
        self.rx_tail.value.store(tail.wrapping_add(1), Ordering::Release);
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Ring-3 (`abanto-os.aos`) pops a received Ethernet frame.
    pub fn try_pop_rx(&self, dst: &mut [u8; MAX_ETH_FRAME_BYTES]) -> Option<usize> {
        let head = self.rx_head.value.load(Ordering::Relaxed);
        let tail = self.rx_tail.value.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = (head & NET_RING_MASK) as usize;
        let len = unsafe {
            let slot = self.rx_slots.as_ptr().add(idx);
            let pkt_len = ((*slot).len as usize).min(MAX_ETH_FRAME_BYTES);
            core::ptr::copy_nonoverlapping((*slot).frame.as_ptr(), dst.as_mut_ptr(), pkt_len);
            pkt_len
        };
        self.rx_head.value.store(head.wrapping_add(1), Ordering::Release);
        Some(len)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_net_ring_tx_rx_indices_bounded() {
        let tail: u32 = kani::any();
        let head: u32 = kani::any();
        kani::assume(tail.wrapping_sub(head) < ASUTRA_NET_RING_CAPACITY as u32);
        let idx = (tail & NET_RING_MASK) as usize;
        assert!(idx < ASUTRA_NET_RING_CAPACITY);
    }
}
