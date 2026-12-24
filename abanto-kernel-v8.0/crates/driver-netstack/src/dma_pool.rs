//! Zero-Copy 64-Byte-Aligned DMA Slab Pool & Link/Network Frame Helpers (`netstack.adm`)
//!
//! Strict `#![no_std]`, zero-heap static `.bss` allocator providing 128 x 2048-byte
//! 64-byte-aligned slabs wired directly to `AsutraNetRing` with adaptive NAPI-style
//! 64-packet batch burst RX/TX (`pump_rx_frames`).

use abanto_abi::net_ring::{AsutraNetRing, MAX_ETH_FRAME_BYTES};
use abanto_abi::syscall::sys_net_kick;

pub const ZERO_COPY_POOL_SLOTS: usize = 128;
pub const ZERO_COPY_SLOT_BYTES: usize = 2048;
pub const RX_BURST_BUDGET: usize = 64;
pub const TX_BURST_BUDGET: usize = 64;

pub const ETH_HDR_LEN: usize = 14;
pub const ETH_TYPE_ARP: u16 = 0x0806;
pub const ETH_TYPE_IPV4: u16 = 0x0800;
pub const ETH_TYPE_IPV6: u16 = 0x86DD;

pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;
pub const IP_PROTO_ICMPV6: u8 = 58;

pub const BROADCAST_MAC: [u8; 6] = [0xFF; 6];
pub const TSC_TICKS_PER_US_DEFAULT: u64 = 2400;

/// Generation-tagged handle into `ZeroCopyPacketPool`.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct SlabHandle {
    pub index: u16,
    pub gen: u16,
}

impl SlabHandle {
    pub const INVALID: Self = Self {
        index: u16::MAX,
        gen: 0,
    };

    #[inline]
    pub const fn is_valid(self) -> bool {
        (self.index as usize) < ZERO_COPY_POOL_SLOTS
    }
}

/// 64-byte-aligned static `.bss` DMA slab pool (`128 x 2048 = 256 KiB`, zero binary bloat).
#[repr(C, align(64))]
pub struct ZeroCopyPacketPool {
    buffers: [[u8; ZERO_COPY_SLOT_BYTES]; ZERO_COPY_POOL_SLOTS],
    lens: [u16; ZERO_COPY_POOL_SLOTS],
    gens: [u16; ZERO_COPY_POOL_SLOTS],
    in_use: [u8; ZERO_COPY_POOL_SLOTS],
    alloc_cursor: usize,
    pub alloc_ok: u64,
    pub alloc_fail: u64,
    pub tx_burst_total: u64,
    pub rx_burst_total: u64,
}

impl ZeroCopyPacketPool {
    pub const ZEROED: Self = Self {
        buffers: [[0u8; ZERO_COPY_SLOT_BYTES]; ZERO_COPY_POOL_SLOTS],
        lens: [0u16; ZERO_COPY_POOL_SLOTS],
        gens: [1u16; ZERO_COPY_POOL_SLOTS],
        in_use: [0u8; ZERO_COPY_POOL_SLOTS],
        alloc_cursor: 0,
        alloc_ok: 0,
        alloc_fail: 0,
        tx_burst_total: 0,
        rx_burst_total: 0,
    };

    pub fn alloc(&mut self) -> Option<SlabHandle> {
        let mut step = 0usize;
        while step < ZERO_COPY_POOL_SLOTS {
            let idx = (self.alloc_cursor + step) & (ZERO_COPY_POOL_SLOTS - 1);
            if self.in_use[idx] == 0 {
                self.in_use[idx] = 1;
                self.lens[idx] = 0;
                self.alloc_cursor = (idx + 1) & (ZERO_COPY_POOL_SLOTS - 1);
                self.alloc_ok = self.alloc_ok.wrapping_add(1);
                return Some(SlabHandle {
                    index: idx as u16,
                    gen: self.gens[idx],
                });
            }
            step += 1;
        }
        self.alloc_fail = self.alloc_fail.wrapping_add(1);
        None
    }

    pub fn free(&mut self, handle: SlabHandle) {
        let idx = handle.index as usize;
        if idx >= ZERO_COPY_POOL_SLOTS {
            return;
        }
        if self.in_use[idx] != 0 && self.gens[idx] == handle.gen {
            self.in_use[idx] = 0;
            self.lens[idx] = 0;
            let next_gen = self.gens[idx].wrapping_add(1);
            self.gens[idx] = if next_gen == 0 { 1 } else { next_gen };
        }
    }

    #[inline]
    pub fn set_len(&mut self, handle: SlabHandle, len: usize) -> bool {
        let idx = handle.index as usize;
        if idx >= ZERO_COPY_POOL_SLOTS
            || self.in_use[idx] == 0
            || self.gens[idx] != handle.gen
            || len > ZERO_COPY_SLOT_BYTES
        {
            return false;
        }
        self.lens[idx] = len as u16;
        true
    }

    #[inline]
    pub fn buf_mut(&mut self, handle: SlabHandle) -> Option<&mut [u8; ZERO_COPY_SLOT_BYTES]> {
        let idx = handle.index as usize;
        if idx >= ZERO_COPY_POOL_SLOTS || self.in_use[idx] == 0 || self.gens[idx] != handle.gen {
            return None;
        }
        Some(&mut self.buffers[idx])
    }

    #[inline]
    pub fn slice(&self, handle: SlabHandle) -> Option<&[u8]> {
        let idx = handle.index as usize;
        if idx >= ZERO_COPY_POOL_SLOTS || self.in_use[idx] == 0 || self.gens[idx] != handle.gen {
            return None;
        }
        let len = (self.lens[idx] as usize).min(ZERO_COPY_SLOT_BYTES);
        Some(&self.buffers[idx][..len])
    }

    #[inline]
    pub fn in_use_count(&self) -> usize {
        let mut n = 0usize;
        let mut i = 0usize;
        while i < ZERO_COPY_POOL_SLOTS {
            if self.in_use[i] != 0 {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Reads up to `RX_BURST_BUDGET` (64) frames from `AsutraNetRing` into DMA slabs.
    pub fn drain_rx_burst(
        &mut self,
        ring: &AsutraNetRing,
        out: &mut [SlabHandle; RX_BURST_BUDGET],
    ) -> usize {
        let mut count = 0usize;
        while count < RX_BURST_BUDGET {
            let Some(handle) = self.alloc() else {
                break;
            };
            let Some(buf) = self.buf_mut(handle) else {
                break;
            };
            // Pop directly into slab prefix (no intermediate stack frame copy).
            let frame_ptr = buf.as_mut_ptr() as *mut [u8; MAX_ETH_FRAME_BYTES];
            if frame_ptr.is_null() {
                self.free(handle);
                break;
            }
            let popped = unsafe { ring.try_pop_rx(&mut *frame_ptr) };
            match popped {
                Some(len) if len > 0 && len <= MAX_ETH_FRAME_BYTES => {
                    self.lens[handle.index as usize] = len as u16;
                    out[count] = handle;
                    count += 1;
                }
                _ => {
                    self.free(handle);
                    break;
                }
            }
        }
        if count > 0 {
            self.rx_burst_total = self.rx_burst_total.wrapping_add(count as u64);
        }
        count
    }

    /// Pushes up to `TX_BURST_BUDGET` (64) slabs directly to `AsutraNetRing` and releases them.
    pub fn flush_tx_burst(
        &mut self,
        ring: &AsutraNetRing,
        net_ring_cap: u64,
        handles: &[SlabHandle],
    ) -> usize {
        let mut sent = 0usize;
        let limit = handles.len().min(TX_BURST_BUDGET);
        let mut i = 0usize;
        while i < limit {
            let h = handles[i];
            if let Some(frame) = self.slice(h) {
                if !frame.is_empty() && frame.len() <= MAX_ETH_FRAME_BYTES {
                    if ring.try_push_tx(frame).is_ok() {
                        sent += 1;
                    }
                }
            }
            self.free(h);
            i += 1;
        }
        if sent > 0 {
            self.tx_burst_total = self.tx_burst_total.wrapping_add(sent as u64);
            if net_ring_cap != 0 {
                let _ = sys_net_kick(net_ring_cap);
            }
        }
        sent
    }
}

/// Static `.bss` zero-copy slab pool instance.
pub static mut PACKET_POOL: ZeroCopyPacketPool = ZeroCopyPacketPool::ZEROED;

/// Returns a validated reference to the mapped `AsutraNetRing`, guarding null/unaligned VAs.
#[inline]
pub fn ring_ref<'a>(net_ring_va: u64) -> Option<&'a AsutraNetRing> {
    if net_ring_va < 0x1000 || (net_ring_va & 0xFFF) != 0 {
        return None;
    }
    let ptr = net_ring_va as *const AsutraNetRing;
    let ring = unsafe { &*ptr };
    if ring.magic != AsutraNetRing::NET_MAGIC {
        return None;
    }
    Some(ring)
}

/// Convenience helper: allocates one slab, populates it via closure, and transmits immediately.
pub fn tx_raw_frame(net_ring_va: u64, net_ring_cap: u64, frame: &[u8]) -> bool {
    if frame.is_empty() || frame.len() > MAX_ETH_FRAME_BYTES {
        return false;
    }
    let Some(ring) = ring_ref(net_ring_va) else {
        return false;
    };
    let pool = unsafe { &mut *core::ptr::addr_of_mut!(PACKET_POOL) };
    let Some(h) = pool.alloc() else {
        return false;
    };
    if let Some(buf) = pool.buf_mut(h) {
        buf[..frame.len()].copy_from_slice(frame);
        let _ = pool.set_len(h, frame.len());
    } else {
        pool.free(h);
        return false;
    }
    pool.flush_tx_burst(ring, net_ring_cap, &[h]) == 1
}

/// Monotonic microsecond clock derived from x86_64 RDTSC (never panics).
#[inline]
pub fn read_tsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let lo: u32;
        let hi: u32;
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
        ((hi as u64) << 32) | (lo as u64)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

#[inline]
pub fn now_us() -> u64 {
    read_tsc() / TSC_TICKS_PER_US_DEFAULT
}

/// RFC 1071 ones'-complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum = sum.wrapping_add(u16::from_be_bytes([data[i], data[i + 1]]) as u32);
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add((data[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF).wrapping_add(sum >> 16);
    }
    !(sum as u16)
}

/// Computes the IPv4 pseudo-header checksum contribution for TCP/UDP.
pub fn ipv4_pseudo_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += proto as u32;
    sum += l4.len() as u32;
    let mut i = 0usize;
    while i + 1 < l4.len() {
        sum += u16::from_be_bytes([l4[i], l4[i + 1]]) as u32;
        i += 2;
    }
    if i < l4.len() {
        sum += (l4[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF).wrapping_add(sum >> 16);
    }
    let ck = !(sum as u16);
    if ck == 0 && proto == IP_PROTO_UDP {
        0xFFFF
    } else {
        ck
    }
}

/// Writes an Ethernet II header (14 bytes).
pub fn write_eth_header(out: &mut [u8], dst: [u8; 6], src: [u8; 6], ethertype: u16) -> usize {
    if out.len() < ETH_HDR_LEN {
        return 0;
    }
    out[0..6].copy_from_slice(&dst);
    out[6..12].copy_from_slice(&src);
    let et = ethertype.to_be_bytes();
    out[12] = et[0];
    out[13] = et[1];
    ETH_HDR_LEN
}

/// Builds an Ethernet II + IPv4 packet carrying `payload`.
pub fn build_ipv4_frame(
    out: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    ip_id: u16,
    payload: &[u8],
) -> usize {
    let total_ip = 20usize.saturating_add(payload.len());
    let total = ETH_HDR_LEN.saturating_add(total_ip);
    if out.len() < total || total_ip > u16::MAX as usize {
        return 0;
    }
    write_eth_header(out, dst_mac, src_mac, ETH_TYPE_IPV4);
    let ip = &mut out[ETH_HDR_LEN..total];
    ip[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    ip[1] = 0;
    ip[2..4].copy_from_slice(&(total_ip as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    ip[8] = 64;
    ip[9] = proto;
    ip[10] = 0;
    ip[11] = 0;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ck = internet_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    ip[20..total_ip].copy_from_slice(payload);
    total
}

/// Builds an Ethernet II + IPv4 + UDP frame.
pub fn build_udp_ipv4_frame(
    out: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    ip_id: u16,
    udp_payload: &[u8],
) -> usize {
    let udp_len = 8usize.saturating_add(udp_payload.len());
    if udp_len > 1472 || out.len() < ETH_HDR_LEN + 20 + udp_len {
        return 0;
    }
    let ip_off = ETH_HDR_LEN + 20;
    {
        let udp = &mut out[ip_off..ip_off + udp_len];
        udp[0..2].copy_from_slice(&src_port.to_be_bytes());
        udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp[6..8].copy_from_slice(&[0, 0]);
        udp[8..udp_len].copy_from_slice(udp_payload);
        let ck = ipv4_pseudo_checksum(src_ip, dst_ip, IP_PROTO_UDP, &udp[..udp_len]);
        udp[6..8].copy_from_slice(&ck.to_be_bytes());
    }
    let total_ip = 20 + udp_len;
    write_eth_header(out, dst_mac, src_mac, ETH_TYPE_IPV4);
    let ip = &mut out[ETH_HDR_LEN..ETH_HDR_LEN + 20];
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2..4].copy_from_slice(&(total_ip as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = IP_PROTO_UDP;
    ip[10] = 0;
    ip[11] = 0;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_ck = internet_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_ck.to_be_bytes());
    ETH_HDR_LEN + total_ip
}

/// Builds an Ethernet II ARP request frame (42 bytes).
pub fn build_arp_request(
    out: &mut [u8],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    target_ip: [u8; 4],
) -> usize {
    if out.len() < 42 {
        return 0;
    }
    write_eth_header(out, BROADCAST_MAC, src_mac, ETH_TYPE_ARP);
    out[14..16].copy_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
    out[16..18].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes()); // PTYPE IPv4
    out[18] = 6;
    out[19] = 4;
    out[20..22].copy_from_slice(&1u16.to_be_bytes()); // OPER request
    out[22..28].copy_from_slice(&src_mac);
    out[28..32].copy_from_slice(&src_ip);
    out[32..38].copy_from_slice(&[0; 6]);
    out[38..42].copy_from_slice(&target_ip);
    42
}

/// Builds an Ethernet II + IPv6 ICMPv6 Neighbor Solicitation frame (86 bytes).
pub fn build_ndp_solicit(
    out: &mut [u8],
    src_mac: [u8; 6],
    src_ip6: [u8; 16],
    target_ip6: [u8; 16],
) -> usize {
    if out.len() < 86 {
        return 0;
    }
    let dst_mac = [0x33, 0x33, 0xFF, target_ip6[13], target_ip6[14], target_ip6[15]];
    let mut dst_ip6 = [0u8; 16];
    dst_ip6[0] = 0xFF;
    dst_ip6[1] = 0x02;
    dst_ip6[11] = 0x01;
    dst_ip6[12] = 0xFF;
    dst_ip6[13] = target_ip6[13];
    dst_ip6[14] = target_ip6[14];
    dst_ip6[15] = target_ip6[15];
    write_eth_header(out, dst_mac, src_mac, ETH_TYPE_IPV6);
    // IPv6 header (40 bytes)
    out[14..18].copy_from_slice(&0x6000_0000u32.to_be_bytes());
    out[18..20].copy_from_slice(&32u16.to_be_bytes()); // payload len = 32
    out[20] = IP_PROTO_ICMPV6;
    out[21] = 255; // hop limit required by RFC 4861
    out[22..38].copy_from_slice(&src_ip6);
    out[38..54].copy_from_slice(&dst_ip6);
    // ICMPv6 Neighbor Solicitation (32 bytes)
    let icmp = &mut out[54..86];
    icmp[0] = 135; // NS
    icmp[1] = 0;
    icmp[2..4].copy_from_slice(&[0, 0]);
    icmp[4..8].copy_from_slice(&[0; 4]);
    icmp[8..24].copy_from_slice(&target_ip6);
    icmp[24] = 1; // Source Link-Layer Address option
    icmp[25] = 1; // length in 8-byte units
    icmp[26..32].copy_from_slice(&src_mac);
    // ICMPv6 pseudo-header checksum
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i < 16 {
        sum += u16::from_be_bytes([src_ip6[i], src_ip6[i + 1]]) as u32;
        sum += u16::from_be_bytes([dst_ip6[i], dst_ip6[i + 1]]) as u32;
        i += 2;
    }
    sum += 32u32;
    sum += IP_PROTO_ICMPV6 as u32;
    i = 0;
    while i < 32 {
        sum += u16::from_be_bytes([icmp[i], icmp[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let ck = !(sum as u16);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());
    86
}
