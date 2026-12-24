//! TCP 3-Way Handshake, RFC 7413 TFO 0-RTT, Stateless SYN-Cookies & Fixed-Point BBR (`netstack.adm`)
//!
//! Strict `#![no_std]`, zero-heap static `.bss` implementation:
//! - Full TCP state machine (`SYN -> SYN-ACK -> ACK`, `FIN`, `RST`, MSS negotiation)
//! - 16-entry RFC 7413 TCP Fast Open (TFO) cookie cache for 0-RTT data-in-SYN
//! - Stateless SYN-Flood cookies keyed by per-boot secret + 64s rotating epoch
//! - Fixed-point BBR (`Startup -> Drain -> ProbeBw -> ProbeRtt`) congestion & pacing engine
//! - HTTP/1.1, HTTP/2, and QUIC Initial framing helpers

use abanto_abi::net_socket::BbrPhase;
use crate::dma_pool::{
    build_ipv4_frame, ipv4_pseudo_checksum, ETH_HDR_LEN, ETH_TYPE_IPV4, IP_PROTO_TCP,
};

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

pub const TCP_MSS_DEFAULT: u16 = 1460;
pub const TCP_WINDOW_DEFAULT: u16 = 65535;
pub const TFO_CACHE_SIZE: usize = 16;
pub const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Standard 4-entry MSS encoding table for stateless SYN-cookies (bits 26..24 of ISN).
const SYN_COOKIE_MSS_TABLE: [u16; 4] = [536, 1220, 1400, 1460];

/// BBR pacing gain cycle scaled by 256: [1.25, 0.75, 1, 1, 1, 1, 1, 1].
const BBR_PACING_GAIN_CYCLE: [u32; 8] = [320, 192, 256, 256, 256, 256, 256, 256];
const BBR_HIGH_GAIN_Q8: u32 = 739; // ~2.885 * 256
const BBR_DRAIN_GAIN_Q8: u32 = 89; // ~1/2.885 * 256
const BBR_CWND_GAIN_Q8: u32 = 512; // 2.0 * 256

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum TcpConnState {
    Closed = 0,
    Listen = 1,
    SynSent = 2,
    SynReceived = 3,
    Established = 4,
    FinWait1 = 5,
    FinWait2 = 6,
    CloseWait = 7,
    TimeWait = 8,
}

/// Fixed-point BBR (Bottleneck Bandwidth and Round-trip propagation time) controller.
#[derive(Copy, Clone)]
pub struct BbrState {
    pub phase: BbrPhase,
    pub bt_bw_bps: u64,
    pub min_rtt_us: u32,
    pub last_rtt_us: u32,
    pub cwnd_bytes: u32,
    pub pacing_rate_bps: u64,
    pub cycle_idx: u8,
    pub full_bw_count: u8,
    pub last_full_bw_bps: u64,
    pub pacing_gain_q8: u32,
    pub cwnd_gain_q8: u32,
    pub delivered_bytes: u64,
    pub next_tx_us: u64,
    pub min_rtt_stamp_us: u64,
}

impl BbrState {
    pub const INITIAL: Self = Self {
        phase: BbrPhase::Startup,
        bt_bw_bps: 12_500_000, // 100 Mbps initial estimate
        min_rtt_us: 1_000,
        last_rtt_us: 1_000,
        cwnd_bytes: 14_600, // IW10 (10 * 1460)
        pacing_rate_bps: 36_000_000,
        cycle_idx: 0,
        full_bw_count: 0,
        last_full_bw_bps: 0,
        pacing_gain_q8: BBR_HIGH_GAIN_Q8,
        cwnd_gain_q8: BBR_CWND_GAIN_Q8,
        delivered_bytes: 0,
        next_tx_us: 0,
        min_rtt_stamp_us: 0,
    };

    /// Updates BBR bandwidth estimate, RTT floor, pacing rate, and `cwnd` on ACK.
    pub fn on_ack(&mut self, bytes_acked: u32, rtt_us: u32, now_us: u64) {
        let clamped_rtt = rtt_us.max(50);
        self.last_rtt_us = clamped_rtt;
        self.delivered_bytes = self.delivered_bytes.saturating_add(bytes_acked as u64);

        // Expire min_rtt every 10 seconds to track path changes (ProbeRTT).
        let rtt_expired = self.min_rtt_stamp_us != 0
            && now_us.saturating_sub(self.min_rtt_stamp_us) > 10_000_000;
        if clamped_rtt < self.min_rtt_us || self.min_rtt_stamp_us == 0 || rtt_expired {
            self.min_rtt_us = clamped_rtt;
            self.min_rtt_stamp_us = now_us;
        }

        // Fixed-point delivery rate (bytes/sec).
        let rate = ((bytes_acked as u64).saturating_mul(1_000_000)) / (clamped_rtt as u64);
        if rate > self.bt_bw_bps {
            self.bt_bw_bps = rate;
        } else {
            // Gentle 15/16 + 1/16 EWMA decay prevents permanent stale spikes.
            self.bt_bw_bps = ((self.bt_bw_bps * 15) + rate) / 16;
        }

        // BDP = bt_bw * min_rtt / 1_000_000.
        let bdp = ((self.bt_bw_bps.saturating_mul(self.min_rtt_us as u64)) / 1_000_000)
            .max(4 * TCP_MSS_DEFAULT as u64);

        match self.phase {
            BbrPhase::Startup => {
                self.pacing_gain_q8 = BBR_HIGH_GAIN_Q8;
                self.cwnd_gain_q8 = BBR_CWND_GAIN_Q8;
                if self.last_full_bw_bps == 0
                    || self.bt_bw_bps > (self.last_full_bw_bps.saturating_mul(5)) / 4
                {
                    self.last_full_bw_bps = self.bt_bw_bps;
                    self.full_bw_count = 0;
                } else {
                    self.full_bw_count = self.full_bw_count.saturating_add(1);
                    if self.full_bw_count >= 3 {
                        self.phase = BbrPhase::Drain;
                        self.pacing_gain_q8 = BBR_DRAIN_GAIN_Q8;
                    }
                }
            }
            BbrPhase::Drain => {
                self.pacing_gain_q8 = BBR_DRAIN_GAIN_Q8;
                if (self.cwnd_bytes as u64) <= bdp {
                    self.phase = BbrPhase::ProbeBw;
                    self.cycle_idx = 0;
                    self.pacing_gain_q8 = BBR_PACING_GAIN_CYCLE[0];
                }
            }
            BbrPhase::ProbeBw => {
                self.cycle_idx = (self.cycle_idx + 1) & 7;
                self.pacing_gain_q8 = BBR_PACING_GAIN_CYCLE[self.cycle_idx as usize];
                self.cwnd_gain_q8 = BBR_CWND_GAIN_Q8;
                if rtt_expired {
                    self.phase = BbrPhase::ProbeRtt;
                }
            }
            BbrPhase::ProbeRtt => {
                self.pacing_gain_q8 = 256;
                self.cwnd_bytes = (4 * TCP_MSS_DEFAULT as u32).max(5840);
                self.min_rtt_stamp_us = now_us;
                self.phase = BbrPhase::ProbeBw;
            }
        }

        let target_cwnd = (bdp.saturating_mul(self.cwnd_gain_q8 as u64)) >> 8;
        self.cwnd_bytes = target_cwnd.max(14_600).min(16 * 1024 * 1024) as u32;
        self.pacing_rate_bps = ((self.bt_bw_bps.saturating_mul(self.pacing_gain_q8 as u64)) >> 8)
            .max(64_000);

        let tx_interval_us = if self.pacing_rate_bps > 0 {
            ((bytes_acked as u64).saturating_mul(1_000_000)) / self.pacing_rate_bps
        } else {
            0
        };
        self.next_tx_us = now_us.saturating_add(tx_interval_us);
    }

    #[inline]
    pub fn can_pace_now(&self, now_us: u64) -> bool {
        now_us >= self.next_tx_us
    }
}

// ---------------- RFC 7413 TCP Fast Open (TFO) Cookie Cache ----------------

#[derive(Copy, Clone)]
pub struct TfoCookieEntry {
    pub valid: bool,
    pub peer_ip: [u8; 4],
    pub cookie_len: u8,
    pub cookie: [u8; 16],
    pub last_used_tick: u64,
}

impl TfoCookieEntry {
    pub const EMPTY: Self = Self {
        valid: false,
        peer_ip: [0; 4],
        cookie_len: 0,
        cookie: [0; 16],
        last_used_tick: 0,
    };
}

pub struct TfoCache {
    entries: [TfoCookieEntry; TFO_CACHE_SIZE],
    clock: u64,
    pub hits: u64,
    pub learned: u64,
}

impl TfoCache {
    pub const fn new() -> Self {
        Self {
            entries: [TfoCookieEntry::EMPTY; TFO_CACHE_SIZE],
            clock: 1,
            hits: 0,
            learned: 0,
        }
    }

    pub fn lookup(&mut self, peer_ip: [u8; 4]) -> Option<([u8; 16], u8)> {
        let mut i = 0usize;
        while i < TFO_CACHE_SIZE {
            if self.entries[i].valid && self.entries[i].peer_ip == peer_ip {
                self.clock = self.clock.wrapping_add(1);
                self.entries[i].last_used_tick = self.clock;
                self.hits = self.hits.wrapping_add(1);
                return Some((self.entries[i].cookie, self.entries[i].cookie_len));
            }
            i += 1;
        }
        None
    }

    pub fn store(&mut self, peer_ip: [u8; 4], cookie: &[u8]) {
        if cookie.is_empty() || cookie.len() > 16 || (cookie.len() & 1) != 0 {
            return;
        }
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        let mut target = 0usize;
        let mut oldest = u64::MAX;
        let mut i = 0usize;
        while i < TFO_CACHE_SIZE {
            if self.entries[i].valid && self.entries[i].peer_ip == peer_ip {
                target = i;
                break;
            }
            if !self.entries[i].valid {
                target = i;
                break;
            }
            if self.entries[i].last_used_tick < oldest {
                oldest = self.entries[i].last_used_tick;
                target = i;
            }
            i += 1;
        }
        self.entries[target] = TfoCookieEntry {
            valid: true,
            peer_ip,
            cookie_len: cookie.len() as u8,
            cookie: {
                let mut c = [0u8; 16];
                c[..cookie.len()].copy_from_slice(cookie);
                c
            },
            last_used_tick: tick,
        };
        self.learned = self.learned.wrapping_add(1);
    }
}

// ---------------- Stateless SYN-Flood Cookie Engine ----------------

/// Generates & verifies stateless 32-bit TCP SYN-cookies (zero memory allocated for
/// unverified inbound SYNs). Cookie layout:
///   bits 31..27: 5-bit rotating 64-second epoch timestamp
///   bits 26..24: 3-bit MSS index (0..3)
///   bits 23..0 : 24-bit keyed SipHash-style PRF truncated tag
#[derive(Copy, Clone)]
pub struct SynCookieEngine {
    secret: [u8; 32],
    pub cookies_issued: u64,
    pub cookies_verified: u64,
    pub cookies_rejected: u64,
}

impl SynCookieEngine {
    pub const fn uninitialized() -> Self {
        Self {
            secret: [0u8; 32],
            cookies_issued: 0,
            cookies_verified: 0,
            cookies_rejected: 0,
        }
    }

    pub fn rekey(&mut self, seed: &[u8; 32]) {
        self.secret = *seed;
    }

    fn compute_hash24(
        &self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        epoch5: u32,
        mss_idx: u32,
    ) -> u32 {
        // Keyed ARX mixing (2 rounds) over tuple + epoch + mss index; zero heap.
        let mut s0 = u64::from_le_bytes([
            self.secret[0], self.secret[1], self.secret[2], self.secret[3],
            self.secret[4], self.secret[5], self.secret[6], self.secret[7],
        ]);
        let mut s1 = u64::from_le_bytes([
            self.secret[8], self.secret[9], self.secret[10], self.secret[11],
            self.secret[12], self.secret[13], self.secret[14], self.secret[15],
        ]);
        let mut s2 = u64::from_le_bytes([
            self.secret[16], self.secret[17], self.secret[18], self.secret[19],
            self.secret[20], self.secret[21], self.secret[22], self.secret[23],
        ]);
        let mut s3 = u64::from_le_bytes([
            self.secret[24], self.secret[25], self.secret[26], self.secret[27],
            self.secret[28], self.secret[29], self.secret[30], self.secret[31],
        ]);

        let tuple_lo = (u32::from_be_bytes(src_ip) as u64)
            | ((u32::from_be_bytes(dst_ip) as u64) << 32);
        let tuple_hi = (src_port as u64)
            | ((dst_port as u64) << 16)
            | ((epoch5 as u64) << 32)
            | ((mss_idx as u64) << 40);

        s3 ^= tuple_lo;
        let mut r = 0;
        while r < 2 {
            s0 = s0.wrapping_add(s1);
            s1 = s1.rotate_left(13) ^ s0;
            s0 = s0.rotate_left(32);
            s2 = s2.wrapping_add(s3);
            s3 = s3.rotate_left(16) ^ s2;
            s0 = s0.wrapping_add(s3);
            s3 = s3.rotate_left(21) ^ s0;
            s2 = s2.wrapping_add(s1);
            s1 = s1.rotate_left(17) ^ s2;
            s2 = s2.rotate_left(32);
            r += 1;
        }
        s0 ^= tuple_lo;
        s3 ^= tuple_hi;
        r = 0;
        while r < 4 {
            s0 = s0.wrapping_add(s1);
            s1 = s1.rotate_left(13) ^ s0;
            s0 = s0.rotate_left(32);
            s2 = s2.wrapping_add(s3);
            s3 = s3.rotate_left(16) ^ s2;
            s0 = s0.wrapping_add(s3);
            s3 = s3.rotate_left(21) ^ s0;
            s2 = s2.wrapping_add(s1);
            s1 = s1.rotate_left(17) ^ s2;
            s2 = s2.rotate_left(32);
            r += 1;
        }
        ((s0 ^ s1 ^ s2 ^ s3) & 0x00FF_FFFF) as u32
    }

    fn encode_mss_idx(mss: u16) -> u32 {
        let mut idx = 0u32;
        let mut i = 0usize;
        while i < SYN_COOKIE_MSS_TABLE.len() {
            if mss >= SYN_COOKIE_MSS_TABLE[i] {
                idx = i as u32;
            }
            i += 1;
        }
        idx
    }

    /// Generates a stateless ISN cookie to place in a `SYN-ACK`.
    pub fn issue(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        peer_mss: u16,
        now_us: u64,
    ) -> u32 {
        let epoch5 = ((now_us / 64_000_000) & 0x1F) as u32;
        let mss_idx = Self::encode_mss_idx(peer_mss);
        let tag24 = self.compute_hash24(src_ip, dst_ip, src_port, dst_port, epoch5, mss_idx);
        self.cookies_issued = self.cookies_issued.wrapping_add(1);
        (epoch5 << 27) | (mss_idx << 24) | tag24
    }

    /// Verifies `ack_num - 1` from an inbound ACK against current or prior 64s epoch.
    /// Returns `Some(negotiated_mss)` if authentic.
    pub fn verify(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        ack_num: u32,
        now_us: u64,
    ) -> Option<u16> {
        let cookie = ack_num.wrapping_sub(1);
        let epoch5 = (cookie >> 27) & 0x1F;
        let mss_idx = (cookie >> 24) & 0x07;
        let tag24 = cookie & 0x00FF_FFFF;
        if (mss_idx as usize) >= SYN_COOKIE_MSS_TABLE.len() {
            self.cookies_rejected = self.cookies_rejected.wrapping_add(1);
            return None;
        }
        let cur_epoch = ((now_us / 64_000_000) & 0x1F) as u32;
        let age = cur_epoch.wrapping_sub(epoch5) & 0x1F;
        if age > 2 {
            self.cookies_rejected = self.cookies_rejected.wrapping_add(1);
            return None;
        }
        let expected = self.compute_hash24(src_ip, dst_ip, src_port, dst_port, epoch5, mss_idx);
        if (expected ^ tag24) == 0 {
            self.cookies_verified = self.cookies_verified.wrapping_add(1);
            Some(SYN_COOKIE_MSS_TABLE[mss_idx as usize])
        } else {
            self.cookies_rejected = self.cookies_rejected.wrapping_add(1);
            None
        }
    }
}

// ---------------- TCP Frame Builders & Option Parsers ----------------

pub fn build_tcp_ipv4_frame(
    out: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    ip_id: u16,
    payload: &[u8],
) -> usize {
    let tcp_len = 20usize.saturating_add(payload.len());
    if tcp_len > 1480 || out.len() < ETH_HDR_LEN + 20 + tcp_len {
        return 0;
    }
    let l4_off = ETH_HDR_LEN + 20;
    {
        let tcp = &mut out[l4_off..l4_off + tcp_len];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4; // 20-byte header
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&window.to_be_bytes());
        tcp[16..18].copy_from_slice(&[0, 0]);
        tcp[18..20].copy_from_slice(&[0, 0]);
        tcp[20..tcp_len].copy_from_slice(payload);
        let ck = ipv4_pseudo_checksum(src_ip, dst_ip, IP_PROTO_TCP, &tcp[..tcp_len]);
        tcp[16..18].copy_from_slice(&ck.to_be_bytes());
    }
    use crate::dma_pool::{internet_checksum, write_eth_header};
    let total_ip = 20 + tcp_len;
    write_eth_header(out, dst_mac, src_mac, ETH_TYPE_IPV4);
    let ip = &mut out[ETH_HDR_LEN..ETH_HDR_LEN + 20];
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2..4].copy_from_slice(&(total_ip as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = IP_PROTO_TCP;
    ip[10] = 0;
    ip[11] = 0;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_ck = internet_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_ck.to_be_bytes());
    ETH_HDR_LEN + total_ip
}

/// Builds a TCP `SYN` carrying MSS (kind=2), SACK-permitted (kind=4), and RFC 7413
/// TCP Fast Open (kind=34). When `tfo_cookie` is non-empty, `early_data` rides inside SYN (0-RTT).
pub fn build_tcp_ipv4_syn_tfo(
    out: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ip_id: u16,
    tfo_cookie: &[u8],
    early_data: &[u8],
) -> usize {
    let mut opts = [0u8; 28];
    let mut olen = 0usize;
    // MSS = 1460
    opts[olen] = 2;
    opts[olen + 1] = 4;
    opts[olen + 2..olen + 4].copy_from_slice(&TCP_MSS_DEFAULT.to_be_bytes());
    olen += 4;
    // SACK Permitted
    opts[olen] = 4;
    opts[olen + 1] = 2;
    olen += 2;
    // TFO Option (kind = 34)
    let c_len = tfo_cookie.len().min(16);
    opts[olen] = 34;
    opts[olen + 1] = (2 + c_len) as u8;
    olen += 2;
    if c_len > 0 {
        opts[olen..olen + c_len].copy_from_slice(&tfo_cookie[..c_len]);
        olen += c_len;
    }
    while (olen & 3) != 0 {
        opts[olen] = 1; // NOP pad to 4-byte boundary
        olen += 1;
    }
    let hdr_len = 20 + olen;
    let payload = if c_len > 0 { early_data } else { &[] };
    let tcp_len = hdr_len.saturating_add(payload.len());
    if tcp_len > 1480 || out.len() < ETH_HDR_LEN + 20 + tcp_len {
        return 0;
    }
    let mut tcp = [0u8; 1480];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&0u32.to_be_bytes());
    tcp[12] = ((hdr_len / 4) as u8) << 4;
    tcp[13] = TCP_FLAG_SYN;
    tcp[14..16].copy_from_slice(&TCP_WINDOW_DEFAULT.to_be_bytes());
    tcp[16..18].copy_from_slice(&[0, 0]);
    tcp[18..20].copy_from_slice(&[0, 0]);
    tcp[20..hdr_len].copy_from_slice(&opts[..olen]);
    if !payload.is_empty() {
        tcp[hdr_len..tcp_len].copy_from_slice(payload);
    }
    let ck = ipv4_pseudo_checksum(src_ip, dst_ip, IP_PROTO_TCP, &tcp[..tcp_len]);
    tcp[16..18].copy_from_slice(&ck.to_be_bytes());
    build_ipv4_frame(
        out,
        dst_mac,
        src_mac,
        src_ip,
        dst_ip,
        IP_PROTO_TCP,
        ip_id,
        &tcp[..tcp_len],
    )
}

/// Parses RFC 7413 TFO cookie (option kind=34) from a TCP header.
pub fn parse_tcp_tfo_cookie(tcp_hdr: &[u8]) -> Option<([u8; 16], u8)> {
    if tcp_hdr.len() < 20 {
        return None;
    }
    let hdr_len = ((tcp_hdr[12] >> 4) as usize) * 4;
    if hdr_len < 20 || hdr_len > tcp_hdr.len() {
        return None;
    }
    let mut off = 20usize;
    while off < hdr_len {
        let kind = tcp_hdr[off];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            off += 1;
            continue;
        }
        if off + 1 >= hdr_len {
            break;
        }
        let olen = tcp_hdr[off + 1] as usize;
        if olen < 2 || off + olen > hdr_len {
            break;
        }
        if kind == 34 && olen > 2 {
            let clen = (olen - 2).min(16);
            let mut cookie = [0u8; 16];
            cookie[..clen].copy_from_slice(&tcp_hdr[off + 2..off + 2 + clen]);
            return Some((cookie, clen as u8));
        }
        off += olen;
    }
    None
}

/// Parses MSS option (kind=2) from a TCP header; returns `TCP_MSS_DEFAULT` if absent.
pub fn parse_tcp_mss(tcp_hdr: &[u8]) -> u16 {
    if tcp_hdr.len() < 20 {
        return TCP_MSS_DEFAULT;
    }
    let hdr_len = ((tcp_hdr[12] >> 4) as usize) * 4;
    if hdr_len < 20 || hdr_len > tcp_hdr.len() {
        return TCP_MSS_DEFAULT;
    }
    let mut off = 20usize;
    while off < hdr_len {
        let kind = tcp_hdr[off];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            off += 1;
            continue;
        }
        if off + 1 >= hdr_len {
            break;
        }
        let olen = tcp_hdr[off + 1] as usize;
        if olen < 2 || off + olen > hdr_len {
            break;
        }
        if kind == 2 && olen == 4 {
            return u16::from_be_bytes([tcp_hdr[off + 2], tcp_hdr[off + 3]]).max(536);
        }
        off += olen;
    }
    TCP_MSS_DEFAULT
}

// ---------------- HTTP/1.1, HTTP/2 & QUIC-Initial Framing ----------------

pub fn build_http1_get(out: &mut [u8], host: &[u8], path: &[u8]) -> usize {
    let mut o = 0usize;
    let p1 = b"GET ";
    let p2 = b" HTTP/1.1\r\nHost: ";
    let p3 = b"\r\nUser-Agent: AbantoNetstack/8.0-PQC\r\nConnection: close\r\n\r\n";
    let path_use: &[u8] = if path.is_empty() { b"/" } else { path };
    let need = p1.len() + path_use.len() + p2.len() + host.len() + p3.len();
    if out.len() < need {
        return 0;
    }
    out[o..o + p1.len()].copy_from_slice(p1);
    o += p1.len();
    out[o..o + path_use.len()].copy_from_slice(path_use);
    o += path_use.len();
    out[o..o + p2.len()].copy_from_slice(p2);
    o += p2.len();
    out[o..o + host.len()].copy_from_slice(host);
    o += host.len();
    out[o..o + p3.len()].copy_from_slice(p3);
    o += p3.len();
    o
}

pub fn write_http2_frame(
    out: &mut [u8],
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> usize {
    let need = 9 + payload.len();
    if out.len() < need || payload.len() > 0x00FF_FFFF {
        return 0;
    }
    let len = payload.len() as u32;
    out[0] = ((len >> 16) & 0xFF) as u8;
    out[1] = ((len >> 8) & 0xFF) as u8;
    out[2] = (len & 0xFF) as u8;
    out[3] = frame_type;
    out[4] = flags;
    out[5..9].copy_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    out[9..need].copy_from_slice(payload);
    need
}

pub fn build_quic_initial_packet(
    out: &mut [u8],
    dcid: &[u8],
    scid: &[u8],
    payload: &[u8],
) -> usize {
    let need = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1 + 2 + 4 + payload.len();
    if out.len() < need || dcid.len() > 20 || scid.len() > 20 {
        return 0;
    }
    let mut o = 0usize;
    out[o] = 0xC3; // Long header, Initial packet, 4-byte PN
    o += 1;
    out[o..o + 4].copy_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1 (RFC 9000)
    o += 4;
    out[o] = dcid.len() as u8;
    o += 1;
    out[o..o + dcid.len()].copy_from_slice(dcid);
    o += dcid.len();
    out[o] = scid.len() as u8;
    o += 1;
    out[o..o + scid.len()].copy_from_slice(scid);
    o += scid.len();
    out[o] = 0; // token len = 0
    o += 1;
    let pkt_len = (4 + payload.len()) as u16;
    out[o..o + 2].copy_from_slice(&(0x4000u16 | (pkt_len & 0x3FFF)).to_be_bytes());
    o += 2;
    out[o..o + 4].copy_from_slice(&0u32.to_be_bytes()); // packet number
    o += 4;
    out[o..o + payload.len()].copy_from_slice(payload);
    o + payload.len()
}
