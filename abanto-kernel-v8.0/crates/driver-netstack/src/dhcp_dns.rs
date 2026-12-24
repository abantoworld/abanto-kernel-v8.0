//! 4-Step DHCPv4, ICMPv4 Echo RTT, & DoT/UDP-53 32-Entry LRU DNS Cache (`netstack.adm`)
//!
//! Strict `#![no_std]`, zero-heap static `.bss` implementation:
//! - Full DHCPv4 `DISCOVER -> OFFER -> REQUEST -> ACK` (binds only on `DHCP ACK`)
//! - ICMPv4 Echo Request/Reply (`ping`) with RDTSC microsecond RTT measurement
//! - 32-entry LRU DNS cache with TTL + Stale-While-Revalidate (SWR)
//! - Encrypted DNS-over-TLS (`DoT`, RFC 7858 port 853) 2-byte length-prefixed framing
//!   with authenticated UDP port 53 fallback (TxID + server IP + source port validation)

use crate::dma_pool::{
    build_ipv4_frame, build_udp_ipv4_frame, internet_checksum, BROADCAST_MAC, IP_PROTO_ICMP,
};

pub const DHCP_CLIENT_PORT: u16 = 68;
pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

pub const DHCP_MSG_DISCOVER: u8 = 1;
pub const DHCP_MSG_OFFER: u8 = 2;
pub const DHCP_MSG_REQUEST: u8 = 3;
pub const DHCP_MSG_ACK: u8 = 5;
pub const DHCP_MSG_NAK: u8 = 6;

pub const DNS_UDP_PORT: u16 = 53;
pub const DNS_DOT_PORT: u16 = 853;
pub const DNS_CACHE_SIZE: usize = 32;
pub const DNS_PENDING_SIZE: usize = 16;
pub const DNS_MAX_NAME_LEN: usize = 96;
pub const ARP_CACHE_SIZE: usize = 16;
pub const NDP_CACHE_SIZE: usize = 16;

// ---------------- 4-Step DHCPv4 State Machine ----------------

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum DhcpState {
    Idle = 0,
    DiscoverSent = 1,
    RequestSent = 2,
    Bound = 3,
}

#[derive(Copy, Clone)]
pub struct DhcpParsed {
    pub msg_type: u8,
    pub xid: u32,
    pub yiaddr: [u8; 4],
    pub server_ip: [u8; 4],
    pub subnet_mask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns: [u8; 4],
    pub lease_secs: u32,
}

pub struct DhcpClient {
    pub state: DhcpState,
    pub xid: u32,
    pub server_ip: [u8; 4],
    pub offered_ip: [u8; 4],
    pub local_ip: [u8; 4],
    pub subnet_mask: [u8; 4],
    pub gateway_ip: [u8; 4],
    pub dns_ip: [u8; 4],
    pub lease_secs: u32,
    pub bound_at_us: u64,
    pub renew_at_us: u64,
    pub rebind_at_us: u64,
    pub offers_seen: u32,
    pub acks_seen: u32,
    pub naks_seen: u32,
}

impl DhcpClient {
    pub const fn new() -> Self {
        Self {
            state: DhcpState::Idle,
            xid: 0xAB80_2120,
            server_ip: [0; 4],
            offered_ip: [0; 4],
            local_ip: [10, 0, 2, 15],
            subnet_mask: [255, 255, 255, 0],
            gateway_ip: [10, 0, 2, 2],
            dns_ip: [10, 0, 2, 3],
            lease_secs: 0,
            bound_at_us: 0,
            renew_at_us: 0,
            rebind_at_us: 0,
            offers_seen: 0,
            acks_seen: 0,
            naks_seen: 0,
        }
    }

    #[inline]
    pub const fn is_bound(&self) -> bool {
        matches!(self.state, DhcpState::Bound)
    }

    pub fn build_discover_frame(
        &mut self,
        out: &mut [u8],
        mac: [u8; 6],
        ip_id: u16,
        entropy: u32,
    ) -> usize {
        self.xid = self.xid.wrapping_add(1).wrapping_add(entropy | 1);
        let mut payload = [0u8; 300];
        let n = encode_dhcp_discover(&mut payload, mac, self.xid);
        if n == 0 {
            return 0;
        }
        let frame_len = build_udp_ipv4_frame(
            out,
            BROADCAST_MAC,
            mac,
            [0, 0, 0, 0],
            [255, 255, 255, 255],
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            ip_id,
            &payload[..n],
        );
        if frame_len > 0 {
            self.state = DhcpState::DiscoverSent;
        }
        frame_len
    }

    pub fn build_request_frame(
        &mut self,
        out: &mut [u8],
        mac: [u8; 6],
        ip_id: u16,
    ) -> usize {
        let mut payload = [0u8; 312];
        let n = encode_dhcp_request(&mut payload, mac, self.xid, self.offered_ip, self.server_ip);
        if n == 0 {
            return 0;
        }
        let frame_len = build_udp_ipv4_frame(
            out,
            BROADCAST_MAC,
            mac,
            [0, 0, 0, 0],
            [255, 255, 255, 255],
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            ip_id,
            &payload[..n],
        );
        if frame_len > 0 {
            self.state = DhcpState::RequestSent;
        }
        frame_len
    }

    /// Processes an incoming UDP/67->68 DHCP packet. Returns `Some(frame_len)` if a
    /// follow-up `DHCP REQUEST` frame was written into `reply_out`.
    pub fn on_dhcp_packet(
        &mut self,
        udp_payload: &[u8],
        mac: [u8; 6],
        ip_id: u16,
        now_us: u64,
        reply_out: &mut [u8],
    ) -> Option<usize> {
        let parsed = parse_dhcp_packet(udp_payload)?;
        if parsed.xid != self.xid {
            return None;
        }
        match parsed.msg_type {
            DHCP_MSG_OFFER if self.state == DhcpState::DiscoverSent => {
                if parsed.yiaddr == [0; 4] || parsed.server_ip == [0; 4] {
                    return None;
                }
                self.offers_seen = self.offers_seen.saturating_add(1);
                self.offered_ip = parsed.yiaddr;
                self.server_ip = parsed.server_ip;
                let len = self.build_request_frame(reply_out, mac, ip_id);
                if len > 0 {
                    Some(len)
                } else {
                    None
                }
            }
            DHCP_MSG_ACK if self.state == DhcpState::RequestSent || self.state == DhcpState::Bound => {
                if parsed.yiaddr == [0; 4] {
                    return None;
                }
                self.acks_seen = self.acks_seen.saturating_add(1);
                self.local_ip = parsed.yiaddr;
                if parsed.subnet_mask != [0; 4] {
                    self.subnet_mask = parsed.subnet_mask;
                }
                if parsed.gateway != [0; 4] {
                    self.gateway_ip = parsed.gateway;
                }
                if parsed.dns != [0; 4] {
                    self.dns_ip = parsed.dns;
                }
                let lease = if parsed.lease_secs == 0 {
                    3600
                } else {
                    parsed.lease_secs
                };
                self.lease_secs = lease;
                self.bound_at_us = now_us;
                self.renew_at_us = now_us.saturating_add((lease as u64 / 2).saturating_mul(1_000_000));
                self.rebind_at_us = now_us.saturating_add(((lease as u64 * 7) / 8).saturating_mul(1_000_000));
                self.state = DhcpState::Bound;
                None
            }
            DHCP_MSG_NAK => {
                self.naks_seen = self.naks_seen.saturating_add(1);
                self.state = DhcpState::Idle;
                self.offered_ip = [0; 4];
                None
            }
            _ => None,
        }
    }
}

fn encode_dhcp_discover(out: &mut [u8], mac: [u8; 6], xid: u32) -> usize {
    if out.len() < 268 {
        return 0;
    }
    out[..268].fill(0);
    out[0] = 1; // BOOTREQUEST
    out[1] = 1; // Ethernet
    out[2] = 6; // HLEN
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // Broadcast flag
    out[28..34].copy_from_slice(&mac);
    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    let mut o = 240usize;
    // Option 53: DHCP Discover
    out[o] = 53;
    out[o + 1] = 1;
    out[o + 2] = DHCP_MSG_DISCOVER;
    o += 3;
    // Option 55: Parameter Request List (mask, router, dns, domain, lease)
    out[o] = 55;
    out[o + 1] = 4;
    out[o + 2] = 1;
    out[o + 3] = 3;
    out[o + 4] = 6;
    out[o + 5] = 51;
    o += 6;
    // Option 61: Client Identifier
    out[o] = 61;
    out[o + 1] = 7;
    out[o + 2] = 1;
    out[o + 3..o + 9].copy_from_slice(&mac);
    o += 9;
    out[o] = 255; // End
    o + 1
}

fn encode_dhcp_request(
    out: &mut [u8],
    mac: [u8; 6],
    xid: u32,
    requested_ip: [u8; 4],
    server_ip: [u8; 4],
) -> usize {
    if out.len() < 280 {
        return 0;
    }
    out[..280].fill(0);
    out[0] = 1;
    out[1] = 1;
    out[2] = 6;
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    out[28..34].copy_from_slice(&mac);
    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    let mut o = 240usize;
    // Option 53: DHCP Request
    out[o] = 53;
    out[o + 1] = 1;
    out[o + 2] = DHCP_MSG_REQUEST;
    o += 3;
    // Option 50: Requested IP
    out[o] = 50;
    out[o + 1] = 4;
    out[o + 2..o + 6].copy_from_slice(&requested_ip);
    o += 6;
    // Option 54: Server Identifier
    out[o] = 54;
    out[o + 1] = 4;
    out[o + 2..o + 6].copy_from_slice(&server_ip);
    o += 6;
    // Option 55: PRL
    out[o] = 55;
    out[o + 1] = 4;
    out[o + 2] = 1;
    out[o + 3] = 3;
    out[o + 4] = 6;
    out[o + 5] = 51;
    o += 6;
    out[o] = 255;
    o + 1
}

pub fn parse_dhcp_packet(payload: &[u8]) -> Option<DhcpParsed> {
    if payload.len() < 244 || payload[0] != 2 {
        return None;
    }
    if payload[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let xid = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let yiaddr = [payload[16], payload[17], payload[18], payload[19]];
    let mut server_ip = [payload[20], payload[21], payload[22], payload[23]];
    let mut subnet_mask = [0u8; 4];
    let mut gateway = [0u8; 4];
    let mut dns = [0u8; 4];
    let mut lease_secs = 0u32;
    let mut msg_type = 0u8;
    let mut off = 240usize;
    while off < payload.len() {
        let opt = payload[off];
        off += 1;
        if opt == 0 {
            continue;
        }
        if opt == 255 {
            break;
        }
        if off >= payload.len() {
            break;
        }
        let olen = payload[off] as usize;
        off += 1;
        if off + olen > payload.len() {
            break;
        }
        match opt {
            1 if olen >= 4 => subnet_mask.copy_from_slice(&payload[off..off + 4]),
            3 if olen >= 4 => gateway.copy_from_slice(&payload[off..off + 4]),
            6 if olen >= 4 => dns.copy_from_slice(&payload[off..off + 4]),
            51 if olen >= 4 => {
                lease_secs = u32::from_be_bytes([
                    payload[off],
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                ]);
            }
            53 if olen >= 1 => msg_type = payload[off],
            54 if olen >= 4 => server_ip.copy_from_slice(&payload[off..off + 4]),
            _ => {}
        }
        off += olen;
    }
    if msg_type == 0 {
        return None;
    }
    Some(DhcpParsed {
        msg_type,
        xid,
        yiaddr,
        server_ip,
        subnet_mask,
        gateway,
        dns,
        lease_secs,
    })
}

// ---------------- ICMPv4 Echo Request / Reply (ping RTT) ----------------

pub struct IcmpTracker {
    pub next_id: u16,
    pub next_seq: u16,
    pub pending_id: u16,
    pub pending_seq: u16,
    pub sent_at_us: u64,
    pub last_rtt_us: u32,
    pub last_replied: bool,
    pub last_peer_ip: [u8; 4],
    pub replies_ok: u64,
}

impl IcmpTracker {
    pub const fn new() -> Self {
        Self {
            next_id: 0xAB01,
            next_seq: 1,
            pending_id: 0,
            pending_seq: 0,
            sent_at_us: 0,
            last_rtt_us: 0,
            last_replied: false,
            last_peer_ip: [0; 4],
            replies_ok: 0,
        }
    }

    pub fn build_echo_request_frame(
        &mut self,
        out: &mut [u8],
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        ip_id: u16,
        now_us: u64,
    ) -> usize {
        let id = self.next_id;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let mut icmp = [0u8; 64];
        icmp[0] = 8; // Echo Request
        icmp[1] = 0;
        icmp[4..6].copy_from_slice(&id.to_be_bytes());
        icmp[6..8].copy_from_slice(&seq.to_be_bytes());
        icmp[8..16].copy_from_slice(&now_us.to_le_bytes());
        let mut i = 16usize;
        while i < 64 {
            icmp[i] = (i as u8) ^ 0xA5;
            i += 1;
        }
        let ck = internet_checksum(&icmp);
        icmp[2..4].copy_from_slice(&ck.to_be_bytes());
        let len = build_ipv4_frame(
            out,
            dst_mac,
            src_mac,
            src_ip,
            dst_ip,
            IP_PROTO_ICMP,
            ip_id,
            &icmp,
        );
        if len > 0 {
            self.pending_id = id;
            self.pending_seq = seq;
            self.sent_at_us = now_us;
            self.last_replied = false;
            self.last_peer_ip = dst_ip;
        }
        len
    }

    /// Processes an incoming ICMPv4 packet; updates microsecond RTT on matching Echo Reply.
    pub fn on_icmp_packet(&mut self, icmp: &[u8], src_ip: [u8; 4], now_us: u64) -> bool {
        if icmp.len() < 8 || icmp[0] != 0 || icmp[1] != 0 {
            return false;
        }
        let id = u16::from_be_bytes([icmp[4], icmp[5]]);
        let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
        if id != self.pending_id || seq != self.pending_seq {
            return false;
        }
        // Prefer embedded timestamp if present and sane, else tracker sent_at_us.
        let rtt = if icmp.len() >= 16 {
            let embedded = u64::from_le_bytes([
                icmp[8], icmp[9], icmp[10], icmp[11], icmp[12], icmp[13], icmp[14], icmp[15],
            ]);
            let t0 = if embedded != 0 && now_us >= embedded {
                embedded
            } else {
                self.sent_at_us
            };
            now_us.saturating_sub(t0)
        } else {
            now_us.saturating_sub(self.sent_at_us)
        };
        self.last_rtt_us = (rtt.min(u32::MAX as u64) as u32).max(1);
        self.last_replied = true;
        self.last_peer_ip = src_ip;
        self.replies_ok = self.replies_ok.wrapping_add(1);
        true
    }
}

// ---------------- 32-Entry LRU DNS Cache (DoT port 853 + UDP/53 Fallback) ----------------

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum DnsTransport {
    CacheHit = 0,
    Dot853 = 1,
    Udp53Fallback = 2,
}

#[derive(Copy, Clone)]
pub struct DnsCacheEntry {
    pub valid: bool,
    pub host_len: u8,
    pub host: [u8; DNS_MAX_NAME_LEN],
    pub ipv4: [u8; 4],
    pub expires_at_us: u64,
    pub last_used_tick: u64,
    pub via_dot: bool,
}

impl DnsCacheEntry {
    pub const EMPTY: Self = Self {
        valid: false,
        host_len: 0,
        host: [0; DNS_MAX_NAME_LEN],
        ipv4: [0; 4],
        expires_at_us: 0,
        last_used_tick: 0,
        via_dot: false,
    };
}

#[derive(Copy, Clone)]
struct PendingDnsQuery {
    valid: bool,
    txid: u16,
    server_ip: [u8; 4],
    src_port: u16,
    host_len: u8,
    host: [u8; DNS_MAX_NAME_LEN],
    sent_at_us: u64,
    via_dot: bool,
}

impl PendingDnsQuery {
    const EMPTY: Self = Self {
        valid: false,
        txid: 0,
        server_ip: [0; 4],
        src_port: 0,
        host_len: 0,
        host: [0; DNS_MAX_NAME_LEN],
        sent_at_us: 0,
        via_dot: false,
    };
}

pub enum DnsLookup {
    Fresh([u8; 4]),
    Stale([u8; 4]),
    Miss,
}

pub struct DnsResolver {
    pub cache: [DnsCacheEntry; DNS_CACHE_SIZE],
    pending: [PendingDnsQuery; DNS_PENDING_SIZE],
    lru_clock: u64,
    next_txid: u16,
    pub dot_preferred: bool,
    pub dot_queries: u64,
    pub udp_fallback_queries: u64,
    pub cache_hits: u64,
}

impl DnsResolver {
    pub const fn new() -> Self {
        Self {
            cache: [DnsCacheEntry::EMPTY; DNS_CACHE_SIZE],
            pending: [PendingDnsQuery::EMPTY; DNS_PENDING_SIZE],
            lru_clock: 1,
            next_txid: 0x4100,
            dot_preferred: true,
            dot_queries: 0,
            udp_fallback_queries: 0,
            cache_hits: 0,
        }
    }

    pub fn entry_count(&self) -> u32 {
        let mut n = 0u32;
        let mut i = 0usize;
        while i < DNS_CACHE_SIZE {
            if self.cache[i].valid {
                n += 1;
            }
            i += 1;
        }
        n
    }

    pub fn lookup(&mut self, host: &[u8], now_us: u64) -> DnsLookup {
        if host.is_empty() || host.len() > DNS_MAX_NAME_LEN {
            return DnsLookup::Miss;
        }
        let mut i = 0usize;
        while i < DNS_CACHE_SIZE {
            if self.cache[i].valid
                && self.cache[i].host_len as usize == host.len()
                && eq_ascii_icase(&self.cache[i].host[..host.len()], host)
            {
                self.lru_clock = self.lru_clock.wrapping_add(1);
                self.cache[i].last_used_tick = self.lru_clock;
                self.cache_hits = self.cache_hits.wrapping_add(1);
                let ip = self.cache[i].ipv4;
                if now_us <= self.cache[i].expires_at_us {
                    return DnsLookup::Fresh(ip);
                }
                return DnsLookup::Stale(ip);
            }
            i += 1;
        }
        DnsLookup::Miss
    }

    pub fn insert(&mut self, host: &[u8], ipv4: [u8; 4], ttl_secs: u32, now_us: u64, via_dot: bool) {
        if host.is_empty() || host.len() > DNS_MAX_NAME_LEN || ipv4 == [0; 4] {
            return;
        }
        let clamped_ttl = ttl_secs.max(5).min(86_400) as u64;
        let expires = now_us.saturating_add(clamped_ttl.saturating_mul(1_000_000));
        self.lru_clock = self.lru_clock.wrapping_add(1);
        let tick = self.lru_clock;

        let mut target = 0usize;
        let mut oldest = u64::MAX;
        let mut i = 0usize;
        while i < DNS_CACHE_SIZE {
            if self.cache[i].valid
                && self.cache[i].host_len as usize == host.len()
                && eq_ascii_icase(&self.cache[i].host[..host.len()], host)
            {
                target = i;
                break;
            }
            if !self.cache[i].valid {
                target = i;
                break;
            }
            if self.cache[i].last_used_tick < oldest {
                oldest = self.cache[i].last_used_tick;
                target = i;
            }
            i += 1;
        }
        let e = &mut self.cache[target];
        e.valid = true;
        e.host_len = host.len() as u8;
        e.host = [0; DNS_MAX_NAME_LEN];
        e.host[..host.len()].copy_from_slice(host);
        e.ipv4 = ipv4;
        e.expires_at_us = expires;
        e.last_used_tick = tick;
        e.via_dot = via_dot;
    }

    /// Builds a DNS A-record query message (RFC 1035), registering it for response authentication.
    pub fn build_query_msg(
        &mut self,
        out: &mut [u8],
        host: &[u8],
        server_ip: [u8; 4],
        src_port: u16,
        now_us: u64,
        entropy: u16,
        via_dot: bool,
    ) -> (u16, usize) {
        self.next_txid = self.next_txid.wrapping_add(1).wrapping_add(entropy | 1);
        let txid = self.next_txid;
        let len = encode_dns_query(out, txid, host);
        if len == 0 {
            return (0, 0);
        }
        // Record pending query in ring slot for TxID + server IP authentication.
        let mut slot = 0usize;
        let mut oldest = u64::MAX;
        let mut i = 0usize;
        while i < DNS_PENDING_SIZE {
            if !self.pending[i].valid {
                slot = i;
                break;
            }
            if self.pending[i].sent_at_us < oldest {
                oldest = self.pending[i].sent_at_us;
                slot = i;
            }
            i += 1;
        }
        let p = &mut self.pending[slot];
        p.valid = true;
        p.txid = txid;
        p.server_ip = server_ip;
        p.src_port = src_port;
        let n = host.len().min(DNS_MAX_NAME_LEN);
        p.host_len = n as u8;
        p.host = [0; DNS_MAX_NAME_LEN];
        p.host[..n].copy_from_slice(&host[..n]);
        p.sent_at_us = now_us;
        p.via_dot = via_dot;
        if via_dot {
            self.dot_queries = self.dot_queries.wrapping_add(1);
        } else {
            self.udp_fallback_queries = self.udp_fallback_queries.wrapping_add(1);
        }
        (txid, len)
    }

    /// Encodes an RFC 7858 DNS-over-TLS (`DoT`) 2-byte length-prefixed query frame.
    pub fn build_dot_query_frame(
        &mut self,
        out: &mut [u8],
        host: &[u8],
        dot_server_ip: [u8; 4],
        now_us: u64,
        entropy: u16,
    ) -> (u16, usize) {
        if out.len() < 16 {
            return (0, 0);
        }
        let (txid, qlen) = self.build_query_msg(
            &mut out[2..],
            host,
            dot_server_ip,
            DNS_DOT_PORT,
            now_us,
            entropy,
            true,
        );
        if qlen == 0 || qlen > u16::MAX as usize {
            return (0, 0);
        }
        out[0..2].copy_from_slice(&(qlen as u16).to_be_bytes());
        (txid, 2 + qlen)
    }

    /// Parses and authenticates a DoT (length-prefixed) DNS response.
    pub fn on_dot_response(&mut self, dot_payload: &[u8], server_ip: [u8; 4], now_us: u64) -> Option<[u8; 4]> {
        if dot_payload.len() < 14 {
            return None;
        }
        let msg_len = u16::from_be_bytes([dot_payload[0], dot_payload[1]]) as usize;
        if 2 + msg_len > dot_payload.len() {
            return None;
        }
        self.on_authenticated_response(&dot_payload[2..2 + msg_len], server_ip, DNS_DOT_PORT, true, now_us)
    }

    /// Parses and authenticates a UDP port 53 fallback response (checks TxID, server IP, dst port).
    pub fn on_udp_response(
        &mut self,
        msg: &[u8],
        server_ip: [u8; 4],
        dst_port: u16,
        now_us: u64,
    ) -> Option<[u8; 4]> {
        self.on_authenticated_response(msg, server_ip, dst_port, false, now_us)
    }

    fn on_authenticated_response(
        &mut self,
        msg: &[u8],
        server_ip: [u8; 4],
        dst_port: u16,
        via_dot: bool,
        now_us: u64,
    ) -> Option<[u8; 4]> {
        let (txid, ip, ttl) = parse_dns_a_response(msg)?;
        let mut matched_idx = None;
        let mut i = 0usize;
        while i < DNS_PENDING_SIZE {
            let p = &self.pending[i];
            if p.valid
                && p.txid == txid
                && p.server_ip == server_ip
                && (via_dot || p.src_port == dst_port)
            {
                matched_idx = Some(i);
                break;
            }
            i += 1;
        }
        let idx = matched_idx?;
        let mut host = [0u8; DNS_MAX_NAME_LEN];
        let hlen = self.pending[idx].host_len as usize;
        host[..hlen].copy_from_slice(&self.pending[idx].host[..hlen]);
        self.pending[idx].valid = false;
        self.insert(&host[..hlen], ip, ttl, now_us, via_dot);
        Some(ip)
    }
}

pub fn encode_dns_query(out: &mut [u8], txid: u16, host: &[u8]) -> usize {
    if host.is_empty() || host.len() > DNS_MAX_NAME_LEN || out.len() < 12 + host.len() + 6 {
        return 0;
    }
    out[0..2].copy_from_slice(&txid.to_be_bytes());
    out[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out[6..12].fill(0);
    let mut o = 12usize;
    let mut label_start = o;
    o += 1;
    let mut label_len = 0usize;
    for &b in host {
        if b == b'.' {
            if label_len == 0 || label_len > 63 {
                return 0;
            }
            out[label_start] = label_len as u8;
            label_start = o;
            o += 1;
            label_len = 0;
        } else {
            if o >= out.len() - 5 || label_len >= 63 {
                return 0;
            }
            out[o] = b;
            o += 1;
            label_len += 1;
        }
    }
    if label_len == 0 || label_len > 63 {
        return 0;
    }
    out[label_start] = label_len as u8;
    out[o] = 0;
    o += 1;
    out[o..o + 2].copy_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    out[o + 2..o + 4].copy_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    o + 4
}

fn skip_dns_name(msg: &[u8], mut off: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while jumps < 64 {
        if off >= msg.len() {
            return None;
        }
        let b = msg[off];
        if b == 0 {
            return Some(off + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if off + 2 > msg.len() {
                return None;
            }
            return Some(off + 2);
        }
        if (b & 0xC0) != 0 {
            return None; // reserved label type
        }
        let step = 1usize + (b as usize);
        if off + step > msg.len() {
            return None;
        }
        off += step;
        jumps += 1;
    }
    None
}

pub fn parse_dns_a_response(msg: &[u8]) -> Option<(u16, [u8; 4], u32)> {
    if msg.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return None; // must be response with RCODE=NOERROR
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12usize;
    let mut q = 0usize;
    while q < qdcount {
        off = skip_dns_name(msg, off)?;
        if off + 4 > msg.len() {
            return None;
        }
        off += 4;
        q += 1;
    }
    let mut a = 0usize;
    while a < ancount {
        off = skip_dns_name(msg, off)?;
        if off + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rclass = u16::from_be_bytes([msg[off + 2], msg[off + 3]]);
        let ttl = u32::from_be_bytes([msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some((txid, [msg[off], msg[off + 1], msg[off + 2], msg[off + 3]], ttl));
        }
        off += rdlen;
        a += 1;
    }
    None
}

// ---------------- Neighbor Tables (ARP + IPv6 NDP) ----------------

#[derive(Copy, Clone)]
pub struct ArpEntry {
    pub valid: bool,
    pub ip: [u8; 4],
    pub mac: [u8; 6],
}

impl ArpEntry {
    pub const EMPTY: Self = Self {
        valid: false,
        ip: [0; 4],
        mac: [0; 6],
    };
}

#[derive(Copy, Clone)]
pub struct NdpEntry {
    pub valid: bool,
    pub ip6: [u8; 16],
    pub mac: [u8; 6],
}

impl NdpEntry {
    pub const EMPTY: Self = Self {
        valid: false,
        ip6: [0; 16],
        mac: [0; 6],
    };
}

/// Parses an ASCII dotted-quad IPv4 literal if `host` is already a numeric IP.
pub fn parse_ipv4_literal(s: &[u8]) -> Option<[u8; 4]> {
    let mut parts = [0u8; 4];
    let mut p_idx = 0usize;
    let mut acc = 0u16;
    let mut digits = 0usize;
    for &b in s {
        if b == b'.' {
            if digits == 0 || p_idx >= 3 {
                return None;
            }
            parts[p_idx] = acc as u8;
            p_idx += 1;
            acc = 0;
            digits = 0;
        } else if b.is_ascii_digit() {
            acc = acc * 10 + (b - b'0') as u16;
            if acc > 255 {
                return None;
            }
            digits += 1;
        } else {
            return None;
        }
    }
    if digits == 0 || p_idx != 3 {
        return None;
    }
    parts[3] = acc as u8;
    Some(parts)
}

#[inline]
fn eq_ascii_icase(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        let ca = if a[i] >= b'A' && a[i] <= b'Z' { a[i] + 32 } else { a[i] };
        let cb = if b[i] >= b'A' && b[i] <= b'Z' { b[i] + 32 } else { b[i] };
        if ca != cb {
            return false;
        }
        i += 1;
    }
    true
}
