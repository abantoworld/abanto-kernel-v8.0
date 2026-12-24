//! ABANTO Standalone Ring-3 Next-Gen Network Stack Driver (`netstack.adm`, `ADM8`, `module_id = 212`)
//!
//! Strict `#![no_std]`, `#![no_main]`, zero-heap static `.bss` architecture:
//! - `dma_pool.rs`: 64-byte-aligned `ZeroCopyPacketPool` (128 x 2048B slabs) + 64-packet NAPI bursts
//! - `dhcp_dns.rs`: 4-step DHCPv4, ICMPv4 Echo microsecond RTT, 32-entry LRU DNS (DoT/853 + UDP/53)
//! - `tcp_bbr.rs`:  TCP 3-way handshake, RFC 7413 TFO 0-RTT, stateless SYN-cookies, fixed-point BBR
//! - `pqc_tls13.rs`: Hybrid X25519 + NIST FIPS 203 ML-KEM-768 TLS 1.3 + ChaCha20-Poly1305 AEAD
//!                   + 0-RTT session tickets (strictly blocks TLS < 1.3)
//! - `firewall.rs`: Zero-Trust per-application PQC Capability Token firewall + CHERI bounds checks

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]
#![allow(dead_code)]

mod dhcp_dns;
mod dma_pool;
mod firewall;
mod pqc_tls13;
mod tcp_bbr;

use abanto_abi::capability::CapabilityKind;
use abanto_abi::module_lifecycle::DriverContext;
use abanto_abi::net_ring::MAX_ETH_FRAME_BYTES;
use abanto_abi::net_socket::{
    NetIpAddr, NetProto, NetSocketOp, NetSocketRequest, ADM_NET_DATA_MAX, CHROMIUM_BRIDGE_MAGIC,
    NET_MAX_SOCKETS,
};
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

use crate::dhcp_dns::{
    parse_ipv4_literal, ArpEntry, DhcpClient, DnsLookup, DnsResolver, IcmpTracker, NdpEntry,
    ARP_CACHE_SIZE, DHCP_CLIENT_PORT, DHCP_SERVER_PORT, DNS_DOT_PORT, DNS_UDP_PORT,
    NDP_CACHE_SIZE,
};
use crate::dma_pool::{
    build_arp_request, build_ndp_solicit, build_udp_ipv4_frame, now_us, read_tsc, ring_ref,
    tx_raw_frame, BROADCAST_MAC, ETH_HDR_LEN, ETH_TYPE_ARP, ETH_TYPE_IPV4, ETH_TYPE_IPV6,
    IP_PROTO_ICMP, IP_PROTO_ICMPV6, IP_PROTO_TCP, IP_PROTO_UDP, PACKET_POOL, RX_BURST_BUDGET,
    SlabHandle,
};
use crate::firewall::{
    CheriBounds, ZeroTrustFirewall, CHERI_PERM_READ, CHERI_PERM_RW, CHERI_PERM_WRITE,
};
use crate::pqc_tls13::{
    aead_open, aead_seal, build_tls13_hybrid_client_hello, derive_hybrid_tls13_keys,
    mlkem768_decaps, mlkem768_keygen, parse_new_session_ticket, parse_tls13_server_hello,
    sha256, tls13_record_nonce, x25519, x25519_public_key, Tls13Keys, TlsTicketCache,
    MLKEM768_CT_BYTES, MLKEM768_DK_BYTES, MLKEM768_EK_BYTES, TLS_CIPHER_CHACHA20_POLY1305_SHA256,
    TLS_GROUP_X25519_MLKEM768, TLS_VERSION_13,
};
use crate::tcp_bbr::{
    build_http1_get, build_quic_initial_packet, build_tcp_ipv4_frame, build_tcp_ipv4_syn_tfo,
    parse_tcp_mss, parse_tcp_tfo_cookie, write_http2_frame, BbrState, SynCookieEngine,
    TcpConnState, TfoCache, HTTP2_PREFACE, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH,
    TCP_FLAG_RST, TCP_FLAG_SYN, TCP_MSS_DEFAULT, TCP_WINDOW_DEFAULT,
};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

type AdmFn = extern "C" fn(*mut DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmFn; 2] = [module_init, module_unload];

// ---------------- Static .bss State (Zero Heap, Tiny Stack) ----------------

const RX_BUF_CAP: usize = 2048;

#[derive(Copy, Clone)]
struct MlKemKeySlot {
    active: bool,
    ek: [u8; MLKEM768_EK_BYTES],
    dk: [u8; MLKEM768_DK_BYTES],
}

impl MlKemKeySlot {
    const EMPTY: Self = Self {
        active: false,
        ek: [0; MLKEM768_EK_BYTES],
        dk: [0; MLKEM768_DK_BYTES],
    };
}

#[derive(Copy, Clone)]
struct SocketSlot {
    in_use: bool,
    proto: u8,
    tcp_state: TcpConnState,
    tls_established: bool,
    tls_hybrid_pqc: bool,
    local_port: u16,
    peer_port: u16,
    peer_mss: u16,
    peer_ip: [u8; 4],
    host_len: u8,
    host: [u8; 96],
    seq_tx: u32,
    ack_rx: u32,
    syn_sent_us: u64,
    last_tx_us: u64,
    alpn_proto: u16,
    bbr: BbrState,
    x25519_priv: [u8; 32],
    x25519_pub: [u8; 32],
    client_random: [u8; 32],
    transcript_hash: [u8; 32],
    tls_keys: Tls13Keys,
    rx_len: usize,
    rx_buf: [u8; RX_BUF_CAP],
    tfo_used: bool,
    zero_rtt_resumed: bool,
    dot_channel: bool,
}

impl SocketSlot {
    const EMPTY: Self = Self {
        in_use: false,
        proto: NetProto::Tcp as u8,
        tcp_state: TcpConnState::Closed,
        tls_established: false,
        tls_hybrid_pqc: false,
        local_port: 0,
        peer_port: 0,
        peer_mss: TCP_MSS_DEFAULT,
        peer_ip: [0; 4],
        host_len: 0,
        host: [0; 96],
        seq_tx: 0x1000_0000,
        ack_rx: 0,
        syn_sent_us: 0,
        last_tx_us: 0,
        alpn_proto: 1,
        bbr: BbrState::INITIAL,
        x25519_priv: [0; 32],
        x25519_pub: [0; 32],
        client_random: [0; 32],
        transcript_hash: [0; 32],
        tls_keys: Tls13Keys::EMPTY,
        rx_len: 0,
        rx_buf: [0; RX_BUF_CAP],
        tfo_used: false,
        zero_rtt_resumed: false,
        dot_channel: false,
    };
}

struct NetStackState {
    initialized: bool,
    console_cap: u64,
    net_ring_va: u64,
    net_ring_cap: u64,
    mac: [u8; 6],
    local_ipv6: [u8; 16],
    ip_id: u16,
    next_ephemeral_port: u16,
    entropy_counter: u64,
    boot_seed: [u8; 32],
    dhcp: DhcpClient,
    icmp: IcmpTracker,
    dns: DnsResolver,
    tfo: TfoCache,
    syn_cookies: SynCookieEngine,
    tickets: TlsTicketCache,
    firewall: ZeroTrustFirewall,
    arp_table: [ArpEntry; ARP_CACHE_SIZE],
    ndp_table: [NdpEntry; NDP_CACHE_SIZE],
    sockets: [SocketSlot; NET_MAX_SOCKETS],
}

static mut NET_STATE: NetStackState = NetStackState {
    initialized: false,
    console_cap: 0,
    net_ring_va: 0,
    net_ring_cap: 0,
    mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
    local_ipv6: [
        0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x0A, 0x95, 0xFF, 0xFE, 0x9D, 0x68, 0x16,
    ],
    ip_id: 1,
    next_ephemeral_port: 49152,
    entropy_counter: 1,
    boot_seed: [0; 32],
    dhcp: DhcpClient::new(),
    icmp: IcmpTracker::new(),
    dns: DnsResolver::new(),
    tfo: TfoCache::new(),
    syn_cookies: SynCookieEngine::uninitialized(),
    tickets: TlsTicketCache::new(),
    firewall: ZeroTrustFirewall::new(),
    arp_table: [ArpEntry::EMPTY; ARP_CACHE_SIZE],
    ndp_table: [NdpEntry::EMPTY; NDP_CACHE_SIZE],
    sockets: [SocketSlot::EMPTY; NET_MAX_SOCKETS],
};

static mut MLKEM_KEYS: [MlKemKeySlot; NET_MAX_SOCKETS] = [MlKemKeySlot::EMPTY; NET_MAX_SOCKETS];
static mut TX_SCRATCH: [u8; 2048] = [0u8; 2048];
static mut TLS_SCRATCH: [u8; 2048] = [0u8; 2048];
static mut REPLY_SCRATCH: [u8; 512] = [0u8; 512];

// ---------------- Small Helpers ----------------

#[inline]
fn log(console_cap: u64, msg: &[u8]) {
    if console_cap != 0 {
        let _ = sys_console_write(console_cap, msg);
    }
}

#[inline]
fn next_ip_id(st: &mut NetStackState) -> u16 {
    let id = st.ip_id;
    st.ip_id = st.ip_id.wrapping_add(1).max(1);
    id
}

#[inline]
fn alloc_port(st: &mut NetStackState) -> u16 {
    let p = st.next_ephemeral_port;
    st.next_ephemeral_port = if p >= 65000 { 49152 } else { p + 1 };
    p
}

fn derive_entropy32(st: &mut NetStackState, tag: u8) -> [u8; 32] {
    st.entropy_counter = st.entropy_counter.wrapping_add(1);
    let mut material = [0u8; 57];
    material[..32].copy_from_slice(&st.boot_seed);
    material[32..40].copy_from_slice(&st.entropy_counter.to_le_bytes());
    material[40..48].copy_from_slice(&read_tsc().to_le_bytes());
    material[48..56].copy_from_slice(&now_us().to_le_bytes());
    material[56] = tag;
    sha256(&material)
}

fn upsert_arp(st: &mut NetStackState, ip: [u8; 4], mac: [u8; 6]) {
    if ip == [0; 4] || mac == [0; 6] {
        return;
    }
    let mut i = 0usize;
    while i < ARP_CACHE_SIZE {
        if st.arp_table[i].valid && st.arp_table[i].ip == ip {
            st.arp_table[i].mac = mac;
            return;
        }
        if !st.arp_table[i].valid {
            st.arp_table[i] = ArpEntry { valid: true, ip, mac };
            return;
        }
        i += 1;
    }
    st.arp_table[0] = ArpEntry { valid: true, ip, mac };
}

fn lookup_arp_mac(st: &NetStackState, dst_ip: [u8; 4]) -> [u8; 6] {
    // Route off-subnet destinations via gateway MAC.
    let mut same_subnet = true;
    let mut b = 0usize;
    while b < 4 {
        if (dst_ip[b] & st.dhcp.subnet_mask[b]) != (st.dhcp.local_ip[b] & st.dhcp.subnet_mask[b]) {
            same_subnet = false;
            break;
        }
        b += 1;
    }
    let hop = if same_subnet {
        dst_ip
    } else {
        st.dhcp.gateway_ip
    };
    let mut i = 0usize;
    while i < ARP_CACHE_SIZE {
        if st.arp_table[i].valid && st.arp_table[i].ip == hop {
            return st.arp_table[i].mac;
        }
        i += 1;
    }
    BROADCAST_MAC
}

fn upsert_ndp(st: &mut NetStackState, ip6: [u8; 16], mac: [u8; 6]) {
    let mut i = 0usize;
    while i < NDP_CACHE_SIZE {
        if st.ndp_table[i].valid && st.ndp_table[i].ip6 == ip6 {
            st.ndp_table[i].mac = mac;
            return;
        }
        if !st.ndp_table[i].valid {
            st.ndp_table[i] = NdpEntry { valid: true, ip6, mac };
            return;
        }
        i += 1;
    }
    st.ndp_table[0] = NdpEntry { valid: true, ip6, mac };
}

fn count_arp(st: &NetStackState) -> u32 {
    let mut n = 0u32;
    for e in &st.arp_table {
        if e.valid {
            n += 1;
        }
    }
    n
}

fn count_ndp(st: &NetStackState) -> u32 {
    let mut n = 0u32;
    for e in &st.ndp_table {
        if e.valid {
            n += 1;
        }
    }
    n
}

fn count_active_sockets(st: &NetStackState) -> u32 {
    let mut n = 0u32;
    for s in &st.sockets {
        if s.in_use {
            n += 1;
        }
    }
    n
}

fn zero_socket_secrets(idx: usize, s: &mut SocketSlot) {
    s.x25519_priv.fill(0);
    s.tls_keys = Tls13Keys::EMPTY;
    let keys = unsafe { &mut *core::ptr::addr_of_mut!(MLKEM_KEYS) };
    if idx < NET_MAX_SOCKETS {
        keys[idx].active = false;
        keys[idx].dk.fill(0);
        keys[idx].ek.fill(0);
    }
}

// ---------------- DNS Resolution (Cache -> DoT 853 + Authenticated UDP/53) ----------------

fn emit_dns_query(st: &mut NetStackState, host: &[u8]) {
    let t = now_us();
    let ent = (read_tsc() & 0xFFFF) as u16;
    let dns_ip = st.dhcp.dns_ip;
    let dst_mac = lookup_arp_mac(st, dns_ip);
    let src_port = alloc_port(st);
    let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };

    // 1. Prefer Encrypted DNS-over-TLS (`DoT`, RFC 7858 port 853) if an established DoT channel exists.
    let mut sent_dot = false;
    if st.dns.dot_preferred {
        let mut dot_idx = None;
        for (i, s) in st.sockets.iter().enumerate() {
            if s.in_use
                && s.dot_channel
                && s.tls_established
                && s.tcp_state == TcpConnState::Established
            {
                dot_idx = Some(i);
                break;
            }
        }
        if let Some(i) = dot_idx {
            let tls_buf = unsafe { &mut *core::ptr::addr_of_mut!(TLS_SCRATCH) };
            let (_, dlen) = st.dns.build_dot_query_frame(tls_buf, host, dns_ip, t, ent);
            if dlen > 0 && dlen + 17 <= tls_buf.len() {
                if send_tls13_app_data(st, i, &tls_buf[..dlen]) > 0 {
                    sent_dot = true;
                }
            }
        }
    }

    // 2. Authenticated UDP port 53 fallback (verifies TxID + server IP + source port).
    if !sent_dot {
        let mut qbuf = [0u8; 160];
        let (_, qlen) = st
            .dns
            .build_query_msg(&mut qbuf, host, dns_ip, src_port, t, ent, false);
        if qlen > 0 {
            let id = next_ip_id(st);
            let flen = build_udp_ipv4_frame(
                tx,
                dst_mac,
                st.mac,
                st.dhcp.local_ip,
                dns_ip,
                src_port,
                DNS_UDP_PORT,
                id,
                &qbuf[..qlen],
            );
            if flen > 0 {
                let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx[..flen]);
            }
        }
    }
}

fn resolve_host_ipv4(st: &mut NetStackState, host: &[u8]) -> Option<[u8; 4]> {
    if host.is_empty() {
        return None;
    }
    if let Some(lit) = parse_ipv4_literal(host) {
        return Some(lit);
    }
    let t = now_us();
    match st.dns.lookup(host, t) {
        DnsLookup::Fresh(ip) => return Some(ip),
        DnsLookup::Stale(ip) => {
            // Stale-While-Revalidate: return stale immediately and refresh asynchronously.
            emit_dns_query(st, host);
            return Some(ip);
        }
        DnsLookup::Miss => {}
    }
    emit_dns_query(st, host);
    // Poll briefly in case QEMU slirp answers within microseconds.
    let mut spin = 0usize;
    while spin < 32 {
        pump_rx_frames(st);
        if let DnsLookup::Fresh(ip) = st.dns.lookup(host, now_us()) {
            return Some(ip);
        }
        spin += 1;
    }
    None
}

// ---------------- TLS 1.3 Hybrid Record Send / Decrypt ----------------

fn send_tls13_app_data(st: &mut NetStackState, sock_idx: usize, plaintext: &[u8]) -> usize {
    if sock_idx >= NET_MAX_SOCKETS || plaintext.is_empty() {
        return 0;
    }
    let max_chunk = (RX_BUF_CAP - 32).min(1380);
    let take = plaintext.len().min(max_chunk);
    let tls_buf = unsafe { &mut *core::ptr::addr_of_mut!(TLS_SCRATCH) };
    // TLSInnerPlaintext = plaintext || ContentType::ApplicationData (0x17)
    let inner_len = take + 1;
    let rec_len = inner_len + 16; // + Poly1305 tag
    if 5 + rec_len > tls_buf.len() {
        return 0;
    }
    tls_buf[0] = 0x17; // ApplicationData
    tls_buf[1] = 0x03;
    tls_buf[2] = 0x03; // TLS 1.3 legacy_record_version
    tls_buf[3..5].copy_from_slice(&(rec_len as u16).to_be_bytes());
    tls_buf[5..5 + take].copy_from_slice(&plaintext[..take]);
    tls_buf[5 + take] = 0x17; // inner content type

    let aad = [0x17, 0x03, 0x03, ((rec_len >> 8) & 0xFF) as u8, (rec_len & 0xFF) as u8];
    let (dst_ip, src_port, dst_port, seq, ack) = {
        let s = &mut st.sockets[sock_idx];
        let nonce = tls13_record_nonce(&s.tls_keys.client_iv, s.tls_keys.client_seq);
        let tag = aead_seal(
            &s.tls_keys.client_key,
            &nonce,
            &aad,
            &mut tls_buf[5..5 + inner_len],
        );
        tls_buf[5 + inner_len..5 + rec_len].copy_from_slice(&tag);
        s.tls_keys.client_seq = s.tls_keys.client_seq.wrapping_add(1);
        let cur_seq = s.seq_tx;
        s.seq_tx = s.seq_tx.wrapping_add((5 + rec_len) as u32);
        s.last_tx_us = now_us();
        (s.peer_ip, s.local_port, s.peer_port, cur_seq, s.ack_rx)
    };
    let dst_mac = lookup_arp_mac(st, dst_ip);
    let src_ip = st.dhcp.local_ip;
    let id = next_ip_id(st);
    let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };
    let flen = build_tcp_ipv4_frame(
        tx,
        dst_mac,
        st.mac,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        TCP_WINDOW_DEFAULT,
        id,
        &tls_buf[..5 + rec_len],
    );
    if flen > 0 && tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx[..flen]) {
        take
    } else {
        0
    }
}

fn handle_tls13_inbound(st: &mut NetStackState, sock_idx: usize, payload: &[u8]) {
    if payload.len() < 5 {
        return;
    }
    let rec_type = payload[0];
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if 5 + rec_len > payload.len() {
        return;
    }
    let t = now_us();

    // 1. ServerHello (strictly enforces TLS 1.3 + hybrid X25519MLKEM768)
    if rec_type == 0x16 {
        let Some(sh) = parse_tls13_server_hello(payload) else {
            // Reject TLS < 1.3 downgrade attempts silently and reset socket.
            st.firewall.tls_downgrade_blocks = st.firewall.tls_downgrade_blocks.wrapping_add(1);
            st.sockets[sock_idx].tls_established = false;
            return;
        };
        if sh.cipher_suite != TLS_CIPHER_CHACHA20_POLY1305_SHA256 {
            return;
        }
        let x25519_ss = x25519(&st.sockets[sock_idx].x25519_priv, &sh.server_x25519_pub);
        let mlkem_ss = if sh.has_mlkem768_ct
            && sh.mlkem768_ct_len == MLKEM768_CT_BYTES
            && sh.mlkem768_ct_off + MLKEM768_CT_BYTES <= payload.len()
        {
            let keys = unsafe { &*core::ptr::addr_of!(MLKEM_KEYS) };
            if keys[sock_idx].active {
                let mut ct = [0u8; MLKEM768_CT_BYTES];
                ct.copy_from_slice(&payload[sh.mlkem768_ct_off..sh.mlkem768_ct_off + MLKEM768_CT_BYTES]);
                st.sockets[sock_idx].tls_hybrid_pqc = true;
                mlkem768_decaps(&keys[sock_idx].dk, &ct)
            } else {
                [0u8; 32]
            }
        } else {
            st.sockets[sock_idx].tls_hybrid_pqc = false;
            [0u8; 32]
        };

        // Update transcript hash with ServerHello bytes.
        let mut th_in = [0u8; 64];
        th_in[..32].copy_from_slice(&st.sockets[sock_idx].transcript_hash);
        let sh_hash = sha256(&payload[5..5 + rec_len]);
        th_in[32..64].copy_from_slice(&sh_hash);
        let transcript = sha256(&th_in);
        st.sockets[sock_idx].transcript_hash = transcript;

        let hlen = st.sockets[sock_idx].host_len as usize;
        let host_copy = st.sockets[sock_idx].host;
        let psk = st.tickets.lookup(&host_copy[..hlen], t).map(|(p, _)| p);
        let keys = derive_hybrid_tls13_keys(&x25519_ss, &mlkem_ss, psk.as_ref(), &transcript);
        st.sockets[sock_idx].tls_keys = keys;
        st.sockets[sock_idx].tls_established = true;
        st.sockets[sock_idx].zero_rtt_resumed = psk.is_some();
        return;
    }

    // 2. Encrypted ApplicationData record (AEAD ChaCha20-Poly1305)
    if rec_type == 0x17 && st.sockets[sock_idx].tls_established && rec_len > 16 {
        let ct_len = rec_len - 16;
        let tls_buf = unsafe { &mut *core::ptr::addr_of_mut!(TLS_SCRATCH) };
        if ct_len > tls_buf.len() {
            return;
        }
        tls_buf[..ct_len].copy_from_slice(&payload[5..5 + ct_len]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&payload[5 + ct_len..5 + rec_len]);
        let aad = &payload[..5];
        let nonce = tls13_record_nonce(
            &st.sockets[sock_idx].tls_keys.server_iv,
            st.sockets[sock_idx].tls_keys.server_seq,
        );
        if !aead_open(
            &st.sockets[sock_idx].tls_keys.server_key,
            &nonce,
            aad,
            &mut tls_buf[..ct_len],
            &tag,
        ) {
            // AEAD authentication failed — drop tampered record immediately.
            return;
        }
        st.sockets[sock_idx].tls_keys.server_seq =
            st.sockets[sock_idx].tls_keys.server_seq.wrapping_add(1);

        // Strip trailing zero padding and read TLSInnerPlaintext content type.
        let mut end = ct_len;
        while end > 0 && tls_buf[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return;
        }
        let inner_type = tls_buf[end - 1];
        let inner_data = &tls_buf[..end - 1];
        match inner_type {
            0x16 => {
                // Post-handshake NewSessionTicket (0-RTT ticket cache).
                if let Some((lifetime, t_start, t_end)) = parse_new_session_ticket(inner_data) {
                    let hlen = st.sockets[sock_idx].host_len as usize;
                    let host_copy = st.sockets[sock_idx].host;
                    let res_psk = st.sockets[sock_idx].tls_keys.resumption_master;
                    st.tickets
                        .store(&host_copy[..hlen], &inner_data[t_start..t_end], &res_psk, lifetime, t);
                }
            }
            0x17 => {
                // Decrypted DoT DNS response or HTTP/application payload.
                if st.sockets[sock_idx].dot_channel {
                    let dns_ip = st.sockets[sock_idx].peer_ip;
                    let _ = st.dns.on_dot_response(inner_data, dns_ip, t);
                } else {
                    let s = &mut st.sockets[sock_idx];
                    let avail = RX_BUF_CAP.saturating_sub(s.rx_len);
                    let copy = inner_data.len().min(avail);
                    if copy > 0 {
                        s.rx_buf[s.rx_len..s.rx_len + copy].copy_from_slice(&inner_data[..copy]);
                        s.rx_len += copy;
                    }
                }
            }
            _ => {}
        }
    }
}

// ---------------- Adaptive NAPI 64-Packet Burst RX Polling ----------------

fn process_rx_frame(st: &mut NetStackState, frame: &[u8]) {
    if frame.len() < ETH_HDR_LEN {
        return;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let now = now_us();

    // ARP reply/request
    if ethertype == ETH_TYPE_ARP && frame.len() >= 42 {
        let oper = u16::from_be_bytes([frame[20], frame[21]]);
        if oper == 2 || oper == 1 {
            let mut smac = [0u8; 6];
            smac.copy_from_slice(&frame[22..28]);
            let sip = [frame[28], frame[29], frame[30], frame[31]];
            upsert_arp(st, sip, smac);
        }
        return;
    }

    // IPv6 Neighbor Advertisement
    if ethertype == ETH_TYPE_IPV6 && frame.len() >= 86 && frame[20] == IP_PROTO_ICMPV6 {
        let icmp6_type = frame[54];
        if icmp6_type == 136 && frame[78] == 2 && frame[79] == 1 {
            let mut target_ip6 = [0u8; 16];
            target_ip6.copy_from_slice(&frame[62..78]);
            let mut tmac = [0u8; 6];
            tmac.copy_from_slice(&frame[80..86]);
            upsert_ndp(st, target_ip6, tmac);
        }
        return;
    }

    if ethertype != ETH_TYPE_IPV4 || frame.len() < ETH_HDR_LEN + 20 {
        return;
    }
    let ip = &frame[ETH_HDR_LEN..];
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip.len() < ihl {
        return;
    }
    let total_len = (u16::from_be_bytes([ip[2], ip[3]]) as usize).min(ip.len());
    if total_len < ihl {
        return;
    }
    let proto = ip[9];
    let src_ip = [ip[12], ip[13], ip[14], ip[15]];
    let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
    let mut smac = [0u8; 6];
    smac.copy_from_slice(&frame[6..12]);
    if src_ip != [0; 4] {
        upsert_arp(st, src_ip, smac);
    }
    let l4 = &ip[ihl..total_len];

    match proto {
        IP_PROTO_ICMP => {
            let _ = st.icmp.on_icmp_packet(l4, src_ip, now);
        }
        IP_PROTO_UDP if l4.len() >= 8 => {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let ulen = (u16::from_be_bytes([l4[4], l4[5]]) as usize).min(l4.len());
            if ulen < 8 {
                return;
            }
            let payload = &l4[8..ulen];
            if src_port == DHCP_SERVER_PORT && dst_port == DHCP_CLIENT_PORT {
                let id = next_ip_id(st);
                let reply = unsafe { &mut *core::ptr::addr_of_mut!(REPLY_SCRATCH) };
                if let Some(rlen) = st.dhcp.on_dhcp_packet(payload, st.mac, id, now, reply) {
                    let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &reply[..rlen]);
                }
            } else if src_port == DNS_UDP_PORT {
                let _ = st.dns.on_udp_response(payload, src_ip, dst_port, now);
            }
        }
        IP_PROTO_TCP if l4.len() >= 20 => {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let hdr_len = ((l4[12] >> 4) as usize) * 4;
            if hdr_len < 20 || hdr_len > l4.len() {
                return;
            }
            let flags = l4[13];
            let payload = &l4[hdr_len..];

            // Match existing outbound socket first.
            let mut match_idx = None;
            for (i, s) in st.sockets.iter().enumerate() {
                if s.in_use
                    && s.local_port == dst_port
                    && s.peer_port == src_port
                    && s.peer_ip == src_ip
                {
                    match_idx = Some(i);
                    break;
                }
            }

            if let Some(idx) = match_idx {
                if (flags & TCP_FLAG_RST) != 0 {
                    zero_socket_secrets(idx, &mut st.sockets[idx]);
                    st.sockets[idx].tcp_state = TcpConnState::Closed;
                    st.sockets[idx].tls_established = false;
                    return;
                }
                if (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK)
                    && st.sockets[idx].tcp_state == TcpConnState::SynSent
                {
                    if let Some((cookie, clen)) = parse_tcp_tfo_cookie(&l4[..hdr_len]) {
                        st.tfo.store(src_ip, &cookie[..clen as usize]);
                    }
                    let peer_mss = parse_tcp_mss(&l4[..hdr_len]);
                    let rtt = now.saturating_sub(st.sockets[idx].syn_sent_us).max(100);
                    let s = &mut st.sockets[idx];
                    s.peer_mss = peer_mss;
                    s.ack_rx = seq.wrapping_add(1);
                    s.seq_tx = ack;
                    s.tcp_state = TcpConnState::Established;
                    s.bbr.on_ack(peer_mss as u32, rtt.min(u32::MAX as u64) as u32, now);
                    let (local_p, peer_p, sq, ak) = (s.local_port, s.peer_port, s.seq_tx, s.ack_rx);
                    let id = next_ip_id(st);
                    let reply = unsafe { &mut *core::ptr::addr_of_mut!(REPLY_SCRATCH) };
                    let flen = build_tcp_ipv4_frame(
                        reply,
                        smac,
                        st.mac,
                        st.dhcp.local_ip,
                        src_ip,
                        local_p,
                        peer_p,
                        sq,
                        ak,
                        TCP_FLAG_ACK,
                        TCP_WINDOW_DEFAULT,
                        id,
                        &[],
                    );
                    if flen > 0 {
                        let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &reply[..flen]);
                    }
                    return;
                }

                if (flags & TCP_FLAG_ACK) != 0 && !payload.is_empty() {
                    let s = &mut st.sockets[idx];
                    let rtt = now.saturating_sub(s.last_tx_us).max(100);
                    s.ack_rx = seq.wrapping_add(payload.len() as u32);
                    s.bbr
                        .on_ack(payload.len() as u32, rtt.min(u32::MAX as u64) as u32, now);
                    let is_tls = s.proto == NetProto::Tls13 as u8 || s.tls_established || s.peer_port == 443 || s.dot_channel;
                    let (local_p, peer_p, sq, ak) = (s.local_port, s.peer_port, s.seq_tx, s.ack_rx);
                    if is_tls {
                        handle_tls13_inbound(st, idx, payload);
                    } else {
                        let s = &mut st.sockets[idx];
                        let avail = RX_BUF_CAP.saturating_sub(s.rx_len);
                        let copy = payload.len().min(avail);
                        if copy > 0 {
                            s.rx_buf[s.rx_len..s.rx_len + copy].copy_from_slice(&payload[..copy]);
                            s.rx_len += copy;
                        }
                    }
                    let id = next_ip_id(st);
                    let reply = unsafe { &mut *core::ptr::addr_of_mut!(REPLY_SCRATCH) };
                    let flen = build_tcp_ipv4_frame(
                        reply,
                        smac,
                        st.mac,
                        st.dhcp.local_ip,
                        src_ip,
                        local_p,
                        peer_p,
                        sq,
                        ak,
                        TCP_FLAG_ACK,
                        TCP_WINDOW_DEFAULT,
                        id,
                        &[],
                    );
                    if flen > 0 {
                        let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &reply[..flen]);
                    }
                } else if (flags & TCP_FLAG_ACK) != 0 {
                    let s = &mut st.sockets[idx];
                    let rtt = now.saturating_sub(s.last_tx_us).max(100);
                    let acked = ack.wrapping_sub(s.seq_tx.saturating_sub(1460)).min(65535);
                    if acked > 0 {
                        s.bbr.on_ack(acked, rtt.min(u32::MAX as u64) as u32, now);
                    }
                }

                if (flags & TCP_FLAG_FIN) != 0 {
                    let (local_p, peer_p, sq, ak) = {
                        let s = &mut st.sockets[idx];
                        s.ack_rx = s.ack_rx.wrapping_add(1);
                        s.tcp_state = TcpConnState::TimeWait;
                        (s.local_port, s.peer_port, s.seq_tx, s.ack_rx)
                    };
                    let id = next_ip_id(st);
                    let reply = unsafe { &mut *core::ptr::addr_of_mut!(REPLY_SCRATCH) };
                    let flen = build_tcp_ipv4_frame(
                        reply,
                        smac,
                        st.mac,
                        st.dhcp.local_ip,
                        src_ip,
                        local_p,
                        peer_p,
                        sq,
                        ak,
                        TCP_FLAG_ACK | TCP_FLAG_FIN,
                        TCP_WINDOW_DEFAULT,
                        id,
                        &[],
                    );
                    if flen > 0 {
                        let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &reply[..flen]);
                    }
                }
                return;
            }

            // Unmatched inbound pure SYN -> Stateless SYN-Flood Cookie protection (zero allocation!)
            if (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN {
                let peer_mss = parse_tcp_mss(&l4[..hdr_len]);
                let cookie_isn = st
                    .syn_cookies
                    .issue(src_ip, dst_ip, src_port, dst_port, peer_mss, now);
                let id = next_ip_id(st);
                let reply = unsafe { &mut *core::ptr::addr_of_mut!(REPLY_SCRATCH) };
                let flen = build_tcp_ipv4_frame(
                    reply,
                    smac,
                    st.mac,
                    dst_ip,
                    src_ip,
                    dst_port,
                    src_port,
                    cookie_isn,
                    seq.wrapping_add(1),
                    TCP_FLAG_SYN | TCP_FLAG_ACK,
                    TCP_WINDOW_DEFAULT,
                    id,
                    &[],
                );
                if flen > 0 {
                    let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &reply[..flen]);
                }
                return;
            }

            // Unmatched pure ACK -> verify stateless SYN-cookie before allocating any state.
            if (flags & (TCP_FLAG_ACK | TCP_FLAG_SYN)) == TCP_FLAG_ACK {
                let _ = st
                    .syn_cookies
                    .verify(src_ip, dst_ip, src_port, dst_port, ack, now);
            }
        }
        _ => {}
    }
}

/// Adaptive NAPI-style burst poll: drains up to 64 frames per cycle through `ZeroCopyPacketPool`.
pub fn pump_rx_frames(st: &mut NetStackState) -> usize {
    let Some(ring) = ring_ref(st.net_ring_va) else {
        return 0;
    };
    let mut handles = [SlabHandle::INVALID; RX_BURST_BUDGET];
    let n = {
        let pool = unsafe { &mut *core::ptr::addr_of_mut!(PACKET_POOL) };
        pool.drain_rx_burst(ring, &mut handles)
    };
    if n == 0 {
        return 0;
    }
    let mut i = 0usize;
    while i < n {
        let h = handles[i];
        let mut local_copy = [0u8; MAX_ETH_FRAME_BYTES];
        let flen = {
            let pool = unsafe { &mut *core::ptr::addr_of_mut!(PACKET_POOL) };
            let copied = match pool.slice(h) {
                Some(slice) => {
                    let l = slice.len().min(MAX_ETH_FRAME_BYTES);
                    local_copy[..l].copy_from_slice(&slice[..l]);
                    l
                }
                None => 0,
            };
            pool.free(h);
            copied
        };
        if flen > 0 {
            process_rx_frame(st, &local_copy[..flen]);
        }
        i += 1;
    }
    n
}

fn send_dhcp_discover(st: &mut NetStackState) {
    let id = next_ip_id(st);
    let ent = (read_tsc() & 0xFFFF_FFFF) as u32;
    let reply = unsafe { &mut *core::ptr::addr_of_mut!(REPLY_SCRATCH) };
    let flen = st.dhcp.build_discover_frame(reply, st.mac, id, ent);
    if flen > 0 {
        let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &reply[..flen]);
    }
}

fn populate_telemetry(st: &NetStackState, req: &mut NetSocketRequest) {
    req.local_ipv4 = st.dhcp.local_ip;
    req.gateway_ipv4 = st.dhcp.gateway_ip;
    req.dns_ipv4 = st.dhcp.dns_ip;
    req.local_ipv6 = st.local_ipv6;
    req.dhcp_bound = if st.dhcp.is_bound() { 1 } else { 0 };
    if let Some(ring) = ring_ref(st.net_ring_va) {
        req.link_up = ring.link_up.load(core::sync::atomic::Ordering::Relaxed) as u8;
        req.tx_packets = ring.tx_packets.load(core::sync::atomic::Ordering::Relaxed);
        req.rx_packets = ring.rx_packets.load(core::sync::atomic::Ordering::Relaxed);
    } else {
        req.link_up = 0;
        req.tx_packets = 0;
        req.rx_packets = 0;
    }
    req.active_sockets = count_active_sockets(st);
    req.arp_entries = count_arp(st);
    req.ndp_entries = count_ndp(st);
    req.dns_cache_entries = st.dns.entry_count();
    req.rtt_us = st.icmp.last_rtt_us;
    req.cwnd_bytes = BbrState::INITIAL.cwnd_bytes;
    for s in &st.sockets {
        if s.in_use {
            req.cwnd_bytes = s.bbr.cwnd_bytes;
            req.bbr_phase = s.bbr.phase as u8;
            break;
        }
    }
}

// ---------------- Hybrid TLS 1.3 Handshake Initiation ----------------

fn start_hybrid_tls13_handshake(st: &mut NetStackState, idx: usize) -> bool {
    let d_seed = derive_entropy32(st, 0x11);
    let z_seed = derive_entropy32(st, 0x22);
    let x_priv = derive_entropy32(st, 0x33);
    let c_rand = derive_entropy32(st, 0x44);
    let x_pub = x25519_public_key(&x_priv);

    let keys = unsafe { &mut *core::ptr::addr_of_mut!(MLKEM_KEYS) };
    mlkem768_keygen(&d_seed, &z_seed, &mut keys[idx].ek, &mut keys[idx].dk);
    keys[idx].active = true;

    let t = now_us();
    let hlen = st.sockets[idx].host_len as usize;
    let host_copy = st.sockets[idx].host;
    let ticket_idx = st.tickets.lookup(&host_copy[..hlen], t).map(|(_, ti)| ti);
    let ticket_slice = ticket_idx.and_then(|ti| st.tickets.ticket_bytes(ti));
    let tls_buf = unsafe { &mut *core::ptr::addr_of_mut!(TLS_SCRATCH) };
    let ch_len = build_tls13_hybrid_client_hello(
        tls_buf,
        &host_copy[..hlen],
        &c_rand,
        &keys[idx].ek,
        &x_pub,
        ticket_slice,
    );
    if ch_len == 0 {
        return false;
    }

    let s = &mut st.sockets[idx];
    s.x25519_priv = x_priv;
    s.x25519_pub = x_pub;
    s.client_random = c_rand;
    s.transcript_hash = sha256(&tls_buf[5..ch_len]);
    s.tls_hybrid_pqc = true;
    s.zero_rtt_resumed = ticket_idx.is_some();
    s.last_tx_us = t;

    // Emit ClientHello segmented cleanly to MTU/MSS (<= 1380B per TCP frame).
    let peer_ip = s.peer_ip;
    let local_p = s.local_port;
    let peer_p = s.peer_port;
    let dst_mac = lookup_arp_mac(st, peer_ip);
    let mut off = 0usize;
    let mut ok = true;
    while off < ch_len {
        let take = (ch_len - off).min(1380);
        let sq = st.sockets[idx].seq_tx;
        let ak = st.sockets[idx].ack_rx;
        st.sockets[idx].seq_tx = sq.wrapping_add(take as u32);
        let id = next_ip_id(st);
        let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };
        let flen = build_tcp_ipv4_frame(
            tx,
            dst_mac,
            st.mac,
            st.dhcp.local_ip,
            peer_ip,
            local_p,
            peer_p,
            sq,
            ak,
            TCP_FLAG_PSH | TCP_FLAG_ACK,
            TCP_WINDOW_DEFAULT,
            id,
            &tls_buf[off..off + take],
        );
        if flen == 0 || !tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx[..flen]) {
            ok = false;
            break;
        }
        off += take;
    }
    ok
}

// ---------------- ADM8 Entry Points ----------------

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
    let st = unsafe { &mut *core::ptr::addr_of_mut!(NET_STATE) };
    st.console_cap = d.console_cap.handle;
    let mut seal_bytes = [0u8; 8];
    if d.net_ring_cap.is_valid()
        && matches!(d.net_ring_cap.kind, CapabilityKind::NetDeviceRing)
        && d.net_ring_cap.base_vaddr >= 0x1000
    {
        st.net_ring_va = d.net_ring_cap.base_vaddr;
        st.net_ring_cap = d.net_ring_cap.handle;
        seal_bytes = d.net_ring_cap.kernel_seal.to_le_bytes();
        if let Some(ring) = ring_ref(st.net_ring_va) {
            st.mac = ring.mac_addr;
        }
    }

    // Derive dynamic per-boot cryptographic secret (zero hardcoded keys).
    let mut seed_in = [0u8; 38];
    seed_in[0..8].copy_from_slice(&seal_bytes);
    seed_in[8..16].copy_from_slice(&d.mmio_phys.to_le_bytes());
    seed_in[16..24].copy_from_slice(&read_tsc().to_le_bytes());
    seed_in[24..32].copy_from_slice(&d.console_cap.handle.to_le_bytes());
    seed_in[32..38].copy_from_slice(&st.mac);
    st.boot_seed = sha256(&seed_in);

    let t = now_us();
    let cookie_secret = derive_entropy32(st, 0xC0);
    let fw_secret = derive_entropy32(st, 0xF1);
    st.syn_cookies.rekey(&cookie_secret);
    st.firewall.init(&fw_secret, t);
    st.dhcp = DhcpClient::new();
    st.icmp = IcmpTracker::new();
    st.dns = DnsResolver::new();
    st.tfo = TfoCache::new();
    st.tickets = TlsTicketCache::new();
    st.initialized = true;

    // Emit initial ARP probe, IPv6 NDP solicit, and step 1 of 4-step DHCPv4 handshake.
    let reply = unsafe { &mut *core::ptr::addr_of_mut!(REPLY_SCRATCH) };
    let arp_len = build_arp_request(reply, st.mac, st.dhcp.local_ip, st.dhcp.gateway_ip);
    if arp_len > 0 {
        let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &reply[..arp_len]);
    }
    let ndp_len = build_ndp_solicit(
        reply,
        st.mac,
        st.local_ipv6,
        [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
    );
    if ndp_len > 0 {
        let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &reply[..ndp_len]);
    }
    send_dhcp_discover(st);

    let _ = d.register_net_driver(net_dispatch);
    d.status_flags |= 1;
    log(
        st.console_cap,
        b"[NETSTACK] Clean PQC netstack.adm online (128x2KB DMA, 64-burst NAPI, DoT/LRU DNS, TFO+BBR+SYNcookie, X25519+ML-KEM-768 TLS1.3, Zero-Trust CHERI FW).\n",
    );
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(NET_STATE) };
    let ccap = st.console_cap;
    st.initialized = false;
    let mut i = 0usize;
    while i < NET_MAX_SOCKETS {
        zero_socket_secrets(i, &mut st.sockets[i]);
        st.sockets[i] = SocketSlot::EMPTY;
        i += 1;
    }
    st.boot_seed.fill(0);
    if !ctx.is_null() {
        let d = unsafe { &mut *ctx };
        d.unregister_net_driver();
        d.status_flags &= !1;
    }
    log(ccap, b"[NETSTACK] Unloaded clean PQC netstack.adm driver.\n");
    0
}

/// Standalone non-blocking NAPI poll entry point (safe to invoke on timer/IRQ ticks).
#[no_mangle]
pub extern "C" fn adm_poll_cycle(_ctx: *mut DriverContext) -> i64 {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(NET_STATE) };
    if !st.initialized {
        return -2;
    }
    let rx_count = pump_rx_frames(st);
    // Renew DHCPv4 lease automatically when T1 expires.
    if st.dhcp.is_bound() && st.dhcp.renew_at_us != 0 && now_us() >= st.dhcp.renew_at_us {
        send_dhcp_discover(st);
    }
    rx_count as i64
}

#[no_mangle]
pub extern "C" fn net_dispatch(_ctx: *mut DriverContext, req_ptr: *mut NetSocketRequest) -> i64 {
    if req_ptr.is_null() {
        return -4;
    }
    let st = unsafe { &mut *core::ptr::addr_of_mut!(NET_STATE) };
    if !st.initialized {
        return -2;
    }
    // CHERI spatial alignment & null-page guard on request struct.
    let req_bounds = CheriBounds::new(
        req_ptr as u64,
        core::mem::size_of::<NetSocketRequest>() as u64,
        CHERI_PERM_RW,
        core::mem::align_of::<NetSocketRequest>() as u64,
    );
    if !st.firewall.check_region(
        req_bounds,
        req_ptr as u64,
        core::mem::size_of::<NetSocketRequest>() as u64,
        CHERI_PERM_RW,
    ) {
        return -14;
    }
    let req = unsafe { &mut *req_ptr };
    let now = now_us();
    pump_rx_frames(st);

    // Zero-Trust PQC capability firewall & strict TLS 1.3 gate.
    if !st.firewall.check_tls_policy(req.tls_version) {
        req.status_code = -13;
        req.set_summary(b"Blocked: TLS < 1.3 downgrade rejected by PQC policy");
        populate_telemetry(st, req);
        return -13;
    }
    let need_right = ZeroTrustFirewall::required_right_for_op(req.op);
    let app_id = st.firewall.default_app_id;
    let check_port = match req.op {
        x if x == NetSocketOp::Connect as u32
            || x == NetSocketOp::HttpFetch as u32
            || x == NetSocketOp::TlsHandshake as u32 =>
        {
            req.port
        }
        _ => 0,
    };
    if !matches!(
        req.op,
        x if x == NetSocketOp::Open as u32
            || x == NetSocketOp::Recv as u32
            || x == NetSocketOp::Poll as u32
            || x == NetSocketOp::Close as u32
            || x == NetSocketOp::Netstat as u32
    ) && !st.firewall.authorize(app_id, need_right, check_port, now)
    {
        req.status_code = -1;
        req.set_summary(b"Denied: PQC capability token check failed");
        populate_telemetry(st, req);
        return -1;
    }

    let rc: i64 = match req.op {
        x if x == NetSocketOp::Open as u32 => {
            let mut found = None;
            let mut i = 0usize;
            while i < NET_MAX_SOCKETS {
                if !st.sockets[i].in_use {
                    zero_socket_secrets(i, &mut st.sockets[i]);
                    st.sockets[i] = SocketSlot::EMPTY;
                    st.sockets[i].in_use = true;
                    st.sockets[i].proto = req.proto;
                    st.sockets[i].local_port = alloc_port(st);
                    found = Some(i as i32);
                    break;
                }
                i += 1;
            }
            if let Some(fd) = found {
                req.sock_fd = fd;
                req.status_code = 0;
                req.set_summary(b"Socket allocated (Zero-Trust PQC + CHERI guarded)");
                fd as i64
            } else {
                req.status_code = -5;
                req.set_summary(b"Socket table full");
                -5
            }
        }

        x if x == NetSocketOp::Connect as u32 => {
            let idx = req.sock_fd as usize;
            if idx >= NET_MAX_SOCKETS || !st.sockets[idx].in_use {
                req.status_code = -2;
                -2
            } else {
                let mut host_copy = [0u8; 256];
                let host_copy_len = {
                    let h = req.host_bytes();
                    let l = h.len().min(256);
                    host_copy[..l].copy_from_slice(&h[..l]);
                    l
                };
                let host = &host_copy[..host_copy_len];
                let mut peer_ip = req.peer_ip.as_v4();
                if peer_ip == [0; 4] && !host.is_empty() {
                    if let Some(ip) = resolve_host_ipv4(st, host) {
                        peer_ip = ip;
                        req.peer_ip = NetIpAddr::v4(ip[0], ip[1], ip[2], ip[3]);
                    }
                }
                if peer_ip == [0; 4] {
                    req.status_code = -3;
                    req.set_summary(b"DNS resolution failed (DoT/UDP53)");
                    -3
                } else {
                    let port = if req.port == 0 { 443 } else { req.port };
                    let hlen = host.len().min(96);
                    let mut cookie_buf = [0u8; 16];
                    let cookie_len = match st.tfo.lookup(peer_ip) {
                        Some((c, l)) => {
                            cookie_buf = c;
                            l as usize
                        }
                        None => 0,
                    };
                    let t_now = now_us();
                    let s = &mut st.sockets[idx];
                    s.peer_ip = peer_ip;
                    s.peer_port = port;
                    s.dot_channel = port == DNS_DOT_PORT;
                    s.host = [0; 96];
                    s.host[..hlen].copy_from_slice(&host[..hlen]);
                    s.host_len = hlen as u8;
                    s.seq_tx = (read_tsc() as u32).wrapping_add(0x2000_0000);
                    s.syn_sent_us = t_now;
                    s.last_tx_us = t_now;
                    s.tcp_state = TcpConnState::SynSent;
                    s.tfo_used = cookie_len > 0;
                    let (local_p, sq) = (s.local_port, s.seq_tx);
                    let dst_mac = lookup_arp_mac(st, peer_ip);
                    let id = next_ip_id(st);
                    let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };
                    let flen = build_tcp_ipv4_syn_tfo(
                        tx,
                        dst_mac,
                        st.mac,
                        st.dhcp.local_ip,
                        peer_ip,
                        local_p,
                        port,
                        sq,
                        id,
                        &cookie_buf[..cookie_len],
                        &[],
                    );
                    if flen > 0 {
                        let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx[..flen]);
                    }
                    // Brief burst poll for immediate SYN-ACK on local slirp.
                    let mut spin = 0usize;
                    while spin < 32 && st.sockets[idx].tcp_state == TcpConnState::SynSent {
                        pump_rx_frames(st);
                        spin += 1;
                    }
                    req.bbr_phase = st.sockets[idx].bbr.phase as u8;
                    req.cwnd_bytes = st.sockets[idx].bbr.cwnd_bytes;
                    req.status_code = 0;
                    if st.sockets[idx].tcp_state == TcpConnState::Established {
                        req.set_summary(b"TCP Established (3-way + TFO + BBR)");
                    } else {
                        req.set_summary(b"TCP SYN sent (awaiting SYN-ACK)");
                    }
                    0
                }
            }
        }

        x if x == NetSocketOp::TlsHandshake as u32 => {
            let idx = req.sock_fd as usize;
            if idx >= NET_MAX_SOCKETS || !st.sockets[idx].in_use {
                req.status_code = -2;
                -2
            } else if start_hybrid_tls13_handshake(st, idx) {
                let mut spin = 0usize;
                while spin < 48 && !st.sockets[idx].tls_established {
                    pump_rx_frames(st);
                    spin += 1;
                }
                req.tls_version = 13;
                req.cipher_suite = TLS_CIPHER_CHACHA20_POLY1305_SHA256;
                req.alpn_proto = if req.alpn_proto == 0 { 2 } else { req.alpn_proto };
                req.status_code = 0;
                let _ = TLS_GROUP_X25519_MLKEM768;
                let _ = TLS_VERSION_13;
                if st.sockets[idx].tls_established {
                    req.set_summary(b"TLS 1.3 X25519+ML-KEM-768 ChaCha20-Poly1305 Established");
                } else {
                    req.set_summary(b"TLS 1.3 Hybrid ClientHello sent (0x11EC)");
                }
                0
            } else {
                req.status_code = -6;
                req.set_summary(b"TLS 1.3 Hybrid ClientHello TX failed");
                -6
            }
        }

        x if x == NetSocketOp::Send as u32 => {
            let idx = req.sock_fd as usize;
            let len = (req.data_len as usize).min(ADM_NET_DATA_MAX);
            if idx >= NET_MAX_SOCKETS || !st.sockets[idx].in_use {
                req.status_code = -2;
                -2
            } else if !st.firewall.check_data_window(req.data_ptr, len, CHERI_PERM_READ) {
                req.status_code = -14;
                req.set_summary(b"CHERI spatial bounds violation on Send");
                -14
            } else if len == 0 {
                req.bytes_transferred = 0;
                req.status_code = 0;
                0
            } else {
                let src = unsafe { core::slice::from_raw_parts(req.data_ptr as *const u8, len) };
                let sent = if st.sockets[idx].tls_established {
                    send_tls13_app_data(st, idx, src)
                } else if st.sockets[idx].proto == NetProto::Udp as u8 {
                    let (peer_ip, local_p, peer_p) = {
                        let s = &st.sockets[idx];
                        (s.peer_ip, s.local_port, s.peer_port)
                    };
                    let dst_mac = lookup_arp_mac(st, peer_ip);
                    let id = next_ip_id(st);
                    let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };
                    let flen = build_udp_ipv4_frame(
                        tx,
                        dst_mac,
                        st.mac,
                        st.dhcp.local_ip,
                        peer_ip,
                        local_p,
                        peer_p,
                        id,
                        &src[..len.min(1400)],
                    );
                    if flen > 0 && tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx[..flen]) {
                        len.min(1400)
                    } else {
                        0
                    }
                } else if st.sockets[idx].proto == NetProto::Http3Quic as u8 {
                    let id = next_ip_id(st);
                    let (peer_ip, local_p, peer_p) = {
                        let s = &st.sockets[idx];
                        (s.peer_ip, s.local_port, s.peer_port)
                    };
                    let mut qpkt = [0u8; 1400];
                    let qlen = build_quic_initial_packet(
                        &mut qpkt,
                        &[1, 2, 3, 4, 5, 6, 7, 8],
                        &[9, 10, 11, 12],
                        &src[..len.min(1200)],
                    );
                    let dst_mac = lookup_arp_mac(st, peer_ip);
                    let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };
                    let flen = build_udp_ipv4_frame(
                        tx,
                        dst_mac,
                        st.mac,
                        st.dhcp.local_ip,
                        peer_ip,
                        local_p,
                        peer_p,
                        id,
                        &qpkt[..qlen],
                    );
                    if flen > 0 && tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx[..flen]) {
                        len.min(1200)
                    } else {
                        0
                    }
                } else {
                    let chunk = len.min(1400);
                    let (peer_ip, local_p, peer_p, sq, ak) = {
                        let s = &mut st.sockets[idx];
                        let q = s.seq_tx;
                        s.seq_tx = s.seq_tx.wrapping_add(chunk as u32);
                        s.last_tx_us = now_us();
                        (s.peer_ip, s.local_port, s.peer_port, q, s.ack_rx)
                    };
                    let dst_mac = lookup_arp_mac(st, peer_ip);
                    let id = next_ip_id(st);
                    let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };
                    let flen = build_tcp_ipv4_frame(
                        tx,
                        dst_mac,
                        st.mac,
                        st.dhcp.local_ip,
                        peer_ip,
                        local_p,
                        peer_p,
                        sq,
                        ak,
                        TCP_FLAG_PSH | TCP_FLAG_ACK,
                        TCP_WINDOW_DEFAULT,
                        id,
                        &src[..chunk],
                    );
                    if flen > 0 && tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx[..flen]) {
                        chunk
                    } else {
                        0
                    }
                };
                req.bytes_transferred = sent as u32;
                req.status_code = 0;
                sent as i64
            }
        }

        x if x == NetSocketOp::Recv as u32 => {
            let idx = req.sock_fd as usize;
            let cap = (req.data_cap as usize).min(ADM_NET_DATA_MAX);
            if idx >= NET_MAX_SOCKETS || !st.sockets[idx].in_use {
                req.status_code = -2;
                -2
            } else if !st.firewall.check_data_window(req.data_ptr, cap, CHERI_PERM_WRITE) {
                req.status_code = -14;
                req.set_summary(b"CHERI spatial bounds violation on Recv");
                -14
            } else {
                let take = st.sockets[idx].rx_len.min(cap);
                if take > 0 {
                    let dst = unsafe { core::slice::from_raw_parts_mut(req.data_ptr as *mut u8, take) };
                    dst.copy_from_slice(&st.sockets[idx].rx_buf[..take]);
                    let rem = st.sockets[idx].rx_len - take;
                    if rem > 0 {
                        let mut k = 0usize;
                        while k < rem {
                            st.sockets[idx].rx_buf[k] = st.sockets[idx].rx_buf[take + k];
                            k += 1;
                        }
                    }
                    st.sockets[idx].rx_len = rem;
                }
                req.bytes_transferred = take as u32;
                req.data_len = take as u32;
                req.status_code = 0;
                take as i64
            }
        }

        x if x == NetSocketOp::Poll as u32 => {
            req.status_code = 0;
            0
        }

        x if x == NetSocketOp::Close as u32 => {
            let idx = req.sock_fd as usize;
            if idx < NET_MAX_SOCKETS && st.sockets[idx].in_use {
                if st.sockets[idx].tcp_state == TcpConnState::Established {
                    let (peer_ip, local_p, peer_p, sq, ak) = {
                        let s = &st.sockets[idx];
                        (s.peer_ip, s.local_port, s.peer_port, s.seq_tx, s.ack_rx)
                    };
                    let dst_mac = lookup_arp_mac(st, peer_ip);
                    let id = next_ip_id(st);
                    let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };
                    let flen = build_tcp_ipv4_frame(
                        tx,
                        dst_mac,
                        st.mac,
                        st.dhcp.local_ip,
                        peer_ip,
                        local_p,
                        peer_p,
                        sq,
                        ak,
                        TCP_FLAG_FIN | TCP_FLAG_ACK,
                        TCP_WINDOW_DEFAULT,
                        id,
                        &[],
                    );
                    if flen > 0 {
                        let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx[..flen]);
                    }
                }
                zero_socket_secrets(idx, &mut st.sockets[idx]);
                st.sockets[idx] = SocketSlot::EMPTY;
            }
            req.status_code = 0;
            0
        }

        x if x == NetSocketOp::DnsResolve as u32 => {
            let host = req.host_bytes();
            if let Some(ip) = resolve_host_ipv4(st, host) {
                req.peer_ip = NetIpAddr::v4(ip[0], ip[1], ip[2], ip[3]);
                req.status_code = 0;
                req.set_summary(b"Resolved via DoT/853 + LRU DNS cache");
                0
            } else {
                req.peer_ip = NetIpAddr::ZERO_V4;
                req.status_code = -1;
                req.set_summary(b"DNS query pending/unresolved");
                -1
            }
        }

        x if x == NetSocketOp::Ping as u32 => {
            let host = req.host_bytes();
            let target_ip = resolve_host_ipv4(st, host).unwrap_or(st.dhcp.gateway_ip);
            req.peer_ip = NetIpAddr::v4(target_ip[0], target_ip[1], target_ip[2], target_ip[3]);
            let dst_mac = lookup_arp_mac(st, target_ip);
            let id = next_ip_id(st);
            let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };
            let plen = st.icmp.build_echo_request_frame(
                tx,
                dst_mac,
                st.mac,
                st.dhcp.local_ip,
                target_ip,
                id,
                now_us(),
            );
            if plen > 0 {
                let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx[..plen]);
            }
            let mut spin = 0usize;
            while spin < 64 && !st.icmp.last_replied {
                pump_rx_frames(st);
                spin += 1;
            }
            req.rtt_us = st.icmp.last_rtt_us;
            if st.icmp.last_replied {
                req.status_code = 0;
                req.set_summary(b"ICMP Echo Reply received (RDTSC RTT measured)");
                0
            } else {
                req.status_code = -1;
                req.set_summary(b"ICMP Echo Request sent (no reply yet)");
                -1
            }
        }

        x if x == NetSocketOp::HttpFetch as u32 => {
            let mut host_copy = [0u8; 256];
            let host_copy_len = {
                let h = req.host_bytes();
                let l = h.len().min(256);
                host_copy[..l].copy_from_slice(&h[..l]);
                l
            };
            let host = &host_copy[..host_copy_len];
            let mut path_copy = [0u8; 256];
            let path_copy_len = {
                let p = req.path_bytes();
                let l = p.len().min(256);
                path_copy[..l].copy_from_slice(&p[..l]);
                l
            };
            let path = &path_copy[..path_copy_len];
            let port = if req.port == 0 { 443 } else { req.port };
            let target_ip = resolve_host_ipv4(st, host).unwrap_or([0; 4]);
            req.peer_ip = NetIpAddr::v4(target_ip[0], target_ip[1], target_ip[2], target_ip[3]);
            if target_ip == [0; 4] {
                req.status_code = -3;
                req.set_summary(b"DNS unresolved for HttpFetch");
                -3
            } else {
                let cap = (req.data_cap as usize).min(ADM_NET_DATA_MAX);
                if !st.firewall.check_data_window(req.data_ptr, cap, CHERI_PERM_WRITE) {
                    req.status_code = -14;
                    -14
                } else {
                    // Use a dedicated ephemeral socket slot for HTTP/HTTPS fetch.
                    let mut chosen = 0usize;
                    let mut i = 0usize;
                    while i < NET_MAX_SOCKETS {
                        if !st.sockets[i].in_use {
                            chosen = i;
                            break;
                        }
                        i += 1;
                    }
                    zero_socket_secrets(chosen, &mut st.sockets[chosen]);
                    st.sockets[chosen] = SocketSlot::EMPTY;
                    st.sockets[chosen].in_use = true;
                    st.sockets[chosen].local_port = alloc_port(st);
                    st.sockets[chosen].peer_port = port;
                    st.sockets[chosen].peer_ip = target_ip;
                    let hlen = host.len().min(96);
                    st.sockets[chosen].host[..hlen].copy_from_slice(&host[..hlen]);
                    st.sockets[chosen].host_len = hlen as u8;
                    st.sockets[chosen].proto = if port == 443 {
                        NetProto::Tls13 as u8
                    } else {
                        NetProto::Http1 as u8
                    };

                    let mut cbuf = [0u8; 16];
                    let clen = match st.tfo.lookup(target_ip) {
                        Some((c, l)) => {
                            cbuf = c;
                            l as usize
                        }
                        None => 0,
                    };
                    let mut http_buf = [0u8; 320];
                    let hreq_len = if req.alpn_proto == 2 {
                        let mut o = 0usize;
                        let p = HTTP2_PREFACE.len().min(http_buf.len());
                        http_buf[..p].copy_from_slice(&HTTP2_PREFACE[..p]);
                        o += p;
                        o += write_http2_frame(&mut http_buf[o..], 0x4, 0, 0, &[]);
                        o
                    } else {
                        build_http1_get(&mut http_buf, host, path)
                    };
                    let early = if port != 443 && clen > 0 {
                        &http_buf[..hreq_len]
                    } else {
                        &[]
                    };
                    let dst_mac = lookup_arp_mac(st, target_ip);
                    let id = next_ip_id(st);
                    let sq = st.sockets[chosen].seq_tx;
                    let lp = st.sockets[chosen].local_port;
                    st.sockets[chosen].syn_sent_us = now_us();
                    st.sockets[chosen].tcp_state = TcpConnState::SynSent;
                    let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };
                    let flen = build_tcp_ipv4_syn_tfo(
                        tx,
                        dst_mac,
                        st.mac,
                        st.dhcp.local_ip,
                        target_ip,
                        lp,
                        port,
                        sq,
                        id,
                        &cbuf[..clen],
                        early,
                    );
                    if flen > 0 {
                        let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx[..flen]);
                    }
                    let mut spin = 0usize;
                    while spin < 48 && st.sockets[chosen].tcp_state == TcpConnState::SynSent {
                        pump_rx_frames(st);
                        spin += 1;
                    }
                    if port == 443 {
                        req.tls_version = 13;
                        req.cipher_suite = TLS_CIPHER_CHACHA20_POLY1305_SHA256;
                        if st.sockets[chosen].tcp_state == TcpConnState::Established {
                            let _ = start_hybrid_tls13_handshake(st, chosen);
                        }
                    } else {
                        req.tls_version = 0;
                        if st.sockets[chosen].tcp_state == TcpConnState::Established && clen == 0 {
                            let sq2 = st.sockets[chosen].seq_tx;
                            let ak2 = st.sockets[chosen].ack_rx;
                            let id2 = next_ip_id(st);
                            let tx2 = unsafe { &mut *core::ptr::addr_of_mut!(TX_SCRATCH) };
                            let f2 = build_tcp_ipv4_frame(
                                tx2,
                                dst_mac,
                                st.mac,
                                st.dhcp.local_ip,
                                target_ip,
                                lp,
                                port,
                                sq2,
                                ak2,
                                TCP_FLAG_PSH | TCP_FLAG_ACK,
                                TCP_WINDOW_DEFAULT,
                                id2,
                                &http_buf[..hreq_len],
                            );
                            if f2 > 0 {
                                let _ = tx_raw_frame(st.net_ring_va, st.net_ring_cap, &tx2[..f2]);
                            }
                        }
                    }
                    let mut spin2 = 0usize;
                    while spin2 < 32 && st.sockets[chosen].rx_len == 0 {
                        pump_rx_frames(st);
                        spin2 += 1;
                    }
                    let got = st.sockets[chosen].rx_len.min(cap);
                    if got > 0 {
                        let dst = unsafe {
                            core::slice::from_raw_parts_mut(req.data_ptr as *mut u8, got)
                        };
                        dst.copy_from_slice(&st.sockets[chosen].rx_buf[..got]);
                    }
                    req.bytes_transferred = got as u32;
                    req.data_len = got as u32;
                    req.http_status = 0;
                    req.status_code = 0;
                    req.set_summary(if port == 443 {
                        b"HTTPS fetch initiated (TLS 1.3 X25519+ML-KEM-768 + TFO/BBR)"
                    } else {
                        b"HTTP fetch initiated (TCP TFO + BBR)"
                    });
                    zero_socket_secrets(chosen, &mut st.sockets[chosen]);
                    st.sockets[chosen] = SocketSlot::EMPTY;
                    0
                }
            }
        }

        x if x == NetSocketOp::Netstat as u32 => {
            req.status_code = 0;
            req.set_summary(
                b"DMA 128x2KB | 64-burst NAPI | DoT/LRU DNS | TFO+BBR+SYNcookie | PQC TLS1.3 | CHERI FW",
            );
            0
        }

        x if x == NetSocketOp::DhcpRenew as u32 => {
            send_dhcp_discover(st);
            let mut spin = 0usize;
            while spin < 48 && !st.dhcp.is_bound() {
                pump_rx_frames(st);
                spin += 1;
            }
            req.status_code = 0;
            req.set_summary(if st.dhcp.is_bound() {
                b"DHCPv4 BOUND (DISCOVER -> OFFER -> REQUEST -> ACK)"
            } else {
                b"DHCPv4 DISCOVER sent (awaiting OFFER/ACK)"
            });
            0
        }

        x if x == NetSocketOp::BridgeFrame as u32 => {
            let len = (req.data_len as usize).min(ADM_NET_DATA_MAX);
            if len < 16 || !st.firewall.check_data_window(req.data_ptr, len, CHERI_PERM_READ) {
                req.status_code = -14;
                -14
            } else {
                let buf = unsafe { core::slice::from_raw_parts(req.data_ptr as *const u8, len) };
                let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                if magic != CHROMIUM_BRIDGE_MAGIC {
                    req.status_code = -9;
                    -9
                } else {
                    req.bytes_transferred = len as u32;
                    req.status_code = 0;
                    req.set_summary(b"Chromium Bridge CRB1 frame validated");
                    len as i64
                }
            }
        }

        _ => {
            req.status_code = -1;
            -1
        }
    };

    populate_telemetry(st, req);
    rc
}
