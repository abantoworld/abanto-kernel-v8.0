//! Future-Proof Socket & Network Stack ABI Contract (`abanto-abi::net_socket`)
//!
//! Defines the zero-copy ABI shared between `abanto-kernel.akb`, `netstack.adm`
//! (`ADM8`, `module_id = 212`), `abanto-os.aos`, `asutra-gui.aui`, and `chrome.aep`
//! (`AEP8`, `app_id = 203`). Supports Dual-Stack IPv4/IPv6, DHCP, ARP/NDP,
//! DNS/DoH, TCP (BBR), UDP, TLS 1.3, HTTP/1.1, HTTP/2, QUIC (HTTP/3), and
//! the 60 FPS Remote Chromium/V8 Bridge binary protocol.

use crate::module_lifecycle::DriverContext;

/// Reserved module_id for the standalone Ring-3 network stack driver (`netstack.adm`).
pub const ADM_ID_NETSTACK: u16 = 212;

/// Reserved app_id for the Chrome-Clone sandboxed browser (`chrome.aep`).
pub const AEP_ID_CHROME: u16 = 203;

/// Canonical Ring-3 virtual addresses inside `netstack.adm`'s isolated CR3.
pub const ADM_NET_RING_VA: u64 = 0x0000_0040_0000_0000;
pub const ADM_NET_REQ_VA: u64 = 0x0000_0066_0000_0000;
pub const ADM_NET_DATA_VA: u64 = 0x0000_0068_0000_0000;
pub const ADM_NET_DATA_MAX: usize = 16 * 1024; // 16 KiB zero-copy packet/HTTP payload window

pub const NET_MAX_SOCKETS: usize = 32;

/// Socket transport / application protocol selector.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum NetProto {
    Udp = 1,
    Tcp = 2,
    Tls13 = 3,
    Http1 = 4,
    Http2 = 5,
    Http3Quic = 6,
    DoH = 7,
    IcmpPing = 8,
    ChromiumBridge = 9,
}

/// Operations routed into `netstack.adm` via `NetSocket*` syscalls.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum NetSocketOp {
    Open = 1,
    Connect = 2,
    TlsHandshake = 3,
    Send = 4,
    Recv = 5,
    Poll = 6,
    Close = 7,
    DnsResolve = 8,
    Netstat = 9,
    Ping = 10,
    HttpFetch = 11,
    DhcpRenew = 12,
    BridgeFrame = 13,
}

/// BBR-style congestion control phases reported by `netstack.adm`.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BbrPhase {
    Startup = 0,
    Drain = 1,
    ProbeBw = 2,
    ProbeRtt = 3,
}

/// Dual-stack IPv4 (`family = 4`) / IPv6 (`family = 6`) address.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct NetIpAddr {
    pub family: u8,
    pub _pad: [u8; 3],
    pub bytes: [u8; 16],
}

impl NetIpAddr {
    pub const ZERO_V4: Self = Self {
        family: 4,
        _pad: [0; 3],
        bytes: [0; 16],
    };

    pub const fn v4(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self {
            family: 4,
            _pad: [0; 3],
            bytes: [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn v6(addr: [u8; 16]) -> Self {
        Self {
            family: 6,
            _pad: [0; 3],
            bytes: addr,
        }
    }

    #[inline]
    pub const fn as_v4(&self) -> [u8; 4] {
        [self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3]]
    }
}

/// Unified request/response envelope passed across `NetSocketOpen`/`Connect`/`TlsHandshake`/`Send`/`Recv`/`Poll`/`Close`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct NetSocketRequest {
    pub op: u32,
    pub flags: u32,
    pub sock_fd: i32,
    pub status_code: i32,
    pub proto: u8,
    pub tls_version: u8,
    pub bbr_phase: u8,
    pub dhcp_bound: u8,
    pub link_up: u8,
    pub _pad0: [u8; 1],
    pub port: u16,
    pub http_status: u16,
    pub host_len: u16,
    pub path_len: u16,
    pub _pad1: u16,
    pub peer_ip: NetIpAddr,
    pub local_ipv4: [u8; 4],
    pub gateway_ipv4: [u8; 4],
    pub dns_ipv4: [u8; 4],
    pub local_ipv6: [u8; 16],
    pub host: [u8; 96],
    pub path: [u8; 128],
    pub data_ptr: u64,
    pub data_len: u32,
    pub data_cap: u32,
    pub bytes_transferred: u32,
    pub rtt_us: u32,
    pub cwnd_bytes: u32,
    pub _pad2: u32,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub active_sockets: u32,
    pub arp_entries: u32,
    pub ndp_entries: u32,
    pub dns_cache_entries: u32,
    pub cipher_suite: u16,
    pub alpn_proto: u16, // 1=http/1.1, 2=h2, 3=h3
    pub _pad3: u32,
    pub summary: [u8; 128],
}

impl NetSocketRequest {
    pub const EMPTY: Self = Self {
        op: 0,
        flags: 0,
        sock_fd: -1,
        status_code: 0,
        proto: NetProto::Tcp as u8,
        tls_version: 0,
        bbr_phase: BbrPhase::Startup as u8,
        dhcp_bound: 0,
        link_up: 0,
        _pad0: [0; 1],
        port: 0,
        http_status: 0,
        host_len: 0,
        path_len: 0,
        _pad1: 0,
        peer_ip: NetIpAddr::ZERO_V4,
        local_ipv4: [0; 4],
        gateway_ipv4: [0; 4],
        dns_ipv4: [0; 4],
        local_ipv6: [0; 16],
        host: [0; 96],
        path: [0; 128],
        data_ptr: 0,
        data_len: 0,
        data_cap: 0,
        bytes_transferred: 0,
        rtt_us: 0,
        cwnd_bytes: 0,
        _pad2: 0,
        tx_packets: 0,
        rx_packets: 0,
        active_sockets: 0,
        arp_entries: 0,
        ndp_entries: 0,
        dns_cache_entries: 0,
        cipher_suite: 0,
        alpn_proto: 0,
        _pad3: 0,
        summary: [0; 128],
    };

    pub fn new(op: NetSocketOp) -> Self {
        let mut r = Self::EMPTY;
        r.op = op as u32;
        r
    }

    pub fn set_host(&mut self, host: &[u8]) {
        let n = host.len().min(96);
        self.host = [0; 96];
        self.host[..n].copy_from_slice(&host[..n]);
        self.host_len = n as u16;
    }

    pub fn host_bytes(&self) -> &[u8] {
        &self.host[..(self.host_len as usize).min(96)]
    }

    pub fn set_path(&mut self, path: &[u8]) {
        let n = path.len().min(128);
        self.path = [0; 128];
        self.path[..n].copy_from_slice(&path[..n]);
        self.path_len = n as u16;
    }

    pub fn path_bytes(&self) -> &[u8] {
        &self.path[..(self.path_len as usize).min(128)]
    }

    pub fn set_summary(&mut self, text: &[u8]) {
        let n = text.len().min(128);
        self.summary = [0; 128];
        self.summary[..n].copy_from_slice(&text[..n]);
    }

    pub fn summary_bytes(&self) -> &[u8] {
        let len = self.summary.iter().position(|&b| b == 0).unwrap_or(128);
        &self.summary[..len]
    }
}

/// Binary packet magic (`"CRB1"`) for the 60 FPS Remote Chromium/V8 Bridge protocol.
pub const CHROMIUM_BRIDGE_MAGIC: u32 = 0x3142_5243;

#[repr(u16)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ChromiumBridgeMsgKind {
    Hello = 1,
    Navigate = 2,
    MouseEvent = 3,
    KeyEvent = 4,
    VideoTileFrame = 5,
    AudioPcm = 6,
    Heartbeat = 7,
    Close = 8,
}

/// Exact 16-byte wire header for headless Chromium/V8 remote rendering frames.
#[repr(C, packed)]
#[derive(Copy, Clone, Debug)]
pub struct ChromiumBridgeHeader {
    pub magic: u32,
    pub msg_kind: u16,
    pub flags: u16,
    pub frame_seq: u32,
    pub payload_len: u32,
}

/// Network stack dispatch entry point implemented by `netstack.adm`.
pub type NetDispatchFn = extern "C" fn(ctx: *mut DriverContext, req: *mut NetSocketRequest) -> i64;

/// Kernel hook invoked by `netstack.adm` to register its socket dispatch entry point.
pub type RegisterNetDriverFn = extern "C" fn(dispatch_fn: NetDispatchFn) -> i32;
