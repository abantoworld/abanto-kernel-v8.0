//! Zero-Trust PQC Capability Token Firewall & CHERI Spatial Bounds Engine (`netstack.adm`)
//!
//! Strict `#![no_std]`, zero-heap static `.bss`:
//! - Per-application PQC Capability Tokens (`NET_CONNECT`, `NET_BIND`, `NET_DNS`,
//!   `NET_ICMP`, `NET_BRIDGE`) sealed with keyed FIPS 202 SHA3-256 MAC and verified
//!   in constant time (`ct_eq`).
//! - Dynamic per-boot secret derived from `net_ring_cap.kernel_seal`, NIC MAC, MMIO
//!   base, and RDTSC jitter (zero hardcoded keys).
//! - CHERI-style spatial bounds checker (`CheriBounds`) guarding `AsutraNetRing`,
//!   `NetSocketRequest`, `ADM_NET_DATA_VA`, and DMA slab buffers against overflow,
//!   null-page dereference, and alignment violations.
//! - Default-deny policy blocking unauthorized privileged ports, revoked/expired
//!   tokens, forged seals, and TLS < 1.3 downgrade attempts.

use abanto_abi::net_socket::{NetSocketOp, ADM_NET_DATA_MAX, ADM_NET_DATA_VA};
use crate::pqc_tls13::{ct_eq, sha3_256_keyed, TLS_VERSION_13};

pub const MAX_CAP_TOKENS: usize = 16;

// Per-application Zero-Trust Network Capability Rights.
pub const CAP_NET_CONNECT: u32 = 1 << 0;
pub const CAP_NET_BIND: u32 = 1 << 1;
pub const CAP_NET_DNS: u32 = 1 << 2;
pub const CAP_NET_ICMP: u32 = 1 << 3;
pub const CAP_NET_BRIDGE: u32 = 1 << 4;
pub const CAP_NET_ADMIN: u32 = 1 << 5;
pub const CAP_NET_ALL: u32 =
    CAP_NET_CONNECT | CAP_NET_BIND | CAP_NET_DNS | CAP_NET_ICMP | CAP_NET_BRIDGE | CAP_NET_ADMIN;

// CHERI-style spatial access permission bits.
pub const CHERI_PERM_READ: u8 = 1 << 0;
pub const CHERI_PERM_WRITE: u8 = 1 << 1;
pub const CHERI_PERM_RW: u8 = CHERI_PERM_READ | CHERI_PERM_WRITE;

/// CHERI-style fat-pointer spatial capability descriptor.
#[derive(Copy, Clone)]
pub struct CheriBounds {
    pub base: u64,
    pub len: u64,
    pub perms: u8,
    pub align_mask: u64,
}

impl CheriBounds {
    #[inline]
    pub const fn new(base: u64, len: u64, perms: u8, align: u64) -> Self {
        let mask = if align > 1 { align - 1 } else { 0 };
        Self {
            base,
            len,
            perms,
            align_mask: mask,
        }
    }

    /// Verifies that `[addr, addr + size)` lies strictly inside `[base, base + len)`,
    /// satisfies required permissions, avoids null-page dereference, and honors alignment.
    #[inline]
    pub fn check_access(&self, addr: u64, size: u64, need_perms: u8) -> bool {
        if addr < 0x1000 || self.base < 0x1000 {
            return false;
        }
        if (self.perms & need_perms) != need_perms {
            return false;
        }
        if (addr & self.align_mask) != 0 {
            return false;
        }
        let Some(end) = addr.checked_add(size) else {
            return false;
        };
        let Some(bound_end) = self.base.checked_add(self.len) else {
            return false;
        };
        addr >= self.base && end <= bound_end
    }
}

/// Sealed per-application Zero-Trust PQC Network Capability Token.
#[derive(Copy, Clone)]
pub struct PqcCapToken {
    pub in_use: bool,
    pub revoked: bool,
    pub app_id: u32,
    pub rights: u32,
    pub port_min: u16,
    pub port_max: u16,
    pub expires_at_us: u64,
    pub nonce: u64,
    pub seal: [u8; 32],
}

impl PqcCapToken {
    pub const EMPTY: Self = Self {
        in_use: false,
        revoked: false,
        app_id: 0,
        rights: 0,
        port_min: 0,
        port_max: 0,
        expires_at_us: 0,
        nonce: 0,
        seal: [0; 32],
    };
}

/// Zero-Trust PQC Firewall state kept in static `.bss`.
pub struct ZeroTrustFirewall {
    boot_secret: [u8; 32],
    tokens: [PqcCapToken; MAX_CAP_TOKENS],
    next_nonce: u64,
    pub allowed_ops: u64,
    pub denied_ops: u64,
    pub cheri_violations: u64,
    pub tls_downgrade_blocks: u64,
    pub default_app_id: u32,
    data_window: CheriBounds,
}

impl ZeroTrustFirewall {
    pub const fn new() -> Self {
        Self {
            boot_secret: [0; 32],
            tokens: [PqcCapToken::EMPTY; MAX_CAP_TOKENS],
            next_nonce: 1,
            allowed_ops: 0,
            denied_ops: 0,
            cheri_violations: 0,
            tls_downgrade_blocks: 0,
            default_app_id: 1,
            data_window: CheriBounds::new(ADM_NET_DATA_VA, ADM_NET_DATA_MAX as u64, CHERI_PERM_RW, 1),
        }
    }

    /// Initializes the per-boot PQC MAC secret and issues the scoped capability token
    /// for the kernel-verified `NetSocketEndpoint` bridge (`abanto-os` / `asutra-gui`).
    pub fn init(&mut self, secret: &[u8; 32], now_us: u64) {
        self.boot_secret = *secret;
        self.tokens = [PqcCapToken::EMPTY; MAX_CAP_TOKENS];
        self.next_nonce = 1;
        // App ID 1 = kernel-gated NetSocketEndpoint caller (already capability-checked by Ring-0).
        let _ = self.issue_token(1, CAP_NET_ALL, 1, 65535, 0, now_us);
        // App ID 203 = chrome.aep (outbound CONNECT/DNS only; no privileged bind).
        let _ = self.issue_token(203, CAP_NET_CONNECT | CAP_NET_DNS | CAP_NET_BRIDGE, 80, 65535, 0, now_us);
        // App ID 202 = firefox.aep (outbound CONNECT/DNS only; no privileged bind).
        let _ = self.issue_token(202, CAP_NET_CONNECT | CAP_NET_DNS, 80, 65535, 0, now_us);
    }

    fn compute_seal(
        &self,
        app_id: u32,
        rights: u32,
        port_min: u16,
        port_max: u16,
        expires_at_us: u64,
        nonce: u64,
    ) -> [u8; 32] {
        let mut msg = [0u8; 28];
        msg[0..4].copy_from_slice(&app_id.to_le_bytes());
        msg[4..8].copy_from_slice(&rights.to_le_bytes());
        msg[8..10].copy_from_slice(&port_min.to_le_bytes());
        msg[10..12].copy_from_slice(&port_max.to_le_bytes());
        msg[12..20].copy_from_slice(&expires_at_us.to_le_bytes());
        msg[20..28].copy_from_slice(&nonce.to_le_bytes());
        sha3_256_keyed(&self.boot_secret, &msg)
    }

    pub fn issue_token(
        &mut self,
        app_id: u32,
        rights: u32,
        port_min: u16,
        port_max: u16,
        ttl_secs: u32,
        now_us: u64,
    ) -> Option<usize> {
        if app_id == 0 || port_min > port_max {
            return None;
        }
        let mut slot = None;
        let mut i = 0usize;
        while i < MAX_CAP_TOKENS {
            if !self.tokens[i].in_use || self.tokens[i].app_id == app_id {
                slot = Some(i);
                break;
            }
            i += 1;
        }
        let idx = slot?;
        let nonce = self.next_nonce;
        self.next_nonce = self.next_nonce.wrapping_add(1).max(1);
        let expires_at_us = if ttl_secs == 0 {
            0
        } else {
            now_us.saturating_add((ttl_secs as u64).saturating_mul(1_000_000))
        };
        let seal = self.compute_seal(app_id, rights, port_min, port_max, expires_at_us, nonce);
        self.tokens[idx] = PqcCapToken {
            in_use: true,
            revoked: false,
            app_id,
            rights,
            port_min,
            port_max,
            expires_at_us,
            nonce,
            seal,
        };
        Some(idx)
    }

    pub fn revoke_app(&mut self, app_id: u32) {
        let mut i = 0usize;
        while i < MAX_CAP_TOKENS {
            if self.tokens[i].in_use && self.tokens[i].app_id == app_id {
                self.tokens[i].revoked = true;
            }
            i += 1;
        }
    }

    /// Authorizes a socket operation against the app's sealed PQC capability token.
    pub fn authorize(&mut self, app_id: u32, required_right: u32, port: u16, now_us: u64) -> bool {
        let mut i = 0usize;
        while i < MAX_CAP_TOKENS {
            let t = &self.tokens[i];
            if t.in_use && t.app_id == app_id {
                if t.revoked {
                    self.denied_ops = self.denied_ops.wrapping_add(1);
                    return false;
                }
                if t.expires_at_us != 0 && now_us > t.expires_at_us {
                    self.denied_ops = self.denied_ops.wrapping_add(1);
                    return false;
                }
                let expected = self.compute_seal(
                    t.app_id,
                    t.rights,
                    t.port_min,
                    t.port_max,
                    t.expires_at_us,
                    t.nonce,
                );
                if !ct_eq(&t.seal, &expected) {
                    self.denied_ops = self.denied_ops.wrapping_add(1);
                    return false;
                }
                if (t.rights & required_right) != required_right {
                    self.denied_ops = self.denied_ops.wrapping_add(1);
                    return false;
                }
                if port != 0 && (port < t.port_min || port > t.port_max) {
                    self.denied_ops = self.denied_ops.wrapping_add(1);
                    return false;
                }
                self.allowed_ops = self.allowed_ops.wrapping_add(1);
                return true;
            }
            i += 1;
        }
        // Default-deny for unregistered applications.
        self.denied_ops = self.denied_ops.wrapping_add(1);
        false
    }

    /// Maps `NetSocketOp` to the minimum Zero-Trust PQC capability right required.
    #[inline]
    pub const fn required_right_for_op(op: u32) -> u32 {
        match op {
            x if x == NetSocketOp::Connect as u32
                || x == NetSocketOp::TlsHandshake as u32
                || x == NetSocketOp::Send as u32
                || x == NetSocketOp::HttpFetch as u32 =>
            {
                CAP_NET_CONNECT
            }
            x if x == NetSocketOp::DnsResolve as u32 => CAP_NET_DNS,
            x if x == NetSocketOp::Ping as u32 => CAP_NET_ICMP,
            x if x == NetSocketOp::BridgeFrame as u32 => CAP_NET_BRIDGE,
            x if x == NetSocketOp::DhcpRenew as u32 => CAP_NET_ADMIN,
            _ => CAP_NET_CONNECT,
        }
    }

    /// Strictly rejects TLS downgrade requests (`1..=12`, e.g., SSL 3.0 / TLS 1.0 / 1.1 / 1.2).
    #[inline]
    pub fn check_tls_policy(&mut self, requested_tls_ver: u8) -> bool {
        if requested_tls_ver != 0 && requested_tls_ver < 13 {
            self.tls_downgrade_blocks = self.tls_downgrade_blocks.wrapping_add(1);
            return false;
        }
        let _ = TLS_VERSION_13;
        true
    }

    /// Verifies CHERI spatial bounds for `ADM_NET_DATA_VA` payload windows.
    #[inline]
    pub fn check_data_window(&mut self, ptr: u64, len: usize, need_perms: u8) -> bool {
        if len == 0 {
            return true;
        }
        let ok = self.data_window.check_access(ptr, len as u64, need_perms);
        if !ok {
            self.cheri_violations = self.cheri_violations.wrapping_add(1);
        }
        ok
    }

    /// Verifies CHERI spatial bounds for an arbitrary slice/ring mapping.
    #[inline]
    pub fn check_region(&mut self, bounds: CheriBounds, addr: u64, size: u64, need_perms: u8) -> bool {
        let ok = bounds.check_access(addr, size, need_perms);
        if !ok {
            self.cheri_violations = self.cheri_violations.wrapping_add(1);
        }
        ok
    }

    #[inline]
    pub fn active_token_count(&self) -> u32 {
        let mut n = 0u32;
        let mut i = 0usize;
        while i < MAX_CAP_TOKENS {
            if self.tokens[i].in_use && !self.tokens[i].revoked {
                n += 1;
            }
            i += 1;
        }
        n
    }
}
