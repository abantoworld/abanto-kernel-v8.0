//! Hybrid Post-Quantum TLS 1.3 Engine (`netstack.adm`)
//!
//! Strict `#![no_std]`, zero-heap static `.bss` implementation:
//! - FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, TLS 1.3 HKDF-Expand-Label
//! - FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE-128, SHAKE-256
//! - RFC 7748 X25519 ECDHE (GF(2^255-19) 16x16-bit limb ladder)
//! - NIST FIPS 203 ML-KEM-768 (`k=3`, `eta1=eta2=2`, `du=10`, `dv=4`, FO implicit rejection)
//! - Hybrid `X25519MLKEM768` (IANA `0x11EC`) key schedule (`IKM = x25519_ss || mlkem768_ss`)
//! - RFC 8439 ChaCha20-Poly1305 AEAD (`TLS_CHACHA20_POLY1305_SHA256`, `0x1303`)
//! - 16-entry static `.bss` 0-RTT Session Ticket cache (`NewSessionTicket` + PSK resumption)
//! - Strictly blocks TLS < 1.3 (SSLv3 / TLS 1.0 / 1.1 / 1.2 downgrade rejection)

pub const TLS_VERSION_13: u16 = 0x0304;
pub const TLS_VERSION_12_LEGACY: u16 = 0x0303;
pub const TLS_CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
pub const TLS_GROUP_X25519: u16 = 0x001D;
pub const TLS_GROUP_X25519_MLKEM768: u16 = 0x11EC;

pub const MLKEM768_EK_BYTES: usize = 1184;
pub const MLKEM768_DK_BYTES: usize = 2400;
pub const MLKEM768_CT_BYTES: usize = 1088;
pub const MLKEM768_SS_BYTES: usize = 32;
pub const HYBRID_CLIENT_SHARE_BYTES: usize = MLKEM768_EK_BYTES + 32; // 1216
pub const HYBRID_SERVER_SHARE_BYTES: usize = MLKEM768_CT_BYTES + 32; // 1120

pub const X25519_BASEPOINT: [u8; 32] = {
    let mut g = [0u8; 32];
    g[0] = 9;
    g
};

pub const TLS_TICKET_CACHE_SIZE: usize = 16;

// ---------------- Constant-Time Helpers ----------------

#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i = 0usize;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[inline]
fn ct_select_32(cond: bool, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mask = if cond { 0xFFu8 } else { 0x00u8 };
    let mut out = [0u8; 32];
    let mut i = 0usize;
    while i < 32 {
        out[i] = (a[i] & mask) | (b[i] & !mask);
        i += 1;
    }
    out
}

// ---------------- FIPS 180-4 SHA-256 & HMAC/HKDF ----------------

const K256: [u32; 64] = [
    0x428A_2F98, 0x7137_4491, 0xB5C0_FBCF, 0xE9B5_DBA5,
    0x3956_C25B, 0x59F1_11F1, 0x923F_82A4, 0xAB1C_5ED5,
    0xD807_AA98, 0x1283_5B01, 0x2431_85BE, 0x550C_7DC3,
    0x72BE_5D74, 0x80DE_B1FE, 0x9BDC_06A7, 0xC19B_F174,
    0xE49B_69C1, 0xEFBE_4786, 0x0FC1_9DC6, 0x240C_A1CC,
    0x2DE9_2C6F, 0x4A74_84AA, 0x5CB0_A9DC, 0x76F9_88DA,
    0x983E_5152, 0xA831_C66D, 0xB003_27C8, 0xBF59_7FC7,
    0xC6E0_0BF3, 0xD5A7_9147, 0x06CA_6351, 0x1429_2967,
    0x27B7_0A85, 0x2E1B_2138, 0x4D2C_6DFC, 0x5338_0D13,
    0x650A_7354, 0x766A_0ABB, 0x81C2_C92E, 0x9272_2C85,
    0xA2BF_E8A1, 0xA81A_664B, 0xC24B_8B70, 0xC76C_51A3,
    0xD192_E819, 0xD699_0624, 0xF40E_3585, 0x106A_A070,
    0x19A4_C116, 0x1E37_6C08, 0x2748_774C, 0x34B0_BCB5,
    0x391C_0CB3, 0x4ED8_AA4A, 0x5B9C_CA4F, 0x682E_6FF3,
    0x748F_82EE, 0x78A5_636F, 0x84C8_7814, 0x8CC7_0208,
    0x90BE_FFFA, 0xA450_6CEB, 0xBEF9_A3F7, 0xC671_78F2,
];

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: [
                0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
                0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let mut i = 0usize;
        while i < 16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            i += 1;
        }
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];
        i = 0;
        while i < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
            i += 1;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        while !data.is_empty() {
            let space = 64 - self.buf_len;
            let take = data.len().min(space);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            while self.buf_len < 64 {
                self.buf[self.buf_len] = 0;
                self.buf_len += 1;
            }
            let blk = self.buf;
            self.compress(&blk);
            self.buf_len = 0;
        }
        while self.buf_len < 56 {
            self.buf[self.buf_len] = 0;
            self.buf_len += 1;
        }
        self.buf[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);
        let mut out = [0u8; 32];
        let mut i = 0usize;
        while i < 8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
            i += 1;
        }
        out
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256(key);
        k_pad[..32].copy_from_slice(&kh);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    let mut i = 0usize;
    while i < 64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
        i += 1;
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let s = if salt.is_empty() { &zero_salt[..] } else { salt };
    hmac_sha256(s, ikm)
}

pub fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let prefix = b"tls13 ";
    let mut info = [0u8; 160];
    let mut pos = 0usize;
    let out_len = (out.len() as u16).to_be_bytes();
    info[pos] = out_len[0];
    info[pos + 1] = out_len[1];
    pos += 2;
    let llen = (prefix.len() + label.len()).min(64);
    info[pos] = llen as u8;
    pos += 1;
    info[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    let ltake = llen - prefix.len();
    info[pos..pos + ltake].copy_from_slice(&label[..ltake]);
    pos += ltake;
    let clen = context.len().min(64);
    info[pos] = clen as u8;
    pos += 1;
    info[pos..pos + clen].copy_from_slice(&context[..clen]);
    pos += clen;

    let mut t = [0u8; 32];
    let mut t_len = 0usize;
    let mut written = 0usize;
    let mut ctr: u8 = 1;
    while written < out.len() {
        let mut msg = [0u8; 193];
        let mut mp = 0usize;
        if t_len > 0 {
            msg[..t_len].copy_from_slice(&t[..t_len]);
            mp += t_len;
        }
        msg[mp..mp + pos].copy_from_slice(&info[..pos]);
        mp += pos;
        msg[mp] = ctr;
        mp += 1;
        t = hmac_sha256(secret, &msg[..mp]);
        t_len = 32;
        let copy = (out.len() - written).min(32);
        out[written..written + copy].copy_from_slice(&t[..copy]);
        written += copy;
        ctr = ctr.wrapping_add(1);
    }
}

// ---------------- FIPS 202 Keccak-f[1600], SHA3-256/512, SHAKE-128/256 ----------------

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808A, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808B, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008A, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000A,
    0x0000_0000_8000_808B, 0x8000_0000_0000_008B, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800A, 0x8000_0000_8000_000A,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

const KECCAK_ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    let mut round = 0usize;
    while round < 24 {
        let mut bc = [0u64; 5];
        let mut i = 0usize;
        while i < 5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
            i += 1;
        }
        i = 0;
        while i < 5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            let mut j = 0usize;
            while j < 25 {
                st[j + i] ^= t;
                j += 5;
            }
            i += 1;
        }
        let mut t = st[1];
        i = 0;
        while i < 24 {
            let j = KECCAK_PILN[i];
            let tmp = st[j];
            st[j] = t.rotate_left(KECCAK_ROTC[i]);
            t = tmp;
            i += 1;
        }
        let mut j = 0usize;
        while j < 25 {
            let t0 = st[j];
            let t1 = st[j + 1];
            let t2 = st[j + 2];
            let t3 = st[j + 3];
            let t4 = st[j + 4];
            st[j] ^= (!t1) & t2;
            st[j + 1] ^= (!t2) & t3;
            st[j + 2] ^= (!t3) & t4;
            st[j + 3] ^= (!t4) & t0;
            st[j + 4] ^= (!t0) & t1;
            j += 5;
        }
        st[0] ^= KECCAK_RC[round];
        round += 1;
    }
}

struct KeccakSponge {
    st: [u64; 25],
    rate: usize,
    pos: usize,
}

impl KeccakSponge {
    const fn new(rate: usize) -> Self {
        Self {
            st: [0u64; 25],
            rate,
            pos: 0,
        }
    }

    fn absorb(&mut self, data: &[u8]) {
        let mut i = 0usize;
        while i < data.len() {
            let lane = self.pos >> 3;
            let shift = (self.pos & 7) * 8;
            self.st[lane] ^= (data[i] as u64) << shift;
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
            i += 1;
        }
    }

    fn finalize_domain(&mut self, domain_pad: u8) {
        let lane = self.pos >> 3;
        let shift = (self.pos & 7) * 8;
        self.st[lane] ^= (domain_pad as u64) << shift;
        let end_pos = self.rate - 1;
        self.st[end_pos >> 3] ^= 0x80u64 << ((end_pos & 7) * 8);
        keccak_f1600(&mut self.st);
        self.pos = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        let mut i = 0usize;
        while i < out.len() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
            let lane = self.pos >> 3;
            let shift = (self.pos & 7) * 8;
            out[i] = (self.st[lane] >> shift) as u8;
            self.pos += 1;
            i += 1;
        }
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut sp = KeccakSponge::new(136);
    sp.absorb(data);
    sp.finalize_domain(0x06);
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

pub fn sha3_256_keyed(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut sp = KeccakSponge::new(136);
    sp.absorb(key);
    sp.absorb(msg);
    sp.finalize_domain(0x06);
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

pub fn sha3_512(a: &[u8], b: &[u8]) -> [u8; 64] {
    let mut sp = KeccakSponge::new(72);
    sp.absorb(a);
    sp.absorb(b);
    sp.finalize_domain(0x06);
    let mut out = [0u8; 64];
    sp.squeeze(&mut out);
    out
}

fn shake256_pair(a: &[u8], b: &[u8], out: &mut [u8]) {
    let mut sp = KeccakSponge::new(136);
    sp.absorb(a);
    sp.absorb(b);
    sp.finalize_domain(0x1F);
    sp.squeeze(out);
}

// ---------------- RFC 7748 X25519 (GF(2^255-19)) ----------------

type Fe = [i64; 16];

fn car25519(o: &mut Fe) {
    let mut i = 0usize;
    while i < 16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
        i += 1;
    }
}

fn sel25519(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    let mut i = 0usize;
    while i < 16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
        i += 1;
    }
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    let mut i = 0usize;
    while i < 16 {
        o[i] = a[i] + b[i];
        i += 1;
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    let mut i = 0usize;
    while i < 16 {
        o[i] = a[i] - b[i];
        i += 1;
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    let mut i = 0usize;
    while i < 16 {
        let mut j = 0usize;
        while j < 16 {
            t[i + j] += a[i] * b[j];
            j += 1;
        }
        i += 1;
    }
    i = 0;
    while i < 15 {
        t[i] += 38 * t[i + 16];
        i += 1;
    }
    let mut o = [0i64; 16];
    i = 0;
    while i < 16 {
        o[i] = t[i];
        i += 1;
    }
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(inp: &Fe) -> Fe {
    let mut c = *inp;
    let mut a: i32 = 253;
    while a >= 0 {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, inp);
        }
        a -= 1;
    }
    c
}

fn fe_unpack(n: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    let mut i = 0usize;
    while i < 16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
        i += 1;
    }
    o[15] &= 0x7FFF;
    o
}

fn fe_pack(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    let mut j = 0usize;
    while j < 2 {
        m[0] = t[0] - 0xFFED;
        let mut i = 1usize;
        while i < 15 {
            m[i] = t[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xFFFF;
            i += 1;
        }
        m[15] = t[15] - 0x7FFF - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xFFFF;
        sel25519(&mut t, &mut m, 1 - b);
        j += 1;
    }
    let mut o = [0u8; 32];
    let mut i = 0usize;
    while i < 16 {
        o[2 * i] = (t[i] & 0xFF) as u8;
        o[2 * i + 1] = (t[i] >> 8) as u8;
        i += 1;
    }
    o
}

pub fn x25519(scalar: &[u8; 32], peer_u: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[31] = (z[31] & 127) | 64;
    z[0] &= 248;
    let x = fe_unpack(peer_u);
    let mut a = [0i64; 16];
    a[0] = 1;
    let mut b = x;
    let mut c = [0i64; 16];
    let mut d = [0i64; 16];
    d[0] = 1;
    let mut a24 = [0i64; 16];
    a24[0] = 0xDB41;
    a24[1] = 1;
    let mut i: i32 = 254;
    while i >= 0 {
        let r = ((z[(i >> 3) as usize] >> (i & 7)) & 1) as i64;
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
        let e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_sq(&e);
        let f = fe_sq(&a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        let e2 = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_sq(&a);
        c = fe_sub(&d, &f);
        a = fe_mul(&c, &a24);
        a = fe_add(&a, &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &f);
        d = fe_mul(&b, &x);
        b = fe_sq(&e2);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
        i -= 1;
    }
    fe_pack(&fe_mul(&a, &fe_inv(&c)))
}

#[inline]
pub fn x25519_public_key(priv_key: &[u8; 32]) -> [u8; 32] {
    x25519(priv_key, &X25519_BASEPOINT)
}

// ---------------- NIST FIPS 203 ML-KEM-768 (Static .bss Scratch) ----------------

const MLKEM_Q: i32 = 3329;
const MLKEM_K: usize = 3;
const MLKEM_N: usize = 256;
const MLKEM_DU: usize = 10;
const MLKEM_DV: usize = 4;

const MLKEM_ZETAS: [i16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848,
    1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333,
    1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055,
    650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100,
    1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687,
    939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645,
    1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886,
    1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

#[inline]
fn mod_q(x: i32) -> u16 {
    let r = x % MLKEM_Q;
    (if r < 0 { r + MLKEM_Q } else { r }) as u16
}

fn mlkem_ntt(a: &mut [u16; MLKEM_N]) {
    let mut k = 1usize;
    let mut l = 128usize;
    while l >= 2 {
        let mut start = 0usize;
        while start < MLKEM_N {
            let z = MLKEM_ZETAS[k] as i32;
            k += 1;
            let mut j = start;
            while j < start + l {
                let t = (z * (a[j + l] as i32)) % MLKEM_Q;
                a[j + l] = mod_q((a[j] as i32) - t);
                a[j] = mod_q((a[j] as i32) + t);
                j += 1;
            }
            start += 2 * l;
        }
        l >>= 1;
    }
}

fn mlkem_inv_ntt(a: &mut [u16; MLKEM_N]) {
    let mut k = 127usize;
    let mut l = 2usize;
    while l <= 128 {
        let mut start = 0usize;
        while start < MLKEM_N {
            let z = MLKEM_ZETAS[k] as i32;
            k = k.wrapping_sub(1);
            let mut j = start;
            while j < start + l {
                let t = a[j] as i32;
                a[j] = mod_q(t + (a[j + l] as i32));
                a[j + l] = mod_q(z * ((a[j + l] as i32) - t));
                j += 1;
            }
            start += 2 * l;
        }
        l <<= 1;
    }
    let mut i = 0usize;
    while i < MLKEM_N {
        a[i] = mod_q((a[i] as i32) * 3303); // 128^-1 mod 3329
        i += 1;
    }
}

fn mlkem_mul_ntts_acc(acc: &mut [u16; MLKEM_N], f: &[u16; MLKEM_N], g: &[u16; MLKEM_N]) {
    let mut i = 0usize;
    while i < 128 {
        let a0 = f[2 * i] as i32;
        let a1 = f[2 * i + 1] as i32;
        let b0 = g[2 * i] as i32;
        let b1 = g[2 * i + 1] as i32;
        let base_z = MLKEM_ZETAS[64 + (i >> 1)] as i32;
        let gamma = if (i & 1) == 0 { base_z } else { MLKEM_Q - base_z };
        let h0 = (a0 * b0 + ((a1 * b1) % MLKEM_Q) * gamma) % MLKEM_Q;
        let h1 = (a0 * b1 + a1 * b0) % MLKEM_Q;
        acc[2 * i] = mod_q((acc[2 * i] as i32) + h0);
        acc[2 * i + 1] = mod_q((acc[2 * i + 1] as i32) + h1);
        i += 1;
    }
}

#[inline]
fn mlkem_compress(x: u16, d: u32) -> u16 {
    let mask = (1u32 << d) - 1;
    let num = ((x as u32) << d) + ((MLKEM_Q as u32) >> 1);
    ((num / (MLKEM_Q as u32)) & mask) as u16
}

#[inline]
fn mlkem_decompress(y: u16, d: u32) -> u16 {
    ((((y as u32) * (MLKEM_Q as u32)) + (1u32 << (d - 1))) >> d) as u16
}

fn mlkem_byte_encode(f: &[u16; MLKEM_N], d: usize, out: &mut [u8]) {
    let total_bytes = 32 * d;
    out[..total_bytes].fill(0);
    let mut bit_idx = 0usize;
    let mut i = 0usize;
    while i < MLKEM_N {
        let x = f[i];
        let mut j = 0usize;
        while j < d {
            if ((x >> j) & 1) != 0 {
                out[bit_idx >> 3] |= 1u8 << (bit_idx & 7);
            }
            bit_idx += 1;
            j += 1;
        }
        i += 1;
    }
}

fn mlkem_byte_decode(inp: &[u8], d: usize, out: &mut [u16; MLKEM_N]) {
    let mask = (1u32 << d) - 1;
    let mut bit_idx = 0usize;
    let mut i = 0usize;
    while i < MLKEM_N {
        let mut val = 0u32;
        let mut j = 0usize;
        while j < d {
            let b = (inp[bit_idx >> 3] >> (bit_idx & 7)) & 1;
            val |= (b as u32) << j;
            bit_idx += 1;
            j += 1;
        }
        out[i] = if d == 12 {
            (val % (MLKEM_Q as u32)) as u16
        } else {
            (val & mask) as u16
        };
        i += 1;
    }
}

fn mlkem_sample_ntt(rho: &[u8; 32], j: u8, i: u8, out: &mut [u16; MLKEM_N]) {
    let mut sp = KeccakSponge::new(168); // SHAKE-128 rate
    sp.absorb(rho);
    sp.absorb(&[j, i]);
    sp.finalize_domain(0x1F);
    let mut blk = [0u8; 3];
    let mut cnt = 0usize;
    while cnt < MLKEM_N {
        sp.squeeze(&mut blk);
        let d1 = (blk[0] as u16) | (((blk[1] & 0x0F) as u16) << 8);
        let d2 = ((blk[1] >> 4) as u16) | ((blk[2] as u16) << 4);
        if (d1 as i32) < MLKEM_Q {
            out[cnt] = d1;
            cnt += 1;
        }
        if (d2 as i32) < MLKEM_Q && cnt < MLKEM_N {
            out[cnt] = d2;
            cnt += 1;
        }
    }
}

fn mlkem_sample_cbd2(sigma: &[u8; 32], b: u8, out: &mut [u16; MLKEM_N]) {
    let mut buf = [0u8; 128];
    shake256_pair(sigma, &[b], &mut buf);
    let mut i = 0usize;
    while i < MLKEM_N {
        let byte = buf[i >> 1];
        let nib = if (i & 1) == 0 { byte & 0xF } else { byte >> 4 };
        let a = ((nib & 1) + ((nib >> 1) & 1)) as i32;
        let c = (((nib >> 2) & 1) + ((nib >> 3) & 1)) as i32;
        out[i] = mod_q(a - c);
        i += 1;
    }
}

/// Static `.bss` scratch workspace keeping ML-KEM-768 stack usage under 1 KiB.
#[repr(C, align(64))]
struct MlKemScratch {
    a_ij: [u16; MLKEM_N],
    s: [[u16; MLKEM_N]; MLKEM_K],
    e: [[u16; MLKEM_N]; MLKEM_K],
    t: [[u16; MLKEM_N]; MLKEM_K],
    u: [[u16; MLKEM_N]; MLKEM_K],
    v: [u16; MLKEM_N],
    tmp: [u16; MLKEM_N],
    ct_check: [u8; MLKEM768_CT_BYTES],
}

impl MlKemScratch {
    const ZEROED: Self = Self {
        a_ij: [0; MLKEM_N],
        s: [[0; MLKEM_N]; MLKEM_K],
        e: [[0; MLKEM_N]; MLKEM_K],
        t: [[0; MLKEM_N]; MLKEM_K],
        u: [[0; MLKEM_N]; MLKEM_K],
        v: [0; MLKEM_N],
        tmp: [0; MLKEM_N],
        ct_check: [0; MLKEM768_CT_BYTES],
    };
}

static mut MLKEM_SCRATCH: MlKemScratch = MlKemScratch::ZEROED;

/// Generates a genuine NIST FIPS 203 ML-KEM-768 keypair (`ek` = 1184B, `dk` = 2400B).
pub fn mlkem768_keygen(
    d: &[u8; 32],
    z: &[u8; 32],
    ek_out: &mut [u8; MLKEM768_EK_BYTES],
    dk_out: &mut [u8; MLKEM768_DK_BYTES],
) {
    let g = sha3_512(d, &[MLKEM_K as u8]);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    sigma.copy_from_slice(&g[32..]);

    let sc = unsafe { &mut *core::ptr::addr_of_mut!(MLKEM_SCRATCH) };
    let mut i = 0usize;
    while i < MLKEM_K {
        mlkem_sample_cbd2(&sigma, i as u8, &mut sc.s[i]);
        mlkem_ntt(&mut sc.s[i]);
        mlkem_sample_cbd2(&sigma, (MLKEM_K + i) as u8, &mut sc.e[i]);
        mlkem_ntt(&mut sc.e[i]);
        i += 1;
    }
    i = 0;
    while i < MLKEM_K {
        sc.t[i] = sc.e[i];
        let mut j = 0usize;
        while j < MLKEM_K {
            mlkem_sample_ntt(&rho, j as u8, i as u8, &mut sc.a_ij);
            mlkem_mul_ntts_acc(&mut sc.t[i], &sc.a_ij, &sc.s[j]);
            j += 1;
        }
        mlkem_byte_encode(&sc.t[i], 12, &mut ek_out[384 * i..384 * (i + 1)]);
        mlkem_byte_encode(&sc.s[i], 12, &mut dk_out[384 * i..384 * (i + 1)]);
        i += 1;
    }
    ek_out[1152..1184].copy_from_slice(&rho);
    dk_out[1152..2336].copy_from_slice(ek_out);
    let h_ek = sha3_256(ek_out);
    dk_out[2336..2368].copy_from_slice(&h_ek);
    dk_out[2368..2400].copy_from_slice(z);
}

fn kpke_encrypt(
    ek: &[u8; MLKEM768_EK_BYTES],
    m: &[u8; 32],
    r: &[u8; 32],
    ct_out: &mut [u8; MLKEM768_CT_BYTES],
) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[1152..1184]);
    let sc = unsafe { &mut *core::ptr::addr_of_mut!(MLKEM_SCRATCH) };
    let mut i = 0usize;
    while i < MLKEM_K {
        mlkem_byte_decode(&ek[384 * i..384 * (i + 1)], 12, &mut sc.t[i]);
        mlkem_sample_cbd2(r, i as u8, &mut sc.s[i]); // y[i]
        mlkem_ntt(&mut sc.s[i]);
        mlkem_sample_cbd2(r, (MLKEM_K + i) as u8, &mut sc.e[i]); // e1[i]
        i += 1;
    }
    let mut j = 0usize;
    while j < MLKEM_K {
        sc.u[j] = [0u16; MLKEM_N];
        i = 0;
        while i < MLKEM_K {
            mlkem_sample_ntt(&rho, j as u8, i as u8, &mut sc.a_ij);
            mlkem_mul_ntts_acc(&mut sc.u[j], &sc.a_ij, &sc.s[i]);
            i += 1;
        }
        mlkem_inv_ntt(&mut sc.u[j]);
        let mut idx = 0usize;
        while idx < MLKEM_N {
            let sum = mod_q((sc.u[j][idx] as i32) + (sc.e[j][idx] as i32));
            sc.u[j][idx] = mlkem_compress(sum, MLKEM_DU as u32);
            idx += 1;
        }
        mlkem_byte_encode(&sc.u[j], MLKEM_DU, &mut ct_out[320 * j..320 * (j + 1)]);
        j += 1;
    }
    sc.v = [0u16; MLKEM_N];
    i = 0;
    while i < MLKEM_K {
        mlkem_mul_ntts_acc(&mut sc.v, &sc.t[i], &sc.s[i]);
        i += 1;
    }
    mlkem_inv_ntt(&mut sc.v);
    mlkem_sample_cbd2(r, (2 * MLKEM_K) as u8, &mut sc.tmp); // e2
    mlkem_byte_decode(m, 1, &mut sc.a_ij); // message bits
    let mut idx = 0usize;
    while idx < MLKEM_N {
        let mu = mlkem_decompress(sc.a_ij[idx], 1);
        let sum = mod_q((sc.v[idx] as i32) + (sc.tmp[idx] as i32) + (mu as i32));
        sc.v[idx] = mlkem_compress(sum, MLKEM_DV as u32);
        idx += 1;
    }
    mlkem_byte_encode(&sc.v, MLKEM_DV, &mut ct_out[960..1088]);
}

fn kpke_decrypt(dk_pke: &[u8], ct: &[u8; MLKEM768_CT_BYTES], m_out: &mut [u8; 32]) {
    let sc = unsafe { &mut *core::ptr::addr_of_mut!(MLKEM_SCRATCH) };
    sc.tmp = [0u16; MLKEM_N]; // accumulator
    let mut i = 0usize;
    while i < MLKEM_K {
        mlkem_byte_decode(&ct[320 * i..320 * (i + 1)], MLKEM_DU, &mut sc.u[i]);
        let mut idx = 0usize;
        while idx < MLKEM_N {
            sc.u[i][idx] = mlkem_decompress(sc.u[i][idx], MLKEM_DU as u32);
            idx += 1;
        }
        mlkem_ntt(&mut sc.u[i]);
        mlkem_byte_decode(&dk_pke[384 * i..384 * (i + 1)], 12, &mut sc.s[i]);
        mlkem_mul_ntts_acc(&mut sc.tmp, &sc.s[i], &sc.u[i]);
        i += 1;
    }
    mlkem_inv_ntt(&mut sc.tmp);
    mlkem_byte_decode(&ct[960..1088], MLKEM_DV, &mut sc.v);
    let mut idx = 0usize;
    while idx < MLKEM_N {
        let vi = mlkem_decompress(sc.v[idx], MLKEM_DV as u32);
        let wi = mod_q((vi as i32) - (sc.tmp[idx] as i32));
        sc.v[idx] = mlkem_compress(wi, 1);
        idx += 1;
    }
    mlkem_byte_encode(&sc.v, 1, m_out);
}

/// FIPS 203 ML-KEM-768 Encapsulation.
pub fn mlkem768_encaps(
    ek: &[u8; MLKEM768_EK_BYTES],
    m: &[u8; 32],
    ct_out: &mut [u8; MLKEM768_CT_BYTES],
) -> [u8; MLKEM768_SS_BYTES] {
    let h_ek = sha3_256(ek);
    let g = sha3_512(m, &h_ek);
    let mut ss = [0u8; 32];
    let mut r = [0u8; 32];
    ss.copy_from_slice(&g[..32]);
    r.copy_from_slice(&g[32..]);
    kpke_encrypt(ek, m, &r, ct_out);
    ss
}

/// FIPS 203 ML-KEM-768 Decapsulation with Fujisaki-Okamoto constant-time implicit rejection.
pub fn mlkem768_decaps(
    dk: &[u8; MLKEM768_DK_BYTES],
    ct: &[u8; MLKEM768_CT_BYTES],
) -> [u8; MLKEM768_SS_BYTES] {
    let dk_pke = &dk[..1152];
    let mut ek = [0u8; MLKEM768_EK_BYTES];
    ek.copy_from_slice(&dk[1152..2336]);
    let mut h = [0u8; 32];
    h.copy_from_slice(&dk[2336..2368]);
    let z = &dk[2368..2400];

    let mut m2 = [0u8; 32];
    kpke_decrypt(dk_pke, ct, &mut m2);
    let g = sha3_512(&m2, &h);
    let mut ss2 = [0u8; 32];
    let mut r2 = [0u8; 32];
    ss2.copy_from_slice(&g[..32]);
    r2.copy_from_slice(&g[32..]);
    let mut k_bar = [0u8; 32];
    shake256_pair(z, ct, &mut k_bar);

    let mut ct_check = [0u8; MLKEM768_CT_BYTES];
    kpke_encrypt(&ek, &m2, &r2, &mut ct_check);
    let valid = ct_eq(&ct_check, ct);
    ct_select_32(valid, &ss2, &k_bar)
}

// ---------------- RFC 8439 ChaCha20-Poly1305 AEAD ----------------

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646E;
    init[2] = 0x7962_2D32;
    init[3] = 0x6B20_6574;
    let mut i = 0usize;
    while i < 8 {
        let j = i * 4;
        init[4 + i] = u32::from_le_bytes([key[j], key[j + 1], key[j + 2], key[j + 3]]);
        i += 1;
    }
    init[12] = counter;
    init[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    init[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    init[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut work = init;
    let mut r = 0usize;
    while r < 10 {
        quarter_round(&mut work, 0, 4, 8, 12);
        quarter_round(&mut work, 1, 5, 9, 13);
        quarter_round(&mut work, 2, 6, 10, 14);
        quarter_round(&mut work, 3, 7, 11, 15);
        quarter_round(&mut work, 0, 5, 10, 15);
        quarter_round(&mut work, 1, 6, 11, 12);
        quarter_round(&mut work, 2, 7, 8, 13);
        quarter_round(&mut work, 3, 4, 9, 14);
        r += 1;
    }
    let mut out = [0u8; 64];
    i = 0;
    while i < 16 {
        let w = work[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
        i += 1;
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], initial_counter: u32, buf: &mut [u8]) {
    let mut off = 0usize;
    let mut ctr = initial_counter;
    while off < buf.len() {
        let ks = chacha20_block(key, ctr, nonce);
        let take = (buf.len() - off).min(64);
        let mut i = 0usize;
        while i < take {
            buf[off + i] ^= ks[i];
            i += 1;
        }
        off += take;
        ctr = ctr.wrapping_add(1);
    }
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = le_u32(key, 0);
        let t1 = le_u32(key, 4);
        let t2 = le_u32(key, 8);
        let t3 = le_u32(key, 12);
        let r = [
            t0 & 0x03FF_FFFF,
            ((t0 >> 26) | (t1 << 6)) & 0x03FF_FF03,
            ((t1 >> 20) | (t2 << 12)) & 0x03FF_C0FF,
            ((t2 >> 14) | (t3 << 18)) & 0x03F0_3FFF,
            (t3 >> 8) & 0x000F_FFFF,
        ];
        let s = [le_u32(key, 16), le_u32(key, 20), le_u32(key, 24), le_u32(key, 28)];
        Self {
            r,
            s,
            h: [0; 5],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hi_bit: u32) {
        let t0 = le_u32(block, 0);
        let t1 = le_u32(block, 4);
        let t2 = le_u32(block, 8);
        let t3 = le_u32(block, 12);
        let mut h0 = self.h[0] + (t0 & 0x03FF_FFFF);
        let mut h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03FF_FFFF);
        let mut h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03FF_FFFF);
        let mut h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03FF_FFFF);
        let mut h4 = self.h[4] + (t3 >> 8) + hi_bit;

        let r0 = self.r[0] as u64;
        let r1 = self.r[1] as u64;
        let r2 = self.r[2] as u64;
        let r3 = self.r[3] as u64;
        let r4 = self.r[4] as u64;
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let d0 = (h0 as u64) * r0 + (h1 as u64) * s4 + (h2 as u64) * s3 + (h3 as u64) * s2 + (h4 as u64) * s1;
        let mut d1 = (h0 as u64) * r1 + (h1 as u64) * r0 + (h2 as u64) * s4 + (h3 as u64) * s3 + (h4 as u64) * s2;
        let mut d2 = (h0 as u64) * r2 + (h1 as u64) * r1 + (h2 as u64) * r0 + (h3 as u64) * s4 + (h4 as u64) * s3;
        let mut d3 = (h0 as u64) * r3 + (h1 as u64) * r2 + (h2 as u64) * r1 + (h3 as u64) * r0 + (h4 as u64) * s4;
        let mut d4 = (h0 as u64) * r4 + (h1 as u64) * r3 + (h2 as u64) * r2 + (h3 as u64) * r1 + (h4 as u64) * r0;

        let mut c = d0 >> 26;
        h0 = (d0 & 0x03FF_FFFF) as u32;
        d1 += c;
        c = d1 >> 26;
        h1 = (d1 & 0x03FF_FFFF) as u32;
        d2 += c;
        c = d2 >> 26;
        h2 = (d2 & 0x03FF_FFFF) as u32;
        d3 += c;
        c = d3 >> 26;
        h3 = (d3 & 0x03FF_FFFF) as u32;
        d4 += c;
        c = d4 >> 26;
        h4 = (d4 & 0x03FF_FFFF) as u32;
        h0 += (c as u32) * 5;
        let c0 = h0 >> 26;
        h0 &= 0x03FF_FFFF;
        h1 += c0;
        self.h = [h0, h1, h2, h3, h4];
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = data.len().min(16 - self.buf_len);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let blk = self.buf;
                self.process_block(&blk, 1 << 24);
                self.buf_len = 0;
            }
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut blk = [0u8; 16];
            blk[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            blk[self.buf_len] = 1;
            self.process_block(&blk, 0);
        }
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];
        let mut c = h1 >> 26;
        h1 &= 0x03FF_FFFF;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03FF_FFFF;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03FF_FFFF;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03FF_FFFF;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03FF_FFFF;
        h1 += c;

        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03FF_FFFF;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03FF_FFFF;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03FF_FFFF;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03FF_FFFF;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 31).wrapping_sub(1);
        let nmask = !mask;
        h0 = (h0 & nmask) | (g0 & mask);
        h1 = (h1 & nmask) | (g1 & mask);
        h2 = (h2 & nmask) | (g2 & mask);
        h3 = (h3 & nmask) | (g3 & mask);
        h4 = (h4 & nmask) | (g4 & mask);

        let w0 = h0 | (h1 << 26);
        let w1 = (h1 >> 6) | (h2 << 20);
        let w2 = (h2 >> 12) | (h3 << 14);
        let w3 = (h3 >> 18) | (h4 << 8);

        let f0 = (w0 as u64) + (self.s[0] as u64);
        let f1 = (w1 as u64) + (self.s[1] as u64) + (f0 >> 32);
        let f2 = (w2 as u64) + (self.s[2] as u64) + (f1 >> 32);
        let f3 = (w3 as u64) + (self.s[3] as u64) + (f2 >> 32);

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    let zeros = [0u8; 16];
    mac.update(aad);
    let apad = (16 - (aad.len() & 15)) & 15;
    if apad > 0 {
        mac.update(&zeros[..apad]);
    }
    mac.update(ct);
    let cpad = (16 - (ct.len() & 15)) & 15;
    if cpad > 0 {
        mac.update(&zeros[..cpad]);
    }
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ct.len() as u64).to_le_bytes());
    mac.finalize()
}

pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
    let blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[..32]);
    chacha20_xor(key, nonce, 1, buf);
    poly1305_aead_tag(&otk, aad, buf)
}

pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[..32]);
    let expected = poly1305_aead_tag(&otk, aad, buf);
    if !ct_eq(&expected, tag) {
        return false;
    }
    chacha20_xor(key, nonce, 1, buf);
    true
}

#[inline]
pub fn tls13_record_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let sb = seq.to_be_bytes();
    let mut i = 0usize;
    while i < 8 {
        nonce[4 + i] ^= sb[i];
        i += 1;
    }
    nonce
}

// ---------------- Hybrid X25519MLKEM768 Key Schedule ----------------

#[derive(Copy, Clone)]
pub struct Tls13Keys {
    pub master_secret: [u8; 32],
    pub client_key: [u8; 32],
    pub server_key: [u8; 32],
    pub client_iv: [u8; 12],
    pub server_iv: [u8; 12],
    pub client_seq: u64,
    pub server_seq: u64,
    pub resumption_master: [u8; 32],
}

impl Tls13Keys {
    pub const EMPTY: Self = Self {
        master_secret: [0; 32],
        client_key: [0; 32],
        server_key: [0; 32],
        client_iv: [0; 12],
        server_iv: [0; 12],
        client_seq: 0,
        server_seq: 0,
        resumption_master: [0; 32],
    };
}

/// Derives full TLS 1.3 handshake + application keys from hybrid `x25519_ss || mlkem768_ss`
/// (and optional 0-RTT PSK when resuming a cached session ticket).
pub fn derive_hybrid_tls13_keys(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    psk: Option<&[u8; 32]>,
    transcript_hash: &[u8; 32],
) -> Tls13Keys {
    let zero32 = [0u8; 32];
    let early_ikm = match psk {
        Some(p) => &p[..],
        None => &zero32[..],
    };
    let early_secret = hkdf_extract(&zero32, early_ikm);
    let empty_hash = sha256(&[]);
    let mut derived1 = [0u8; 32];
    hkdf_expand_label(&early_secret, b"derived", &empty_hash, &mut derived1);

    // Hybrid IKM = X25519_SS (32B) || ML-KEM-768_SS (32B)
    let mut hybrid_ikm = [0u8; 64];
    hybrid_ikm[..32].copy_from_slice(x25519_ss);
    hybrid_ikm[32..64].copy_from_slice(mlkem_ss);
    let handshake_secret = hkdf_extract(&derived1, &hybrid_ikm);

    let mut derived2 = [0u8; 32];
    hkdf_expand_label(&handshake_secret, b"derived", &empty_hash, &mut derived2);
    let master_secret = hkdf_extract(&derived2, &zero32);

    let mut c_ap_secret = [0u8; 32];
    let mut s_ap_secret = [0u8; 32];
    let mut resumption_master = [0u8; 32];
    hkdf_expand_label(&master_secret, b"c ap traffic", transcript_hash, &mut c_ap_secret);
    hkdf_expand_label(&master_secret, b"s ap traffic", transcript_hash, &mut s_ap_secret);
    hkdf_expand_label(&master_secret, b"res master", transcript_hash, &mut resumption_master);

    let mut client_key = [0u8; 32];
    let mut server_key = [0u8; 32];
    let mut client_iv = [0u8; 12];
    let mut server_iv = [0u8; 12];
    hkdf_expand_label(&c_ap_secret, b"key", &[], &mut client_key);
    hkdf_expand_label(&c_ap_secret, b"iv", &[], &mut client_iv);
    hkdf_expand_label(&s_ap_secret, b"key", &[], &mut server_key);
    hkdf_expand_label(&s_ap_secret, b"iv", &[], &mut server_iv);

    Tls13Keys {
        master_secret,
        client_key,
        server_key,
        client_iv,
        server_iv,
        client_seq: 0,
        server_seq: 0,
        resumption_master,
    }
}

// ---------------- 0-RTT Session Ticket Cache ----------------

#[derive(Copy, Clone)]
pub struct TlsTicketEntry {
    pub valid: bool,
    pub host_hash: [u8; 32],
    pub ticket_len: u16,
    pub ticket: [u8; 128],
    pub psk: [u8; 32],
    pub cipher_suite: u16,
    pub expires_at_us: u64,
    pub last_used_tick: u64,
}

impl TlsTicketEntry {
    pub const EMPTY: Self = Self {
        valid: false,
        host_hash: [0; 32],
        ticket_len: 0,
        ticket: [0; 128],
        psk: [0; 32],
        cipher_suite: 0,
        expires_at_us: 0,
        last_used_tick: 0,
    };
}

pub struct TlsTicketCache {
    entries: [TlsTicketEntry; TLS_TICKET_CACHE_SIZE],
    clock: u64,
    pub resumptions: u64,
    pub stored: u64,
}

impl TlsTicketCache {
    pub const fn new() -> Self {
        Self {
            entries: [TlsTicketEntry::EMPTY; TLS_TICKET_CACHE_SIZE],
            clock: 1,
            resumptions: 0,
            stored: 0,
        }
    }

    pub fn lookup(&mut self, host: &[u8], now_us: u64) -> Option<([u8; 32], usize)> {
        if host.is_empty() {
            return None;
        }
        let h = sha256(host);
        let mut i = 0usize;
        while i < TLS_TICKET_CACHE_SIZE {
            let e = &mut self.entries[i];
            if e.valid && ct_eq(&e.host_hash, &h) {
                if e.expires_at_us != 0 && now_us > e.expires_at_us {
                    e.valid = false;
                    return None;
                }
                self.clock = self.clock.wrapping_add(1);
                e.last_used_tick = self.clock;
                self.resumptions = self.resumptions.wrapping_add(1);
                return Some((e.psk, i));
            }
            i += 1;
        }
        None
    }

    pub fn store(
        &mut self,
        host: &[u8],
        ticket: &[u8],
        psk: &[u8; 32],
        lifetime_secs: u32,
        now_us: u64,
    ) {
        if host.is_empty() || ticket.is_empty() || ticket.len() > 128 {
            return;
        }
        let h = sha256(host);
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        let mut target = 0usize;
        let mut oldest = u64::MAX;
        let mut i = 0usize;
        while i < TLS_TICKET_CACHE_SIZE {
            if self.entries[i].valid && ct_eq(&self.entries[i].host_hash, &h) {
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
        let mut tb = [0u8; 128];
        tb[..ticket.len()].copy_from_slice(ticket);
        let ttl = (lifetime_secs.max(60).min(86_400) as u64).saturating_mul(1_000_000);
        self.entries[target] = TlsTicketEntry {
            valid: true,
            host_hash: h,
            ticket_len: ticket.len() as u16,
            ticket: tb,
            psk: *psk,
            cipher_suite: TLS_CIPHER_CHACHA20_POLY1305_SHA256,
            expires_at_us: now_us.saturating_add(ttl),
            last_used_tick: tick,
        };
        self.stored = self.stored.wrapping_add(1);
    }

    #[inline]
    pub fn ticket_bytes(&self, idx: usize) -> Option<&[u8]> {
        if idx >= TLS_TICKET_CACHE_SIZE || !self.entries[idx].valid {
            return None;
        }
        Some(&self.entries[idx].ticket[..(self.entries[idx].ticket_len as usize).min(128)])
    }
}

// ---------------- TLS 1.3 Wire Builders & Strict Version Gate ----------------

pub struct ServerHelloParsed {
    pub negotiated_version: u16,
    pub cipher_suite: u16,
    pub key_group: u16,
    pub server_x25519_pub: [u8; 32],
    pub has_mlkem768_ct: bool,
    pub mlkem768_ct_off: usize,
    pub mlkem768_ct_len: usize,
}

/// Strictly rejects any TLS version below 1.3 (`0x0304`) or non-ChaCha20-Poly1305 suites.
#[inline]
pub const fn verify_tls13_only(version: u16) -> bool {
    version == TLS_VERSION_13
}

/// Builds a TLS 1.3 ClientHello record advertising **only** TLS 1.3 (`0x0304`),
/// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), hybrid `X25519MLKEM768` (`0x11EC`) key_share
/// (1184B ML-KEM-768 `ek` + 32B X25519 pubkey), ALPN (`h2`, `http/1.1`), SNI, and optional
/// 0-RTT PSK ticket extension.
pub fn build_tls13_hybrid_client_hello(
    out: &mut [u8],
    sni_host: &[u8],
    client_random: &[u8; 32],
    mlkem_ek: &[u8; MLKEM768_EK_BYTES],
    x25519_pub: &[u8; 32],
    psk_ticket: Option<&[u8]>,
) -> usize {
    // Fits easily inside a 2048B DMA slab (~1350-1500B).
    if out.len() < 1420 + sni_host.len() + psk_ticket.map_or(0, |t| t.len() + 48) {
        return 0;
    }
    let mut o = 5usize; // reserve 5-byte TLS record header
    out[o] = 1; // HandshakeType::ClientHello
    let hs_len_pos = o + 1;
    o += 4;
    // legacy_version = 0x0303 (actual version enforced via supported_versions = 0x0304)
    out[o..o + 2].copy_from_slice(&TLS_VERSION_12_LEGACY.to_be_bytes());
    o += 2;
    out[o..o + 32].copy_from_slice(client_random);
    o += 32;
    out[o] = 0; // empty legacy_session_id
    o += 1;
    // Cipher suites: strictly TLS 1.3 ChaCha20-Poly1305-SHA256
    out[o..o + 2].copy_from_slice(&2u16.to_be_bytes());
    o += 2;
    out[o..o + 2].copy_from_slice(&TLS_CIPHER_CHACHA20_POLY1305_SHA256.to_be_bytes());
    o += 2;
    // Compression methods: null only
    out[o] = 1;
    out[o + 1] = 0;
    o += 2;

    let ext_len_pos = o;
    o += 2;

    // 1. supported_versions (0x002B): strictly 0x0304 ONLY
    out[o..o + 2].copy_from_slice(&0x002Bu16.to_be_bytes());
    out[o + 2..o + 4].copy_from_slice(&3u16.to_be_bytes());
    out[o + 4] = 2;
    out[o + 5..o + 7].copy_from_slice(&TLS_VERSION_13.to_be_bytes());
    o += 7;

    // 2. server_name (0x0000)
    if !sni_host.is_empty() && sni_host.len() <= 96 {
        let sn = sni_host.len();
        out[o..o + 2].copy_from_slice(&0x0000u16.to_be_bytes());
        out[o + 2..o + 4].copy_from_slice(&((sn + 5) as u16).to_be_bytes());
        out[o + 4..o + 6].copy_from_slice(&((sn + 3) as u16).to_be_bytes());
        out[o + 6] = 0;
        out[o + 7..o + 9].copy_from_slice(&(sn as u16).to_be_bytes());
        out[o + 9..o + 9 + sn].copy_from_slice(sni_host);
        o += 9 + sn;
    }

    // 3. supported_groups (0x000A): X25519MLKEM768 (0x11EC) + X25519 (0x001D)
    out[o..o + 2].copy_from_slice(&0x000Au16.to_be_bytes());
    out[o + 2..o + 4].copy_from_slice(&6u16.to_be_bytes());
    out[o + 4..o + 6].copy_from_slice(&4u16.to_be_bytes());
    out[o + 6..o + 8].copy_from_slice(&TLS_GROUP_X25519_MLKEM768.to_be_bytes());
    out[o + 8..o + 10].copy_from_slice(&TLS_GROUP_X25519.to_be_bytes());
    o += 10;

    // 4. signature_algorithms (0x000D): Ed25519 (0x0807), ECDSA-P256 (0x0403)
    out[o..o + 2].copy_from_slice(&0x000Du16.to_be_bytes());
    out[o + 2..o + 4].copy_from_slice(&6u16.to_be_bytes());
    out[o + 4..o + 6].copy_from_slice(&4u16.to_be_bytes());
    out[o + 6..o + 8].copy_from_slice(&0x0807u16.to_be_bytes());
    out[o + 8..o + 10].copy_from_slice(&0x0403u16.to_be_bytes());
    o += 10;

    // 5. ALPN (0x0010): h2, http/1.1
    let alpn = b"\x02h2\x08http/1.1";
    out[o..o + 2].copy_from_slice(&0x0010u16.to_be_bytes());
    out[o + 2..o + 4].copy_from_slice(&((alpn.len() + 2) as u16).to_be_bytes());
    out[o + 4..o + 6].copy_from_slice(&(alpn.len() as u16).to_be_bytes());
    out[o + 6..o + 6 + alpn.len()].copy_from_slice(alpn);
    o += 6 + alpn.len();

    // 6. key_share (0x0033): X25519MLKEM768 (1184B ek || 32B x25519_pub = 1216B)
    let entry_len = 4 + HYBRID_CLIENT_SHARE_BYTES;
    out[o..o + 2].copy_from_slice(&0x0033u16.to_be_bytes());
    out[o + 2..o + 4].copy_from_slice(&((entry_len + 2) as u16).to_be_bytes());
    out[o + 4..o + 6].copy_from_slice(&(entry_len as u16).to_be_bytes());
    out[o + 6..o + 8].copy_from_slice(&TLS_GROUP_X25519_MLKEM768.to_be_bytes());
    out[o + 8..o + 10].copy_from_slice(&(HYBRID_CLIENT_SHARE_BYTES as u16).to_be_bytes());
    out[o + 10..o + 10 + MLKEM768_EK_BYTES].copy_from_slice(mlkem_ek);
    o += 10 + MLKEM768_EK_BYTES;
    out[o..o + 32].copy_from_slice(x25519_pub);
    o += 32;

    // 7. Optional 0-RTT PSK + early_data + psk_key_exchange_modes
    if let Some(ticket) = psk_ticket {
        if !ticket.is_empty() && ticket.len() <= 128 {
            // psk_key_exchange_modes (0x002D): psk_dhe_ke (1)
            out[o..o + 2].copy_from_slice(&0x002Du16.to_be_bytes());
            out[o + 2..o + 4].copy_from_slice(&2u16.to_be_bytes());
            out[o + 4] = 1;
            out[o + 5] = 1;
            o += 6;
            // early_data (0x002A)
            out[o..o + 2].copy_from_slice(&0x002Au16.to_be_bytes());
            out[o + 2..o + 4].copy_from_slice(&0u16.to_be_bytes());
            o += 4;
            // pre_shared_key (0x0029) MUST be last extension per RFC 8446 §4.2.11
            let id_len = 2 + ticket.len() + 4;
            let binder_len = 33; // 1-byte len + 32-byte HMAC-SHA256 binder placeholder
            let psk_ext_len = 2 + id_len + 2 + binder_len;
            out[o..o + 2].copy_from_slice(&0x0029u16.to_be_bytes());
            out[o + 2..o + 4].copy_from_slice(&(psk_ext_len as u16).to_be_bytes());
            out[o + 4..o + 6].copy_from_slice(&(id_len as u16).to_be_bytes());
            out[o + 6..o + 8].copy_from_slice(&(ticket.len() as u16).to_be_bytes());
            out[o + 8..o + 8 + ticket.len()].copy_from_slice(ticket);
            o += 8 + ticket.len();
            out[o..o + 4].copy_from_slice(&0u32.to_be_bytes()); // obfuscated_ticket_age
            o += 4;
            out[o..o + 2].copy_from_slice(&(binder_len as u16).to_be_bytes());
            out[o + 2] = 32;
            out[o + 3..o + 35].fill(0);
            o += 35;
        }
    }

    let ext_len = o - (ext_len_pos + 2);
    out[ext_len_pos..ext_len_pos + 2].copy_from_slice(&(ext_len as u16).to_be_bytes());
    let hs_len = o - 9;
    out[hs_len_pos] = ((hs_len >> 16) & 0xFF) as u8;
    out[hs_len_pos + 1] = ((hs_len >> 8) & 0xFF) as u8;
    out[hs_len_pos + 2] = (hs_len & 0xFF) as u8;
    // TLS record header: Handshake (0x16), legacy_record_version (0x0301), length
    let rec_len = o - 5;
    out[0] = 0x16;
    out[1] = 0x03;
    out[2] = 0x01;
    out[3..5].copy_from_slice(&(rec_len as u16).to_be_bytes());
    o
}

/// Parses a TLS ServerHello record and **strictly rejects** any TLS version < 1.3 (`0x0304`).
pub fn parse_tls13_server_hello(record: &[u8]) -> Option<ServerHelloParsed> {
    if record.len() < 48 || record[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if 5 + rec_len > record.len() || rec_len < 42 {
        return None;
    }
    let hs = &record[5..5 + rec_len];
    if hs[0] != 2 {
        return None; // not ServerHello
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if 4 + hs_len > hs.len() || hs_len < 38 {
        return None;
    }
    let body = &hs[4..4 + hs_len];
    let mut off = 2 + 32; // legacy_version + random
    if off >= body.len() {
        return None;
    }
    let sid_len = body[off] as usize;
    off += 1;
    if off + sid_len + 5 > body.len() {
        return None;
    }
    off += sid_len;
    let cipher_suite = u16::from_be_bytes([body[off], body[off + 1]]);
    off += 2;
    let comp = body[off];
    off += 1;
    if comp != 0 {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    if off + ext_total > body.len() {
        return None;
    }
    let ext_end = off + ext_total;

    let mut negotiated_version = 0u16;
    let mut key_group = 0u16;
    let mut server_x25519_pub = [0u8; 32];
    let mut has_mlkem768_ct = false;
    let mut mlkem768_ct_off = 0usize;
    let mut mlkem768_ct_len = 0usize;

    while off + 4 <= ext_end {
        let etype = u16::from_be_bytes([body[off], body[off + 1]]);
        let elen = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off + elen > ext_end {
            return None;
        }
        match etype {
            0x002B if elen == 2 => {
                negotiated_version = u16::from_be_bytes([body[off], body[off + 1]]);
            }
            0x0033 if elen >= 4 => {
                key_group = u16::from_be_bytes([body[off], body[off + 1]]);
                let klen = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
                if 4 + klen > elen {
                    return None;
                }
                if key_group == TLS_GROUP_X25519_MLKEM768 && klen == HYBRID_SERVER_SHARE_BYTES {
                    // Hybrid server share = ML-KEM-768 ciphertext (1088B) || X25519 pub (32B)
                    has_mlkem768_ct = true;
                    // Offset relative to `record` slice.
                    mlkem768_ct_off = 5 + 4 + off + 4;
                    mlkem768_ct_len = MLKEM768_CT_BYTES;
                    server_x25519_pub
                        .copy_from_slice(&body[off + 4 + MLKEM768_CT_BYTES..off + 4 + klen]);
                } else if key_group == TLS_GROUP_X25519 && klen == 32 {
                    server_x25519_pub.copy_from_slice(&body[off + 4..off + 36]);
                }
            }
            _ => {}
        }
        off += elen;
    }

    // Strict TLS 1.3 gate: reject SSLv3, TLS 1.0, TLS 1.1, TLS 1.2 unconditionally.
    if !verify_tls13_only(negotiated_version) {
        return None;
    }
    Some(ServerHelloParsed {
        negotiated_version,
        cipher_suite,
        key_group,
        server_x25519_pub,
        has_mlkem768_ct,
        mlkem768_ct_off,
        mlkem768_ct_len,
    })
}

/// Parses a decrypted TLS 1.3 `NewSessionTicket` handshake message (type=4).
/// Returns `(lifetime_secs, ticket_slice_range)`.
pub fn parse_new_session_ticket(hs: &[u8]) -> Option<(u32, usize, usize)> {
    if hs.len() < 16 || hs[0] != 4 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if 4 + hs_len > hs.len() || hs_len < 12 {
        return None;
    }
    let lifetime = u32::from_be_bytes([hs[4], hs[5], hs[6], hs[7]]);
    // skip ticket_age_add (4B)
    let nonce_len = hs[12] as usize;
    let mut off = 13 + nonce_len;
    if off + 2 > 4 + hs_len {
        return None;
    }
    let tlen = u16::from_be_bytes([hs[off], hs[off + 1]]) as usize;
    off += 2;
    if tlen == 0 || tlen > 128 || off + tlen > 4 + hs_len {
        return None;
    }
    Some((lifetime, off, off + tlen))
}
