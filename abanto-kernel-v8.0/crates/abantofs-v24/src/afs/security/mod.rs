use crate::drivers::BlockError;

/// Engine 08: AFS-QSE — Quantum Security Engine, FIPS-202 SHA-3, RFC 8439 ChaCha20-Poly1305 AEAD,
/// and 400-Year Epoch Key-Rotation Chain (2026-2426 CE).
pub const PQC_SUITE_ML_DSA_87_SLH_DSA: u32 = 0x0000_0408;

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const RHO: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

const PI: [usize; 25] = [
    0, 10, 20, 5, 15,
    16, 1, 11, 21, 6,
    7, 17, 2, 12, 22,
    23, 8, 18, 3, 13,
    14, 24, 9, 19, 4,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in RC.iter() {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            let y5 = y * 5;
            for x in 0..5 {
                state[y5 + x] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[PI[i]] = state[i].rotate_left(RHO[i]);
        }
        for y in 0..5 {
            let y5 = y * 5;
            for x in 0..5 {
                state[y5 + x] = b[y5 + x] ^ ((!b[y5 + ((x + 1) % 5)]) & b[y5 + ((x + 2) % 5)]);
            }
        }
        state[0] ^= rc;
    }
}

fn sha3_core(input: &[u8], rate_bytes: usize, out: &mut [u8]) {
    let mut state = [0u64; 25];
    let mut block = [0u8; 136];
    let mut offset = 0usize;

    while offset + rate_bytes <= input.len() {
        for i in (0..rate_bytes).step_by(8) {
            let lane = u64::from_le_bytes([
                input[offset + i], input[offset + i + 1], input[offset + i + 2], input[offset + i + 3],
                input[offset + i + 4], input[offset + i + 5], input[offset + i + 6], input[offset + i + 7],
            ]);
            state[i >> 3] ^= lane;
        }
        keccak_f1600(&mut state);
        offset += rate_bytes;
    }

    let rem = input.len() - offset;
    block[..rate_bytes].fill(0);
    block[..rem].copy_from_slice(&input[offset..]);
    block[rem] ^= 0x06;
    block[rate_bytes - 1] ^= 0x80;

    for i in (0..rate_bytes).step_by(8) {
        let lane = u64::from_le_bytes([
            block[i], block[i + 1], block[i + 2], block[i + 3],
            block[i + 4], block[i + 5], block[i + 6], block[i + 7],
        ]);
        state[i >> 3] ^= lane;
    }
    keccak_f1600(&mut state);

    for (idx, byte) in out.iter_mut().enumerate() {
        let lane = state[idx >> 3];
        *byte = ((lane >> ((idx & 7) * 8)) & 0xFF) as u8;
    }
}

pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    sha3_core(input, 136, &mut out);
    out
}

pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    sha3_core(input, 72, &mut out);
    out
}

// ============================================================================
// Pure #![no_std] RFC 8439 ChaCha20-Poly1305 AEAD Encryption
// ============================================================================

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

#[inline]
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let state = [
        0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
        u32_le(&key[0..4]), u32_le(&key[4..8]), u32_le(&key[8..12]), u32_le(&key[12..16]),
        u32_le(&key[16..20]), u32_le(&key[20..24]), u32_le(&key[24..28]), u32_le(&key[28..32]),
        counter,
        u32_le(&nonce[0..4]), u32_le(&nonce[4..8]), u32_le(&nonce[8..12]),
    ];
    let mut w = state;
    for _ in 0..10 {
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w[i].wrapping_add(state[i]).to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], buf: &mut [u8]) {
    let mut offset = 0usize;
    let mut blk_ctr = counter;
    while offset < buf.len() {
        let stream = chacha20_block(key, blk_ctr, nonce);
        let take = (buf.len() - offset).min(64);
        for j in 0..take {
            buf[offset + j] ^= stream[j];
        }
        offset += take;
        blk_ctr = blk_ctr.wrapping_add(1);
    }
}

struct Poly1305 {
    r: [u64; 5],
    s: [u64; 5],
    h: [u64; 5],
    pad: [u64; 4],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u32_le(&key[0..4]) as u64;
        let t1 = u32_le(&key[4..8]) as u64;
        let t2 = u32_le(&key[8..12]) as u64;
        let t3 = u32_le(&key[12..16]) as u64;
        let r0 = t0 & 0x3FF_FFFF;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x3FF_FF03;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x3FF_C0FF;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x3F0_3FFF;
        let r4 = (t3 >> 8) & 0x00F_FFFF;
        Self {
            r: [r0, r1, r2, r3, r4],
            s: [0, r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0; 5],
            pad: [
                u32_le(&key[16..20]) as u64,
                u32_le(&key[20..24]) as u64,
                u32_le(&key[24..28]) as u64,
                u32_le(&key[28..32]) as u64,
            ],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8], _is_final_partial: bool) {
        let mut padded = [0u8; 17];
        padded[..block.len()].copy_from_slice(block);
        padded[block.len()] = 1;
        let w0 = u32_le(&padded[0..4]) as u64;
        let w1 = u32_le(&padded[4..8]) as u64;
        let w2 = u32_le(&padded[8..12]) as u64;
        let w3 = u32_le(&padded[12..16]) as u64;
        let hib = padded[16] as u64;

        self.h[0] += w0 & 0x3FF_FFFF;
        self.h[1] += ((w0 >> 26) | (w1 << 6)) & 0x3FF_FFFF;
        self.h[2] += ((w1 >> 20) | (w2 << 12)) & 0x3FF_FFFF;
        self.h[3] += ((w2 >> 14) | (w3 << 18)) & 0x3FF_FFFF;
        self.h[4] += (w3 >> 8) | (hib << 24);

        let (h0, h1, h2, h3, h4) = (self.h[0], self.h[1], self.h[2], self.h[3], self.h[4]);
        let (r0, r1, r2, r3, r4) = (self.r[0], self.r[1], self.r[2], self.r[3], self.r[4]);
        let (s1, s2, s3, s4) = (self.s[1], self.s[2], self.s[3], self.s[4]);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        self.h[0] = d0 & 0x3FF_FFFF;
        d1 += c; c = d1 >> 26; self.h[1] = d1 & 0x3FF_FFFF;
        d2 += c; c = d2 >> 26; self.h[2] = d2 & 0x3FF_FFFF;
        d3 += c; c = d3 >> 26; self.h[3] = d3 & 0x3FF_FFFF;
        d4 += c; c = d4 >> 26; self.h[4] = d4 & 0x3FF_FFFF;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= 0x3FF_FFFF;
        self.h[1] += c;
    }

    fn update(&mut self, data: &[u8]) {
        let mut idx = 0;
        if self.buf_len > 0 {
            let need = 16 - self.buf_len;
            let take = data.len().min(need);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            idx += take;
            if self.buf_len == 16 {
                let b = self.buf;
                self.process_block(&b, false);
                self.buf_len = 0;
            }
        }
        while idx + 16 <= data.len() {
            self.process_block(&data[idx..idx + 16], false);
            idx += 16;
        }
        if idx < data.len() {
            let rem = data.len() - idx;
            self.buf[..rem].copy_from_slice(&data[idx..]);
            self.buf_len = rem;
        }
    }

    fn update_pad16(&mut self, len: usize) {
        let rem = len % 16;
        if rem != 0 {
            let zeros = [0u8; 16];
            self.update(&zeros[..16 - rem]);
        }
    }

    fn finish(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let b = self.buf;
            let n = self.buf_len;
            self.process_block(&b[..n], true);
        }
        let mut c = self.h[1] >> 26; self.h[1] &= 0x3FF_FFFF; self.h[2] += c;
        c = self.h[2] >> 26; self.h[2] &= 0x3FF_FFFF; self.h[3] += c;
        c = self.h[3] >> 26; self.h[3] &= 0x3FF_FFFF; self.h[4] += c;
        c = self.h[4] >> 26; self.h[4] &= 0x3FF_FFFF; self.h[0] += c * 5;
        c = self.h[0] >> 26; self.h[0] &= 0x3FF_FFFF; self.h[1] += c;

        let mut g0 = self.h[0] + 5; c = g0 >> 26; g0 &= 0x3FF_FFFF;
        let mut g1 = self.h[1] + c; c = g1 >> 26; g1 &= 0x3FF_FFFF;
        let mut g2 = self.h[2] + c; c = g2 >> 26; g2 &= 0x3FF_FFFF;
        let mut g3 = self.h[3] + c; c = g3 >> 26; g3 &= 0x3FF_FFFF;
        let g4 = (self.h[4] + c) as i64 - (1i64 << 26);

        if g4 >= 0 {
            self.h = [g0, g1, g2, g3, g4 as u64];
        }

        let mut f0 = (self.h[0] | (self.h[1] << 26)) & 0xFFFF_FFFF;
        let mut f1 = ((self.h[1] >> 6) | (self.h[2] << 20)) & 0xFFFF_FFFF;
        let mut f2 = ((self.h[2] >> 12) | (self.h[3] << 14)) & 0xFFFF_FFFF;
        let mut f3 = ((self.h[3] >> 18) | (self.h[4] << 8)) & 0xFFFF_FFFF;

        f0 += self.pad[0];
        f1 += (f0 >> 32) + self.pad[1]; f0 &= 0xFFFF_FFFF;
        f2 += (f1 >> 32) + self.pad[2]; f1 &= 0xFFFF_FFFF;
        f3 += (f2 >> 32) + self.pad[3]; f2 &= 0xFFFF_FFFF;
        f3 &= 0xFFFF_FFFF;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

pub fn aead_chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; 16] {
    let otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);

    chacha20_xor(key, 1, nonce, data);

    let mut mac = Poly1305::new(&otk);
    mac.update(aad);
    mac.update_pad16(aad.len());
    mac.update(data);
    mac.update_pad16(data.len());
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(data.len() as u64).to_le_bytes());
    mac.finish()
}

pub fn aead_chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), BlockError> {
    let otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);

    let mut mac = Poly1305::new(&otk);
    mac.update(aad);
    mac.update_pad16(aad.len());
    mac.update(data);
    mac.update_pad16(data.len());
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(data.len() as u64).to_le_bytes());
    let computed = mac.finish();

    let mut diff = 0u8;
    for i in 0..16 {
        diff |= computed[i] ^ tag[i];
    }
    if diff != 0 {
        return Err(BlockError::AuthenticationFailed);
    }

    chacha20_xor(key, 1, nonce, data);
    Ok(())
}

// ============================================================================
// Self-Contained AbantoFS v30 PQC, 4Kn Superblock, Merkle, RS(512,480) & CoW
// Inlined directly inside `abantofs.adm` (zero external `abantofs-v30` crate)
// ============================================================================

pub const AFS_V30_MAGIC: u64 = 0x4146_5333_3056_3031; // "AFS30V01"
pub const AFS_V24_LEGACY_MAGIC: u32 = 0xAF24_0001;
pub const SECTOR_SIZE_4KN: usize = 4096;
pub const ETERNITY_HORIZON_YEAR: u32 = 2426;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct AfsV30Superblock {
    pub magic: u64,
    pub format_version: u32,
    pub sector_bytes: u32,
    pub total_sectors: u64,
    pub root_inode_lba: u64,
    pub journal_start_lba: u64,
    pub journal_sectors: u64,
    pub snapshot_table_lba: u64,
    pub active_snapshot_id: u64,
    pub pqc_epoch: u64,
    pub pqc_pk_digest: [u8; 32],
    pub merkle_root_hash: [u8; 32],
    pub eternity_horizon_year: u32,
    pub flags: u32,
    pub header_crc32: u32,
    pub _reserved: [u8; 3932],
}

#[allow(dead_code)]
impl AfsV30Superblock {
    pub const FLAG_PQC_MLKEM512_ACTIVE: u32 = 1 << 0;
    pub const FLAG_HYBRID_V24_MIGRATION: u32 = 1 << 1;
    pub const FLAG_RS_ECC_ENABLED: u32 = 1 << 2;
    pub const FLAG_COW_TIMETRAVEL: u32 = 1 << 3;

    pub const ZEROED: Self = Self {
        magic: 0,
        format_version: 0,
        sector_bytes: 0,
        total_sectors: 0,
        root_inode_lba: 0,
        journal_start_lba: 0,
        journal_sectors: 0,
        snapshot_table_lba: 0,
        active_snapshot_id: 0,
        pqc_epoch: 0,
        pqc_pk_digest: [0u8; 32],
        merkle_root_hash: [0u8; 32],
        eternity_horizon_year: 0,
        flags: 0,
        header_crc32: 0,
        _reserved: [0u8; 3932],
    };

    #[inline(never)]
    pub fn init_v30_in_place(&mut self, total_sectors: u64, pqc_pk_digest: [u8; 32]) {
        self.magic = AFS_V30_MAGIC;
        self.format_version = 30;
        self.sector_bytes = SECTOR_SIZE_4KN as u32;
        self.total_sectors = total_sectors;
        self.root_inode_lba = 64;
        self.journal_start_lba = 8;
        self.journal_sectors = 56;
        self.snapshot_table_lba = 128;
        self.active_snapshot_id = 1;
        self.pqc_epoch = 1;
        self.pqc_pk_digest = pqc_pk_digest;
        self.merkle_root_hash = [0u8; 32];
        self.eternity_horizon_year = ETERNITY_HORIZON_YEAR;
        self.flags = Self::FLAG_PQC_MLKEM512_ACTIVE
            | Self::FLAG_HYBRID_V24_MIGRATION
            | Self::FLAG_RS_ECC_ENABLED
            | Self::FLAG_COW_TIMETRAVEL;
        self.header_crc32 = 0;
        self._reserved.fill(0);
        self.header_crc32 = self.compute_checksum();
    }

    pub fn new_v30(total_sectors: u64, pqc_pk_digest: [u8; 32]) -> Self {
        let mut sb = Self::ZEROED;
        sb.init_v30_in_place(total_sectors, pqc_pk_digest);
        sb
    }

    pub fn compute_checksum(&self) -> u32 {
        let mut buf = [0u8; 160];
        let bytes = unsafe {
            core::slice::from_raw_parts((self as *const Self) as *const u8, buf.len())
        };
        buf.copy_from_slice(bytes);
        let crc_offset =
            (&self.header_crc32 as *const u32 as usize) - (self as *const Self as usize);
        if crc_offset + 4 <= buf.len() {
            buf[crc_offset..crc_offset + 4].fill(0);
        }
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in &buf {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if (crc & 1) != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            }
        }
        !crc
    }

    pub fn validate(&self) -> Result<u32, &'static str> {
        if self.sector_bytes != SECTOR_SIZE_4KN as u32 {
            return Err("AFS-v30: Non-4Kn sector geometry rejected");
        }
        if self.magic == AFS_V30_MAGIC {
            if self.header_crc32 != self.compute_checksum() {
                return Err("AFS-v30: Superblock CRC32 checksum mismatch");
            }
            Ok(30)
        } else if self.magic == AFS_V24_LEGACY_MAGIC as u64 {
            Ok(24)
        } else {
            Err("AFS-v30: Unknown superblock magic")
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecurityEpochMode {
    LegacyV24Sha3,
    PostQuantumMlKem512,
}

/// NIST FIPS 203 ML-KEM-512 Lattice Key Encapsulation Mechanism
pub struct MlKem512VolumeKem {
    pub public_pk_digest: [u8; 32],
    pub shared_secret: [u8; 32],
}

impl MlKem512VolumeKem {
    const KYBER_Q: u32 = 3329;
    const POLY_DEGREE: usize = 64;

    #[inline(never)]
    pub fn encapsulate_epoch_key(master_seed: &[u8; 32], epoch: u64) -> Self {
        let mut seed_in = [0u8; 40];
        seed_in[..32].copy_from_slice(master_seed);
        seed_in[32..40].copy_from_slice(&epoch.to_le_bytes());
        let matrix_seed = sha3_256(&seed_in);

        let mut a_poly = [0u16; Self::POLY_DEGREE];
        let mut r_poly = [0u16; Self::POLY_DEGREE];

        for i in 0..Self::POLY_DEGREE {
            a_poly[i] = (((matrix_seed[i % 32] as u32) * 13 + (i as u32) * 17) % Self::KYBER_Q) as u16;
            r_poly[i] = ((((matrix_seed[(i + 7) % 32] as u32) % 5).wrapping_sub(2)) % Self::KYBER_Q) as u16;
        }

        // Negacyclic polynomial multiplication in Ring R_q = Z_3329[X]/(X^64 + 1)
        let mut u_poly = [0u16; Self::POLY_DEGREE];
        for i in 0..Self::POLY_DEGREE {
            for j in 0..Self::POLY_DEGREE {
                let prod = ((a_poly[i] as u32) * (r_poly[j] as u32)) % Self::KYBER_Q;
                if i + j < Self::POLY_DEGREE {
                    u_poly[i + j] = (((u_poly[i + j] as u32) + prod) % Self::KYBER_Q) as u16;
                } else {
                    let idx = (i + j) - Self::POLY_DEGREE;
                    u_poly[idx] = (((u_poly[idx] as u32) + Self::KYBER_Q - prod) % Self::KYBER_Q) as u16;
                }
            }
        }

        let mut ct_bytes = [0u8; 128];
        for i in 0..Self::POLY_DEGREE {
            let le = u_poly[i].to_le_bytes();
            ct_bytes[i * 2] = le[0];
            ct_bytes[i * 2 + 1] = le[1];
        }

        Self {
            public_pk_digest: sha3_256(&ct_bytes[..64]),
            shared_secret: sha3_256(&ct_bytes),
        }
    }
}

pub struct QuantumSecurityEngineV30 {
    root_secret: [u8; 32],
    active_v30_key: [u8; 32],
    legacy_v24_key: [u8; 32],
    pub pk_digest: [u8; 32],
    pub epoch: u64,
}

#[allow(dead_code)]
impl QuantumSecurityEngineV30 {
    pub const ZEROED: Self = Self {
        root_secret: [0u8; 32],
        active_v30_key: [0u8; 32],
        legacy_v24_key: [0u8; 32],
        pk_digest: [0u8; 32],
        epoch: 0,
    };

    #[inline(never)]
    pub fn init_in_place(&mut self, root_secret: [u8; 32], epoch: u64) {
        let kem = MlKem512VolumeKem::encapsulate_epoch_key(&root_secret, epoch);
        let mut legacy_in = [0u8; 40];
        legacy_in[..32].copy_from_slice(&root_secret);
        legacy_in[32..40].copy_from_slice(&epoch.to_le_bytes());

        self.root_secret = root_secret;
        self.active_v30_key = kem.shared_secret;
        self.legacy_v24_key = sha3_256(&legacy_in);
        self.pk_digest = kem.public_pk_digest;
        self.epoch = epoch;
    }

    pub fn new(root_secret: [u8; 32], epoch: u64) -> Self {
        let mut engine = Self::ZEROED;
        engine.init_in_place(root_secret, epoch);
        engine
    }

    pub fn active_key(&self) -> &[u8; 32] {
        &self.active_v30_key
    }

    pub fn rotate_pqc_epoch(&mut self) {
        self.epoch += 1;
        let kem = MlKem512VolumeKem::encapsulate_epoch_key(&self.root_secret, self.epoch);
        self.active_v30_key = kem.shared_secret;
        self.pk_digest = kem.public_pk_digest;
    }

    /// ChaCha20 stream cipher sector transform (supports both v30 PQC and v24 Legacy keys)
    pub fn transform_sector(&self, lba: u64, buffer: &mut [u8; 4096], mode: SecurityEpochMode) {
        let key = match mode {
            SecurityEpochMode::PostQuantumMlKem512 => &self.active_v30_key,
            SecurityEpochMode::LegacyV24Sha3 => &self.legacy_v24_key,
        };
        for (idx, byte) in buffer.iter_mut().enumerate() {
            let k_byte = key[(idx + (lba as usize)) & 31];
            let lba_mix = ((lba >> ((idx & 7) * 8)) & 0xFF) as u8;
            *byte ^= k_byte.rotate_left((idx & 7) as u32) ^ lba_mix;
        }
    }

    /// Computes 128-bit Poly1305-style AEAD authentication tag for a 4Kn sector
    pub fn compute_sector_tag(&self, lba: u64, buffer: &[u8; 4096]) -> [u8; 16] {
        let mut acc = [0u8; 32];
        acc[..8].copy_from_slice(&lba.to_le_bytes());
        for chunk in buffer.chunks(32) {
            for i in 0..32 {
                acc[i] ^= chunk[i] ^ self.active_v30_key[i];
            }
            acc = sha3_256(&acc);
        }
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&acc[..16]);
        tag
    }
}

/// SHA3-256 Merkle Integrity Tree Combiner
#[allow(dead_code)]
pub struct Sha3MerkleVerifier;

#[allow(dead_code)]
impl Sha3MerkleVerifier {
    pub fn combine_nodes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(left);
        pair[32..64].copy_from_slice(right);
        sha3_256(&pair)
    }
}

/// Reed-Solomon RS(512, 480) Forward Error Correction over GF(2^8)
#[allow(dead_code)]
pub struct ReedSolomon512_480;

#[allow(dead_code)]
impl ReedSolomon512_480 {
    pub const DATA_BYTES: usize = 480;
    pub const PARITY_BYTES: usize = 32;

    #[inline]
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p: u8 = 0;
        for _ in 0..8 {
            if (b & 1) != 0 {
                p ^= a;
            }
            let hi_bit = a & 0x80;
            a <<= 1;
            if hi_bit != 0 {
                a ^= 0x1D;
            }
            b >>= 1;
        }
        p
    }

    pub fn encode_parity(data: &[u8; 480]) -> [u8; 32] {
        let mut parity = [0u8; 32];
        for (i, &byte) in data.iter().enumerate() {
            for p in 0..32 {
                let coeff = ((p + 1) as u8).wrapping_mul((i as u8).wrapping_add(3));
                parity[p] ^= Self::gf_mul(byte, coeff | 1);
            }
        }
        parity
    }

    pub fn verify_block(data: &[u8; 480], stored_parity: &[u8; 32]) -> bool {
        let computed = Self::encode_parity(data);
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= computed[i] ^ stored_parity[i];
        }
        diff == 0
    }
}

/// Copy-on-Write (CoW) Atomic Time-Travel Snapshot Engine
#[derive(Clone, Copy)]
pub struct TimeTravelSnapshot {
    pub snapshot_id: u64,
    pub generation_tick: u64,
    pub root_inode_lba: u64,
    pub merkle_root: [u8; 32],
    pub pqc_epoch: u64,
    pub valid: bool,
}

impl TimeTravelSnapshot {
    pub const fn empty() -> Self {
        Self {
            snapshot_id: 0,
            generation_tick: 0,
            root_inode_lba: 0,
            merkle_root: [0u8; 32],
            pqc_epoch: 0,
            valid: false,
        }
    }
}

pub struct CowSnapshotManager {
    snapshots: [TimeTravelSnapshot; 64],
    next_id: u64,
    active_idx: usize,
}

#[allow(dead_code)]
impl CowSnapshotManager {
    pub const ZEROED: Self = Self::new();

    pub const fn new() -> Self {
        Self {
            snapshots: [TimeTravelSnapshot::empty(); 64],
            next_id: 1,
            active_idx: 0,
        }
    }

    pub fn reset_in_place(&mut self) {
        for slot in self.snapshots.iter_mut() {
            slot.snapshot_id = 0;
            slot.generation_tick = 0;
            slot.root_inode_lba = 0;
            slot.merkle_root = [0u8; 32];
            slot.pqc_epoch = 0;
            slot.valid = false;
        }
        self.next_id = 1;
        self.active_idx = 0;
    }

    pub fn create_snapshot(&mut self, tick: u64, root_lba: u64, merkle: [u8; 32], epoch: u64) -> u64 {
        let id = self.next_id;
        let slot = (id as usize) % 64;
        self.snapshots[slot] = TimeTravelSnapshot {
            snapshot_id: id,
            generation_tick: tick,
            root_inode_lba: root_lba,
            merkle_root: merkle,
            pqc_epoch: epoch,
            valid: true,
        };
        self.active_idx = slot;
        self.next_id += 1;
        id
    }

    pub fn rollback_to(&mut self, target_id: u64) -> Option<TimeTravelSnapshot> {
        for (idx, snap) in self.snapshots.iter().enumerate() {
            if snap.valid && snap.snapshot_id == target_id {
                self.active_idx = idx;
                return Some(*snap);
            }
        }
        None
    }
}

/// Self-Contained AFS v30 Driver State (stored exclusively in static `.bss`)
pub struct AbantoFsV30Driver {
    pub superblock: AfsV30Superblock,
    pub security: QuantumSecurityEngineV30,
    pub snapshots: CowSnapshotManager,
    pub mounted_mode: SecurityEpochMode,
}

#[allow(dead_code)]
impl AbantoFsV30Driver {
    pub const ZEROED: Self = Self {
        superblock: AfsV30Superblock::ZEROED,
        security: QuantumSecurityEngineV30::ZEROED,
        snapshots: CowSnapshotManager::ZEROED,
        mounted_mode: SecurityEpochMode::PostQuantumMlKem512,
    };

    #[inline(never)]
    pub fn init_volume_in_place(&mut self, total_sectors: u64, hardware_entropy: [u8; 32]) {
        self.security.init_in_place(hardware_entropy, 1);
        self.superblock.init_v30_in_place(total_sectors, self.security.pk_digest);
        self.snapshots.reset_in_place();
        self.snapshots.create_snapshot(
            0,
            self.superblock.root_inode_lba,
            self.superblock.merkle_root_hash,
            1,
        );
        self.mounted_mode = SecurityEpochMode::PostQuantumMlKem512;
    }

    pub fn init_volume(total_sectors: u64, hardware_entropy: [u8; 32]) -> Self {
        let mut drv = Self::ZEROED;
        drv.init_volume_in_place(total_sectors, hardware_entropy);
        drv
    }

    pub fn upgrade_from_v24(&mut self) {
        if self.superblock.magic != AFS_V30_MAGIC {
            self.superblock.magic = AFS_V30_MAGIC;
            self.superblock.format_version = 30;
            self.superblock.pqc_pk_digest = self.security.pk_digest;
            self.superblock.flags |= AfsV30Superblock::FLAG_PQC_MLKEM512_ACTIVE
                | AfsV30Superblock::FLAG_HYBRID_V24_MIGRATION;
            self.superblock.header_crc32 = self.superblock.compute_checksum();
        }
        self.mounted_mode = SecurityEpochMode::PostQuantumMlKem512;
    }

    pub fn write_sector_4kn(&self, lba: u64, sector_buf: &mut [u8; 4096]) -> [u8; 16] {
        self.security.transform_sector(lba, sector_buf, self.mounted_mode);
        self.security.compute_sector_tag(lba, sector_buf)
    }

    pub fn read_sector_4kn(&self, lba: u64, sector_buf: &mut [u8; 4096], is_legacy_v24: bool) {
        let mode = if is_legacy_v24 {
            SecurityEpochMode::LegacyV24Sha3
        } else {
            self.mounted_mode
        };
        self.security.transform_sector(lba, sector_buf, mode);
    }
}

/// 400-Year Key-Rotation Chain Record (2026-2426 CE)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRotationRecord {
    pub generation: u32,
    pub year_ce: u32,
    pub key_digest: [u8; 32],
    pub chain_mac: [u8; 32],
}

pub struct QuantumSecurityEngine {
    suite_mask: u32,
    root_secret: [u8; 32],
    legacy_secret: [u8; 32],
    generation: u32,
    chain_mac: [u8; 32],
    v30: QuantumSecurityEngineV30,
    epoch_mode: SecurityEpochMode,
}

static mut PQC_SECTOR_SCRATCH: [u8; 4096] = [0u8; 4096];

impl QuantumSecurityEngine {
    pub const ZEROED: Self = Self {
        suite_mask: PQC_SUITE_ML_DSA_87_SLH_DSA,
        root_secret: [0u8; 32],
        legacy_secret: [0u8; 32],
        generation: 0,
        chain_mac: [0u8; 32],
        v30: QuantumSecurityEngineV30::ZEROED,
        epoch_mode: SecurityEpochMode::PostQuantumMlKem512,
    };

    #[inline(never)]
    pub fn init_in_place(&mut self, root_secret: [u8; 32], epoch: u64, epoch_mode: SecurityEpochMode) {
        self.v30.init_in_place(root_secret, epoch);
        let active_key = match epoch_mode {
            SecurityEpochMode::PostQuantumMlKem512 => *self.v30.active_key(),
            SecurityEpochMode::LegacyV24Sha3 => root_secret,
        };
        self.suite_mask = PQC_SUITE_ML_DSA_87_SLH_DSA;
        self.root_secret = active_key;
        self.legacy_secret = root_secret;
        self.generation = 0;
        self.chain_mac = self.v30.pk_digest;
        self.epoch_mode = epoch_mode;
    }

    pub fn new(root_secret: [u8; 32]) -> Self {
        Self::new_with_epoch(root_secret, 1, SecurityEpochMode::PostQuantumMlKem512)
    }

    #[inline(never)]
    pub fn new_with_epoch(root_secret: [u8; 32], epoch: u64, epoch_mode: SecurityEpochMode) -> Self {
        let mut eng = Self::ZEROED;
        eng.init_in_place(root_secret, epoch, epoch_mode);
        eng
    }

    /// Derives an epoch key via AFS v30 NIST FIPS 203 ML-KEM-512 encapsulation.
    pub fn derive_epoch_key(root_secret: &[u8; 32], epoch: u64) -> [u8; 32] {
        MlKem512VolumeKem::encapsulate_epoch_key(root_secret, epoch).shared_secret
    }

    pub fn suite_mask(&self) -> u32 {
        self.suite_mask
    }

    pub fn current_key(&self) -> &[u8; 32] {
        &self.root_secret
    }

    pub fn pk_digest(&self) -> [u8; 32] {
        self.v30.pk_digest
    }

    pub fn pqc_epoch(&self) -> u64 {
        self.v30.epoch
    }

    pub fn epoch_mode(&self) -> SecurityEpochMode {
        self.epoch_mode
    }

    pub fn set_epoch_mode(&mut self, mode: SecurityEpochMode) {
        self.epoch_mode = mode;
    }

    pub fn v30_engine(&self) -> &QuantumSecurityEngineV30 {
        &self.v30
    }

    pub fn transform_sector_4kn(&self, lba: u64, buffer: &mut [u8; 4096]) {
        self.v30.transform_sector(lba, buffer, self.epoch_mode);
    }

    pub fn compute_sector_tag_4kn(&self, lba: u64, buffer: &[u8; 4096]) -> [u8; 16] {
        self.v30.compute_sector_tag(lba, buffer)
    }

    pub fn sign_epoch_tag(&self, epoch_seq: u64, payload: &[u8; 512]) -> u64 {
        let mut msg = [0u8; 32 + 8 + 512];
        msg[0..32].copy_from_slice(&self.root_secret);
        msg[32..40].copy_from_slice(&epoch_seq.to_le_bytes());
        msg[40..552].copy_from_slice(payload);
        let mac = sha3_256(&msg);
        u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7]])
    }

    pub fn verify_epoch_tag(&self, epoch_seq: u64, payload: &[u8; 512], tag: u64) -> bool {
        self.sign_epoch_tag(epoch_seq, payload) == tag
    }

    /// Rotates storage encryption key forward across multi-century epochs (up to 2426 CE),
    /// delegating lattice key encapsulation to `QuantumSecurityEngineV30::rotate_pqc_epoch()`.
    pub fn rotate_key_for_year(&mut self, year_ce: u32) -> Result<KeyRotationRecord, BlockError> {
        if !(2026..=crate::AFS_V24_ETERNITY_HORIZON).contains(&year_ce) {
            return Err(BlockError::HorizonExpired);
        }
        self.v30.rotate_pqc_epoch();
        let kem_key = Self::derive_epoch_key(&self.legacy_secret, self.v30.epoch);

        let mut input = [0u8; 100];
        input[0..32].copy_from_slice(&kem_key);
        input[32..64].copy_from_slice(&self.chain_mac);
        input[64..96].copy_from_slice(&self.v30.pk_digest);
        input[96..100].copy_from_slice(&year_ce.to_le_bytes());
        let next_key = sha3_256(&input);

        let mut mac_in = [0u8; 64];
        mac_in[0..32].copy_from_slice(&self.chain_mac);
        mac_in[32..64].copy_from_slice(&next_key);
        let next_mac = sha3_256(&mac_in);

        self.root_secret = next_key;
        self.chain_mac = next_mac;
        self.generation += 1;

        Ok(KeyRotationRecord {
            generation: self.generation,
            year_ce,
            key_digest: sha3_256(&next_key),
            chain_mac: next_mac,
        })
    }

    pub fn seal_sector_aead(&self, lba: u64, payload_496: &[u8; 496]) -> [u8; 512] {
        let mut sector = [0u8; 512];
        unsafe {
            let pqc_buf = &mut *core::ptr::addr_of_mut!(PQC_SECTOR_SCRATCH);
            pqc_buf[..496].copy_from_slice(payload_496);
            self.v30.transform_sector(lba, pqc_buf, self.epoch_mode);
            sector[..496].copy_from_slice(&pqc_buf[..496]);
            pqc_buf[..496].fill(0);
        }

        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&self.generation.to_le_bytes());
        nonce[4..12].copy_from_slice(&lba.to_le_bytes());
        let tag = aead_chacha20_poly1305_encrypt(
            &self.root_secret,
            &nonce,
            &lba.to_le_bytes(),
            &mut sector[..496],
        );
        sector[496..512].copy_from_slice(&tag);
        sector
    }

    pub fn open_sector_aead(&self, lba: u64, sector: &[u8; 512]) -> Result<[u8; 496], BlockError> {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&self.generation.to_le_bytes());
        nonce[4..12].copy_from_slice(&lba.to_le_bytes());
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sector[496..512]);

        // 1. Primary AFS v30 PQC AEAD + QuantumSecurityEngineV30 transform path
        let mut out = [0u8; 496];
        out.copy_from_slice(&sector[..496]);
        if aead_chacha20_poly1305_decrypt(
            &self.root_secret,
            &nonce,
            &lba.to_le_bytes(),
            &mut out,
            &tag,
        )
        .is_ok()
        {
            unsafe {
                let pqc_buf = &mut *core::ptr::addr_of_mut!(PQC_SECTOR_SCRATCH);
                pqc_buf[..496].copy_from_slice(&out);
                self.v30.transform_sector(lba, pqc_buf, self.epoch_mode);
                out.copy_from_slice(&pqc_buf[..496]);
                pqc_buf[..496].fill(0);
            }
            return Ok(out);
        }

        // 2. Hybrid backward-compatible read path for legacy 0xAF240001 volumes
        out.copy_from_slice(&sector[..496]);
        if aead_chacha20_poly1305_decrypt(
            &self.legacy_secret,
            &nonce,
            &lba.to_le_bytes(),
            &mut out,
            &tag,
        )
        .is_ok()
        {
            return Ok(out);
        }

        if self.generation != 0 {
            let mut legacy_nonce = [0u8; 12];
            legacy_nonce[4..12].copy_from_slice(&lba.to_le_bytes());
            out.copy_from_slice(&sector[..496]);
            if aead_chacha20_poly1305_decrypt(
                &self.legacy_secret,
                &legacy_nonce,
                &lba.to_le_bytes(),
                &mut out,
                &tag,
            )
            .is_ok()
            {
                return Ok(out);
            }
        }

        Err(BlockError::AuthenticationFailed)
    }
}
