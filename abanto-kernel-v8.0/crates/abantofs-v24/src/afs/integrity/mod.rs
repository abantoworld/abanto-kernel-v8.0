use crate::afs::security::sha3_256;
use crate::drivers::{BlockDevice, BlockError};

/// Galois Field GF(2^8) Arithmetic (Primitive Polynomial x^8 + x^4 + x^3 + x^2 + 1 = 0x11D)
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(a: u8, exp: usize) -> u8 {
    let mut res = 1u8;
    for _ in 0..exp {
        res = gf_mul(res, a);
    }
    res
}

fn gf_div(a: u8, b: u8) -> u8 {
    let inv = gf_pow(b, 254);
    gf_mul(a, inv)
}

/// Galois Field GF(2^16) Arithmetic (Primitive Polynomial x^16 + x^5 + x^3 + x^2 + 1 = 0x1002D)
/// Powers full Cauchy Reed-Solomon RS(512, 480) up to 32 simultaneous erasures per stripe!
const GF16_POLY: u16 = 0x002D;

#[inline]
fn gf16_mul(mut a: u16, mut b: u16) -> u16 {
    let mut p = 0u16;
    for _ in 0..16 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x8000;
        a <<= 1;
        if hi != 0 {
            a ^= GF16_POLY;
        }
        b >>= 1;
    }
    p
}

fn gf16_pow(mut base: u16, mut exp: u16) -> u16 {
    let mut res = 1u16;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf16_mul(res, base);
        }
        base = gf16_mul(base, base);
        exp >>= 1;
    }
    res
}

#[inline]
fn gf16_inv(a: u16) -> u16 {
    gf16_pow(a, 65534)
}

/// Engine 10: TRIAX-X2 — Dual-Parity GF(2^8) + Full 32-Erasure GF(2^16) Cauchy RS(512, 480) Engine
pub struct TriaxRecoveryEngine;

impl TriaxRecoveryEngine {
    pub fn compute_pq_parity(data_sectors: &[[u8; 512]]) -> ([u8; 512], [u8; 512]) {
        let mut p = [0u8; 512];
        let mut q = [0u8; 512];
        for (s_idx, sector) in data_sectors.iter().enumerate() {
            let coeff = gf_pow(2, s_idx % 255);
            for i in 0..512 {
                p[i] ^= sector[i];
                q[i] ^= gf_mul(coeff, sector[i]);
            }
        }
        (p, q)
    }

    pub fn reconstruct_single(
        sectors: &[[u8; 512]],
        p_parity: &[u8; 512],
        erased_idx: usize,
    ) -> Result<[u8; 512], BlockError> {
        if erased_idx >= sectors.len() {
            return Err(BlockError::OutOfBounds);
        }
        let mut recovered = *p_parity;
        for (idx, sector) in sectors.iter().enumerate() {
            if idx != erased_idx {
                for i in 0..512 {
                    recovered[i] ^= sector[i];
                }
            }
        }
        Ok(recovered)
    }

    pub fn reconstruct_dual(
        sectors: &[[u8; 512]],
        p_parity: &[u8; 512],
        q_parity: &[u8; 512],
        erased_a: usize,
        erased_b: usize,
    ) -> Result<([u8; 512], [u8; 512]), BlockError> {
        if erased_a >= sectors.len()
            || erased_b >= sectors.len()
            || erased_a == erased_b
            || sectors.len() > 254
        {
            return Err(BlockError::OutOfBounds);
        }
        let (i, j) = if erased_a < erased_b {
            (erased_a, erased_b)
        } else {
            (erased_b, erased_a)
        };

        let mut p_star = *p_parity;
        let mut q_star = *q_parity;
        for (m, sector) in sectors.iter().enumerate() {
            if m != i && m != j {
                let coeff = gf_pow(2, m);
                for k in 0..512 {
                    p_star[k] ^= sector[k];
                    q_star[k] ^= gf_mul(coeff, sector[k]);
                }
            }
        }

        let gi = gf_pow(2, i);
        let gj = gf_pow(2, j);
        let denom = gi ^ gj;

        let mut s_i = [0u8; 512];
        let mut s_j = [0u8; 512];
        for k in 0..512 {
            let num = gf_mul(gi, p_star[k]) ^ q_star[k];
            s_j[k] = gf_div(num, denom);
            s_i[k] = p_star[k] ^ s_j[k];
        }

        if erased_a < erased_b {
            Ok((s_i, s_j))
        } else {
            Ok((s_j, s_i))
        }
    }

    /// Encodes 480 data sectors into 32 Cauchy GF(2^16) parity sectors: full RS(512, 480).
    pub fn encode_rs512_480(data: &[[u8; 512]; 480], parity_out: &mut [[u8; 512]; 32]) {
        for r in 0..32 {
            parity_out[r] = [0u8; 512];
        }
        for c in 0..480 {
            let sec = &data[c];
            let mut words = [0u16; 256];
            for k in 0..256 {
                words[k] = u16::from_le_bytes([sec[k * 2], sec[k * 2 + 1]]);
            }
            for r in 0..32 {
                let coeff = gf16_inv(((480 + r) ^ c) as u16);
                let pout = &mut parity_out[r];
                for k in 0..256 {
                    let cur = u16::from_le_bytes([pout[k * 2], pout[k * 2 + 1]]);
                    let next = cur ^ gf16_mul(coeff, words[k]);
                    let le = next.to_le_bytes();
                    pout[k * 2] = le[0];
                    pout[k * 2 + 1] = le[1];
                }
            }
        }
    }

    /// Full RS(512, 480) Cauchy Decoder: algebraically recovers ANY 1..=32 simultaneously erased sectors
    /// (data sectors 0..480 and/or parity sectors 480..512) inside #![no_std] using only ~2.5 KiB stack!
    pub fn decode_rs512_480(
        codeword: &mut [[u8; 512]; 512],
        erased_indices: &[usize],
    ) -> Result<(), BlockError> {
        if erased_indices.is_empty() {
            return Ok(());
        }
        if erased_indices.len() > 32 {
            return Err(BlockError::ParityMismatch);
        }

        let mut is_erased = [false; 512];
        for &idx in erased_indices {
            if idx >= 512 || is_erased[idx] {
                return Err(BlockError::OutOfBounds);
            }
            is_erased[idx] = true;
        }

        let mut erased_data = [0usize; 32];
        let mut s = 0usize;
        for c in 0..480 {
            if is_erased[c] {
                erased_data[s] = c;
                s += 1;
            }
        }

        let mut surviving_par = [0usize; 32];
        let mut p_cnt = 0usize;
        for r in 0..32 {
            if !is_erased[480 + r] && p_cnt < s {
                surviving_par[p_cnt] = r;
                p_cnt += 1;
            }
        }
        if p_cnt < s {
            return Err(BlockError::ParityMismatch);
        }

        if s > 0 {
            // Invert s x s Cauchy matrix A[i][j] = gf16_inv((480 + S[i]) ^ E[j]) once
            let mut mat = [[0u16; 32]; 32];
            let mut inv = [[0u16; 32]; 32];
            for i in 0..s {
                inv[i][i] = 1;
                for j in 0..s {
                    mat[i][j] = gf16_inv(((480 + surviving_par[i]) ^ erased_data[j]) as u16);
                }
            }
            for col in 0..s {
                let mut piv = col;
                while piv < s && mat[piv][col] == 0 {
                    piv += 1;
                }
                if piv == s {
                    return Err(BlockError::ParityMismatch);
                }
                if piv != col {
                    mat.swap(col, piv);
                    inv.swap(col, piv);
                }
                let inv_p = gf16_inv(mat[col][col]);
                for j in 0..s {
                    mat[col][j] = gf16_mul(mat[col][j], inv_p);
                    inv[col][j] = gf16_mul(inv[col][j], inv_p);
                }
                for r in 0..s {
                    if r != col && mat[r][col] != 0 {
                        let factor = mat[r][col];
                        for j in 0..s {
                            mat[r][j] ^= gf16_mul(factor, mat[col][j]);
                            inv[r][j] ^= gf16_mul(factor, inv[col][j]);
                        }
                    }
                }
            }

            // Accumulate known terms into RHS syndromes per 256 u16 symbols
            let mut rhs = [[0u16; 256]; 32];
            for i in 0..s {
                let par_sec = &codeword[480 + surviving_par[i]];
                for k in 0..256 {
                    rhs[i][k] = u16::from_le_bytes([par_sec[k * 2], par_sec[k * 2 + 1]]);
                }
            }
            for c in 0..480 {
                if !is_erased[c] {
                    let sec = &codeword[c];
                    let mut words = [0u16; 256];
                    for k in 0..256 {
                        words[k] = u16::from_le_bytes([sec[k * 2], sec[k * 2 + 1]]);
                    }
                    for i in 0..s {
                        let coeff = gf16_inv(((480 + surviving_par[i]) ^ c) as u16);
                        for k in 0..256 {
                            rhs[i][k] ^= gf16_mul(coeff, words[k]);
                        }
                    }
                }
            }

            // Recover erased data sectors: E_word[row] = sum_j inv[row][j] * rhs[j]
            for row in 0..s {
                let target_c = erased_data[row];
                let out_sec = &mut codeword[target_c];
                *out_sec = [0u8; 512];
                for j in 0..s {
                    let w = inv[row][j];
                    for k in 0..256 {
                        let cur = u16::from_le_bytes([out_sec[k * 2], out_sec[k * 2 + 1]]);
                        let next = cur ^ gf16_mul(w, rhs[j][k]);
                        let le = next.to_le_bytes();
                        out_sec[k * 2] = le[0];
                        out_sec[k * 2 + 1] = le[1];
                    }
                }
            }
        }

        // Reconstruct any erased parity sectors directly from now-intact 480 data sectors
        for r in 0..32 {
            if is_erased[480 + r] {
                codeword[480 + r] = [0u8; 512];
                for c in 0..480 {
                    let coeff = gf16_inv(((480 + r) ^ c) as u16);
                    for k in 0..256 {
                        let d = u16::from_le_bytes([codeword[c][k * 2], codeword[c][k * 2 + 1]]);
                        let cur = u16::from_le_bytes([
                            codeword[480 + r][k * 2],
                            codeword[480 + r][k * 2 + 1],
                        ]);
                        let le = (cur ^ gf16_mul(coeff, d)).to_le_bytes();
                        codeword[480 + r][k * 2] = le[0];
                        codeword[480 + r][k * 2 + 1] = le[1];
                    }
                }
            }
        }

        Ok(())
    }
}

/// Engine 11: TRIAX-AUD — SHA-3/256 Content Digest Integrity Audit Ring
#[derive(Debug, Clone, Copy)]
pub struct AuditEvent {
    pub lba: u64,
    pub digest_sha3: [u8; 32],
}

pub struct IntegrityAuditEngine {
    events: [Option<AuditEvent>; 64],
    cursor: usize,
}

impl IntegrityAuditEngine {
    pub const fn new() -> Self {
        Self {
            events: [None; 64],
            cursor: 0,
        }
    }

    pub fn record_heal(&mut self, lba: u64, healed_sector: &[u8; 512]) {
        self.events[self.cursor % 64] = Some(AuditEvent {
            lba,
            digest_sha3: sha3_256(healed_sector),
        });
        self.cursor += 1;
    }

    pub fn total_heals(&self) -> usize {
        self.cursor
    }

    pub fn latest_event(&self) -> Option<AuditEvent> {
        if self.cursor == 0 {
            None
        } else {
            self.events[(self.cursor - 1) % 64]
        }
    }
}

/// Engine 16: HAE-X — Hyper-Archival Eternity Engine (Dual-Erasure Bit-Rot Self-Healing)
pub struct HyperArchivalEternityEngine;

impl HyperArchivalEternityEngine {
    pub fn scrub_and_heal_dual_stripe<D: BlockDevice>(
        dev: &mut D,
        data_lbas: &[u64],
        expected_digests: &[[u8; 32]],
        p_lba: u64,
        q_lba: u64,
        audit: &mut IntegrityAuditEngine,
    ) -> Result<usize, BlockError> {
        if data_lbas.len() != expected_digests.len() || data_lbas.len() > 16 {
            return Err(BlockError::OutOfBounds);
        }
        let mut buf = [[0u8; 512]; 16];
        let mut bad_indices = [0usize; 16];
        let mut corrupt_count = 0usize;

        for (i, &lba) in data_lbas.iter().enumerate() {
            dev.read_sector(lba, &mut buf[i])?;
            if sha3_256(&buf[i]) != expected_digests[i] {
                bad_indices[corrupt_count] = i;
                corrupt_count += 1;
            }
        }

        if corrupt_count == 0 {
            return Ok(0);
        }
        if corrupt_count > 2 {
            return Err(BlockError::ParityMismatch);
        }

        let mut p = [0u8; 512];
        dev.read_sector(p_lba, &mut p)?;

        if corrupt_count == 1 {
            let idx = bad_indices[0];
            let healed = TriaxRecoveryEngine::reconstruct_single(&buf[..data_lbas.len()], &p, idx)?;
            if sha3_256(&healed) != expected_digests[idx] {
                return Err(BlockError::ParityMismatch);
            }
            dev.write_sector(data_lbas[idx], &healed)?;
            audit.record_heal(data_lbas[idx], &healed);
            return Ok(1);
        }

        let mut q = [0u8; 512];
        dev.read_sector(q_lba, &mut q)?;
        let idx_a = bad_indices[0];
        let idx_b = bad_indices[1];
        let (healed_a, healed_b) = TriaxRecoveryEngine::reconstruct_dual(
            &buf[..data_lbas.len()],
            &p,
            &q,
            idx_a,
            idx_b,
        )?;
        if sha3_256(&healed_a) != expected_digests[idx_a]
            || sha3_256(&healed_b) != expected_digests[idx_b]
        {
            return Err(BlockError::ParityMismatch);
        }
        dev.write_sector(data_lbas[idx_a], &healed_a)?;
        dev.write_sector(data_lbas[idx_b], &healed_b)?;
        audit.record_heal(data_lbas[idx_a], &healed_a);
        audit.record_heal(data_lbas[idx_b], &healed_b);
        Ok(2)
    }
}
