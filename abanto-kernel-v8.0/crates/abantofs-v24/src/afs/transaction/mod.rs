use crate::afs::security::sha3_256;
use crate::crc32_ieee;
use crate::drivers::{BlockDevice, BlockError};

/// Engine 07: AECS — Atomic Epoch Commit System with Dual-Slot MVCC Crash Recovery
const EPOCH_MAGIC: u32 = 0xAEC5_2400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochCapsule {
    pub magic: u32,
    pub epoch_seq: u64,
    pub root_lba: u64,
    pub data_crc32: u32,
    pub data_sha3: [u8; 32],
    pub pqc_tag: u64,
    pub header_crc32: u32,
}

impl EpochCapsule {
    pub fn pack(&self) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..12].copy_from_slice(&self.epoch_seq.to_le_bytes());
        buf[12..20].copy_from_slice(&self.root_lba.to_le_bytes());
        buf[20..24].copy_from_slice(&self.data_crc32.to_le_bytes());
        buf[24..32].copy_from_slice(&self.pqc_tag.to_le_bytes());
        buf[32..64].copy_from_slice(&self.data_sha3);
        let hcrc = crc32_ieee(&buf[0..508]);
        buf[508..512].copy_from_slice(&hcrc.to_le_bytes());
        buf
    }

    pub fn unpack(buf: &[u8; 512]) -> Result<Self, BlockError> {
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != EPOCH_MAGIC {
            return Err(BlockError::NoValidEpoch);
        }
        let stored_hcrc = u32::from_le_bytes([buf[508], buf[509], buf[510], buf[511]]);
        if crc32_ieee(&buf[0..508]) != stored_hcrc {
            return Err(BlockError::ChecksumMismatch);
        }
        let mut data_sha3 = [0u8; 32];
        data_sha3.copy_from_slice(&buf[32..64]);
        Ok(Self {
            magic,
            epoch_seq: u64::from_le_bytes([
                buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
            ]),
            root_lba: u64::from_le_bytes([
                buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
            ]),
            data_crc32: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            data_sha3,
            pqc_tag: u64::from_le_bytes([
                buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
            ]),
            header_crc32: stored_hcrc,
        })
    }
}

pub struct EpochCommitSystem {
    slot_a_lba: u64,
    slot_b_lba: u64,
    current_epoch: u64,
}

impl EpochCommitSystem {
    pub const fn new(slot_a_lba: u64, slot_b_lba: u64) -> Self {
        Self {
            slot_a_lba,
            slot_b_lba,
            current_epoch: 0,
        }
    }

    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    pub fn atomic_commit<D: BlockDevice>(
        &mut self,
        dev: &mut D,
        target_lba: u64,
        payload: &[u8; 512],
        pqc_tag: u64,
    ) -> Result<u64, BlockError> {
        dev.write_sector(target_lba, payload)?;
        let next_epoch = self.current_epoch + 1;
        let capsule = EpochCapsule {
            magic: EPOCH_MAGIC,
            epoch_seq: next_epoch,
            root_lba: target_lba,
            data_crc32: crc32_ieee(payload),
            data_sha3: sha3_256(payload),
            pqc_tag,
            header_crc32: 0,
        };
        let slot_lba = if next_epoch % 2 == 1 {
            self.slot_a_lba
        } else {
            self.slot_b_lba
        };
        dev.write_sector(slot_lba, &capsule.pack())?;
        dev.flush_epoch()?;
        self.current_epoch = next_epoch;
        Ok(next_epoch)
    }

    pub fn recover_latest_epoch<D: BlockDevice>(&mut self, dev: &D) -> Result<EpochCapsule, BlockError> {
        let mut buf_a = [0u8; 512];
        let mut buf_b = [0u8; 512];
        dev.read_sector(self.slot_a_lba, &mut buf_a)?;
        dev.read_sector(self.slot_b_lba, &mut buf_b)?;

        let cap_a = EpochCapsule::unpack(&buf_a).ok();
        let cap_b = EpochCapsule::unpack(&buf_b).ok();

        let verify_payload = |cap: EpochCapsule| -> Option<EpochCapsule> {
            let mut data = [0u8; 512];
            if dev.read_sector(cap.root_lba, &mut data).is_err() {
                return None;
            }
            if crc32_ieee(&data) == cap.data_crc32 && sha3_256(&data) == cap.data_sha3 {
                Some(cap)
            } else {
                None
            }
        };

        let valid_a = cap_a.and_then(verify_payload);
        let valid_b = cap_b.and_then(verify_payload);

        let winner = match (valid_a, valid_b) {
            (Some(a), Some(b)) => {
                if a.epoch_seq >= b.epoch_seq { a } else { b }
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return Err(BlockError::NoValidEpoch),
        };
        self.current_epoch = winner.epoch_seq;
        Ok(winner)
    }
}
