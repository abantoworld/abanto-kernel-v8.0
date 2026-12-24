use crate::afs::security::sha3_256;
use crate::crc32_ieee;
use crate::drivers::{BlockDevice, BlockError};
use crate::{DESCRIPTOR_MIRROR_LBAS, SUPERBLOCK_MIRROR_LBAS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Afs24UltimaSuperBlock {
    pub magic: u32,
    pub fs_version: u16,
    pub block_size: u16,
    pub total_sectors: u64,
    pub free_sectors: u64,
    pub root_object_id: [u8; 16],
    pub ultima_descriptor_lba: u64,
    pub volume_label: [u8; 64],
    pub checksum: u32,
}

impl Afs24UltimaSuperBlock {
    pub fn new(total_sectors: u64, data_start_lba: u64, label: &[u8]) -> Self {
        let mut volume_label = [0u8; 64];
        let copy_len = label.len().min(64);
        volume_label[..copy_len].copy_from_slice(&label[..copy_len]);

        let digest = sha3_256(label);
        let mut root_object_id = [0u8; 16];
        root_object_id.copy_from_slice(&digest[..16]);

        Self {
            magic: crate::AFS_V24_MAGIC_SUPERBLOCK,
            fs_version: crate::AFS_V24_FORMAT_VERSION,
            block_size: 512,
            total_sectors,
            free_sectors: total_sectors.saturating_sub(data_start_lba),
            root_object_id,
            ultima_descriptor_lba: 32000,
            volume_label,
            checksum: 0,
        }
    }

    pub fn pack(&mut self) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..6].copy_from_slice(&self.fs_version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.block_size.to_le_bytes());
        buf[8..16].copy_from_slice(&self.total_sectors.to_le_bytes());
        buf[16..24].copy_from_slice(&self.free_sectors.to_le_bytes());
        buf[24..40].copy_from_slice(&self.root_object_id);
        buf[40..48].copy_from_slice(&self.ultima_descriptor_lba.to_le_bytes());
        buf[48..112].copy_from_slice(&self.volume_label);
        buf[112..116].copy_from_slice(&0u32.to_le_bytes());
        let crc = crc32_ieee(&buf);
        self.checksum = crc;
        buf[112..116].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub fn unpack(buf: &[u8; 512]) -> Result<Self, BlockError> {
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != crate::AFS_V24_MAGIC_SUPERBLOCK {
            return Err(BlockError::ChecksumMismatch);
        }
        let stored_crc = u32::from_le_bytes([buf[112], buf[113], buf[114], buf[115]]);
        let mut verify = *buf;
        verify[112..116].copy_from_slice(&0u32.to_le_bytes());
        if crc32_ieee(&verify) != stored_crc {
            return Err(BlockError::ChecksumMismatch);
        }

        let mut root_object_id = [0u8; 16];
        root_object_id.copy_from_slice(&buf[24..40]);
        let mut volume_label = [0u8; 64];
        volume_label.copy_from_slice(&buf[48..112]);

        Ok(Self {
            magic,
            fs_version: u16::from_le_bytes([buf[4], buf[5]]),
            block_size: u16::from_le_bytes([buf[6], buf[7]]),
            total_sectors: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            free_sectors: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            root_object_id,
            ultima_descriptor_lba: u64::from_le_bytes([
                buf[40], buf[41], buf[42], buf[43], buf[44], buf[45], buf[46], buf[47],
            ]),
            volume_label,
            checksum: stored_crc,
        })
    }

    pub fn label_str_bytes(&self) -> &[u8] {
        let len = self.volume_label.iter().position(|&b| b == 0).unwrap_or(64);
        &self.volume_label[..len]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Afs24UltimaDescriptor {
    pub magic: u32,
    pub format_version: u16,
    pub eternity_horizon_year: u32,
    pub active_engines: u16,
    pub crypto_suite: u32,
    pub parity_k: u16,
    pub parity_n: u16,
    pub master_holographic_hash: [u8; 32],
}

impl Afs24UltimaDescriptor {
    pub fn new(master_holographic_hash: [u8; 32]) -> Self {
        Self {
            magic: crate::AFS_V24_MAGIC_ULTIMA,
            format_version: crate::AFS_V24_FORMAT_VERSION,
            eternity_horizon_year: crate::AFS_V24_ETERNITY_HORIZON,
            active_engines: 16,
            crypto_suite: 0x0000_0408,
            parity_k: 480,
            parity_n: 512,
            master_holographic_hash,
        }
    }

    pub fn pack(&self) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..6].copy_from_slice(&self.format_version.to_le_bytes());
        buf[6..10].copy_from_slice(&self.eternity_horizon_year.to_le_bytes());
        buf[10..12].copy_from_slice(&self.active_engines.to_le_bytes());
        buf[12..16].copy_from_slice(&self.crypto_suite.to_le_bytes());
        buf[16..18].copy_from_slice(&self.parity_k.to_le_bytes());
        buf[18..20].copy_from_slice(&self.parity_n.to_le_bytes());
        buf[20..52].copy_from_slice(&self.master_holographic_hash);
        let crc = crc32_ieee(&buf[0..508]);
        buf[508..512].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub fn unpack(buf: &[u8; 512]) -> Result<Self, BlockError> {
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != crate::AFS_V24_MAGIC_ULTIMA {
            return Err(BlockError::ChecksumMismatch);
        }
        let stored_crc = u32::from_le_bytes([buf[508], buf[509], buf[510], buf[511]]);
        if crc32_ieee(&buf[0..508]) != stored_crc {
            return Err(BlockError::ChecksumMismatch);
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&buf[20..52]);
        Ok(Self {
            magic,
            format_version: u16::from_le_bytes([buf[4], buf[5]]),
            eternity_horizon_year: u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]),
            active_engines: u16::from_le_bytes([buf[10], buf[11]]),
            crypto_suite: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            parity_k: u16::from_le_bytes([buf[16], buf[17]]),
            parity_n: u16::from_le_bytes([buf[18], buf[19]]),
            master_holographic_hash: hash,
        })
    }
}

/// Scrubs and self-heals Superblock mirrors [0, 16384, 32766] and Descriptor mirrors [32000, 32001, 32767].
/// Returns (Superblock, UltimaDescriptor, count_of_healed_mirror_sectors).
pub fn mount_and_heal_mirrors<D: BlockDevice>(
    dev: &mut D,
) -> Result<(Afs24UltimaSuperBlock, Afs24UltimaDescriptor, usize), BlockError> {
    let mut good_sb: Option<(Afs24UltimaSuperBlock, [u8; 512])> = None;
    let mut bad_sb_mask = [false; 3];
    for (idx, &lba) in SUPERBLOCK_MIRROR_LBAS.iter().enumerate() {
        let mut buf = [0u8; 512];
        if dev.read_sector(lba, &mut buf).is_ok() {
            if let Ok(sb) = Afs24UltimaSuperBlock::unpack(&buf) {
                if good_sb.is_none() {
                    good_sb = Some((sb, buf));
                }
                continue;
            }
        }
        bad_sb_mask[idx] = true;
    }
    let (sb, sb_raw) = good_sb.ok_or(BlockError::ChecksumMismatch)?;

    let mut good_desc: Option<(Afs24UltimaDescriptor, [u8; 512])> = None;
    let mut bad_desc_mask = [false; 3];
    for (idx, &lba) in DESCRIPTOR_MIRROR_LBAS.iter().enumerate() {
        let mut buf = [0u8; 512];
        if dev.read_sector(lba, &mut buf).is_ok() {
            if let Ok(desc) = Afs24UltimaDescriptor::unpack(&buf) {
                if good_desc.is_none() {
                    good_desc = Some((desc, buf));
                }
                continue;
            }
        }
        bad_desc_mask[idx] = true;
    }
    let (desc, desc_raw) = good_desc.ok_or(BlockError::ChecksumMismatch)?;

    let mut healed = 0usize;
    for (idx, &is_bad) in bad_sb_mask.iter().enumerate() {
        if is_bad && SUPERBLOCK_MIRROR_LBAS[idx] < dev.total_sectors() {
            dev.write_sector(SUPERBLOCK_MIRROR_LBAS[idx], &sb_raw)?;
            healed += 1;
        }
    }
    for (idx, &is_bad) in bad_desc_mask.iter().enumerate() {
        if is_bad && DESCRIPTOR_MIRROR_LBAS[idx] < dev.total_sectors() {
            dev.write_sector(DESCRIPTOR_MIRROR_LBAS[idx], &desc_raw)?;
            healed += 1;
        }
    }
    if healed > 0 {
        dev.flush_epoch()?;
    }

    Ok((sb, desc, healed))
}
