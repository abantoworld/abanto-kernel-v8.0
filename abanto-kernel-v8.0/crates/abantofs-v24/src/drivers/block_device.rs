#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockError {
    OutOfBounds,
    IoFailure,
    PowerLossSimulated,
    ParityMismatch,
    ChecksumMismatch,
    AuthenticationFailed,
    BudgetExceeded,
    NoValidEpoch,
    HorizonExpired,
    NotFound,
    TableFull,
    InvalidPath,
}

pub trait BlockDevice {
    fn sector_size(&self) -> usize {
        512
    }
    fn total_sectors(&self) -> u64;
    fn read_sector(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), BlockError>;
    fn write_sector(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), BlockError>;
    fn flush_epoch(&mut self) -> Result<(), BlockError>;
}

/// Deterministic #![no_std] RAM-backed block device with power-loss fault injection
/// and silent bit-rot injection for crash-recovery and parity testing.
pub struct MemBlockDevice<const SECTORS: usize> {
    storage: [[u8; 512]; SECTORS],
    dirty: [bool; SECTORS],
    write_count: usize,
    power_cut_after_writes: Option<usize>,
    torn_write_on_cut: bool,
}

impl<const SECTORS: usize> MemBlockDevice<SECTORS> {
    pub const fn new() -> Self {
        Self {
            storage: [[0u8; 512]; SECTORS],
            dirty: [false; SECTORS],
            write_count: 0,
            power_cut_after_writes: None,
            torn_write_on_cut: true,
        }
    }

    pub fn arm_power_cut(&mut self, after_writes: usize, torn_write: bool) {
        self.write_count = 0;
        self.power_cut_after_writes = Some(after_writes);
        self.torn_write_on_cut = torn_write;
    }

    pub fn clear_power_cut(&mut self) {
        self.power_cut_after_writes = None;
    }

    pub fn inject_bit_rot(&mut self, lba: u64, byte_index: usize, mask: u8) -> Result<(), BlockError> {
        let idx = lba as usize;
        if idx >= SECTORS || byte_index >= 512 {
            return Err(BlockError::OutOfBounds);
        }
        self.storage[idx][byte_index] ^= mask;
        Ok(())
    }

    pub fn wipe_sector(&mut self, lba: u64) -> Result<(), BlockError> {
        let idx = lba as usize;
        if idx >= SECTORS {
            return Err(BlockError::OutOfBounds);
        }
        self.storage[idx] = [0u8; 512];
        Ok(())
    }

    pub fn total_writes(&self) -> usize {
        self.write_count
    }
}

impl<const SECTORS: usize> BlockDevice for MemBlockDevice<SECTORS> {
    fn total_sectors(&self) -> u64 {
        SECTORS as u64
    }

    fn read_sector(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), BlockError> {
        let idx = lba as usize;
        if idx >= SECTORS {
            return Err(BlockError::OutOfBounds);
        }
        *out = self.storage[idx];
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), BlockError> {
        let idx = lba as usize;
        if idx >= SECTORS {
            return Err(BlockError::OutOfBounds);
        }
        if let Some(limit) = self.power_cut_after_writes {
            if self.write_count >= limit {
                if self.torn_write_on_cut {
                    self.storage[idx][..256].copy_from_slice(&data[..256]);
                    self.storage[idx][256..].fill(0xAA);
                }
                return Err(BlockError::PowerLossSimulated);
            }
        }
        self.storage[idx] = *data;
        self.dirty[idx] = true;
        self.write_count += 1;
        Ok(())
    }

    fn flush_epoch(&mut self) -> Result<(), BlockError> {
        for flag in self.dirty.iter_mut() {
            *flag = false;
        }
        Ok(())
    }
}
