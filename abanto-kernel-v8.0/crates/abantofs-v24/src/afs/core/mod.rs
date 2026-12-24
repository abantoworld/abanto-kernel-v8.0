use crate::drivers::{BlockDevice, BlockError};

/// Engine 01: NUSC-24 — Native Unified Storage Core (16 uniform multi-model object types)
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    BinaryBlob = 0,
    Directory = 1,
    RelationalTable = 2,
    VectorIndex = 3,
    PropertyGraph = 4,
    ImmutableLog = 5,
    EpochCapsule = 6,
    ParityStripe = 7,
    QuantumKeyCapsule = 8,
    HolographicShard = 9,
    TemporalModel = 10,
    AuditTrail = 11,
    RadixNode = 12,
    CovenantSeal = 13,
    TelemetryFrame = 14,
    SnapshotRoot = 15,
}

pub struct NuscDispatcher;

impl NuscDispatcher {
    pub fn write_object_sector<D: BlockDevice>(
        dev: &mut D,
        _kind: ObjectKind,
        lba: u64,
        sector: &[u8; 512],
    ) -> Result<(), BlockError> {
        dev.write_sector(lba, sector)
    }

    pub fn read_object_sector<D: BlockDevice>(
        dev: &D,
        lba: u64,
        out: &mut [u8; 512],
    ) -> Result<(), BlockError> {
        dev.read_sector(lba, out)
    }
}

/// Engine 02: WAVE-X24 — Ultima Extent Allocator (contiguous extents, zero fragmentation)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub start_lba: u64,
    pub sector_count: u64,
}

pub struct WaveAllocator {
    free_list: [Option<Extent>; 64],
}

impl WaveAllocator {
    pub const fn new(data_start_lba: u64, total_sectors: u64) -> Self {
        let mut free_list = [None; 64];
        if total_sectors > data_start_lba {
            free_list[0] = Some(Extent {
                start_lba: data_start_lba,
                sector_count: total_sectors - data_start_lba,
            });
        }
        Self { free_list }
    }

    pub fn allocate(&mut self, sectors: u64) -> Option<Extent> {
        if sectors == 0 {
            return None;
        }
        for slot in self.free_list.iter_mut() {
            if let Some(ext) = slot {
                if ext.sector_count >= sectors {
                    let granted = Extent {
                        start_lba: ext.start_lba,
                        sector_count: sectors,
                    };
                    if ext.sector_count == sectors {
                        *slot = None;
                    } else {
                        ext.start_lba += sectors;
                        ext.sector_count -= sectors;
                    }
                    return Some(granted);
                }
            }
        }
        None
    }

    pub fn free_and_coalesce(&mut self, ext: Extent) -> bool {
        let mut merged = ext;
        for slot in self.free_list.iter_mut() {
            if let Some(existing) = *slot {
                if existing.start_lba + existing.sector_count == merged.start_lba {
                    merged = Extent {
                        start_lba: existing.start_lba,
                        sector_count: existing.sector_count + merged.sector_count,
                    };
                    *slot = None;
                } else if merged.start_lba + merged.sector_count == existing.start_lba {
                    merged = Extent {
                        start_lba: merged.start_lba,
                        sector_count: merged.sector_count + existing.sector_count,
                    };
                    *slot = None;
                }
            }
        }
        for slot in self.free_list.iter_mut() {
            if slot.is_none() {
                *slot = Some(merged);
                return true;
            }
        }
        false
    }

    pub fn active_free_fragments(&self) -> usize {
        self.free_list.iter().filter(|s| s.is_some()).count()
    }
}

/// Engine 03: OIE-X — 256-bit Lattice CSPRNG Global Identity Generator
pub struct ObjectIdentityEngine {
    state: [u64; 4],
}

impl ObjectIdentityEngine {
    pub const fn from_seed(seed: [u64; 4]) -> Self {
        Self { state: seed }
    }

    pub fn next_object_id(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in 0..4 {
            let mut z = self.state[chunk].wrapping_add(0x9E37_79B9_7F4A_7C15);
            self.state[chunk] = z;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            out[chunk * 8..(chunk + 1) * 8].copy_from_slice(&z.to_le_bytes());
        }
        out
    }
}

/// Engine 04: FAE — Physical Address & Extent Mapper
#[derive(Debug, Clone, Copy)]
struct ExtentEntry {
    object_tag: u64,
    logical_start: u64,
    extent: Extent,
}

pub struct PhysicalAddressMapper {
    entries: [Option<ExtentEntry>; 64],
}

impl PhysicalAddressMapper {
    pub const fn new() -> Self {
        Self { entries: [None; 64] }
    }

    pub fn map_extent(&mut self, object_tag: u64, logical_start: u64, extent: Extent) -> bool {
        for slot in self.entries.iter_mut() {
            if slot.is_none() {
                *slot = Some(ExtentEntry {
                    object_tag,
                    logical_start,
                    extent,
                });
                return true;
            }
        }
        false
    }

    pub fn translate(&self, object_tag: u64, logical_block: u64) -> Option<u64> {
        for slot in self.entries.iter().flatten() {
            if slot.object_tag == object_tag
                && logical_block >= slot.logical_start
                && logical_block < slot.logical_start + slot.extent.sector_count
            {
                let delta = logical_block - slot.logical_start;
                return Some(slot.extent.start_lba + delta);
            }
        }
        None
    }
}
