use crate::afs::security::sha3_256;
use crate::crc32_ieee;
use crate::drivers::{BlockDevice, BlockError};

/// Engine 05: DME-X — Database & Multi-Model Engine (Multi-Page CoW Index Tree)
const DB_ROOT_MAGIC: u32 = 0x444D_4532; // "DME2"
const DB_DIR_PAGE_MAGIC: u32 = 0x4442_4450; // "DBDP"
const RECORDS_PER_LEAF: usize = 2; // 2 * 256 bytes = 512B leaf sector
const LEAVES_PER_DB_DIR_PAGE: usize = 60; // 60 leaf LBAs/page
const MAX_DB_COW_CHAIN: usize = 256; // 256 * 60 * 2 = 30,720 records

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelRecordKind {
    Empty = 0,
    RelationalRow = 1,
    VectorEmbedding = 2,
    GraphEdge = 3,
    ImmutableLog = 4,
}

impl ModelRecordKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::RelationalRow,
            2 => Self::VectorEmbedding,
            3 => Self::GraphEdge,
            4 => Self::ImmutableLog,
            _ => Self::Empty,
        }
    }

    pub fn from_str_bytes(s: &[u8]) -> Option<Self> {
        if s.eq_ignore_ascii_case(b"row") || s.eq_ignore_ascii_case(b"relational") {
            Some(Self::RelationalRow)
        } else if s.eq_ignore_ascii_case(b"vec") || s.eq_ignore_ascii_case(b"vector") {
            Some(Self::VectorEmbedding)
        } else if s.eq_ignore_ascii_case(b"graph") || s.eq_ignore_ascii_case(b"edge") {
            Some(Self::GraphEdge)
        } else if s.eq_ignore_ascii_case(b"log") || s.eq_ignore_ascii_case(b"immutable") {
            Some(Self::ImmutableLog)
        } else {
            None
        }
    }

    pub fn label_str(&self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::RelationalRow => "row",
            Self::VectorEmbedding => "vec",
            Self::GraphEdge => "graph",
            Self::ImmutableLog => "log",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MultiModelRecord {
    pub id: u64,
    pub kind: ModelRecordKind,
    pub epoch: u64,
    pub vector: [i32; 4],
    pub payload_crc: u32,
}

pub struct MultiModelEngine {
    records: [Option<MultiModelRecord>; 32],
}

impl MultiModelEngine {
    pub const fn new() -> Self {
        Self { records: [None; 32] }
    }

    pub fn insert(&mut self, rec: MultiModelRecord) -> bool {
        for slot in self.records.iter_mut() {
            if slot.is_none() {
                *slot = Some(rec);
                return true;
            }
        }
        false
    }

    pub fn iter_valid(&self) -> impl Iterator<Item = &MultiModelRecord> {
        self.records.iter().filter_map(|r| r.as_ref())
    }
}

/// 256-byte packed multi-model record persisted across dynamically allocated CoW leaf sectors (2 records/sector).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbRecord {
    pub id: u64,
    pub kind: ModelRecordKind,
    pub epoch: u64,
    pub table: [u8; 24],
    pub key: [u8; 32],
    pub value: [u8; 128],
    pub value_len: u8,
    pub vector: [i32; 4],
    pub score_or_weight: i64,
    pub payload_crc: u32,
}

impl DbRecord {
    pub const fn empty() -> Self {
        Self {
            id: 0,
            kind: ModelRecordKind::Empty,
            epoch: 0,
            table: [0u8; 24],
            key: [0u8; 32],
            value: [0u8; 128],
            value_len: 0,
            vector: [0i32; 4],
            score_or_weight: 0,
            payload_crc: 0,
        }
    }

    pub fn table_bytes(&self) -> &[u8] {
        let len = self.table.iter().position(|&b| b == 0).unwrap_or(24);
        &self.table[..len]
    }

    pub fn key_bytes(&self) -> &[u8] {
        let len = self.key.iter().position(|&b| b == 0).unwrap_or(32);
        &self.key[..len]
    }

    pub fn value_bytes(&self) -> &[u8] {
        let len = (self.value_len as usize).min(128);
        &self.value[..len]
    }

    pub fn pack_into(&mut self, out: &mut [u8]) {
        out[..256].fill(0);
        out[0..8].copy_from_slice(&self.id.to_le_bytes());
        out[8] = self.kind as u8;
        out[9..17].copy_from_slice(&self.epoch.to_le_bytes());
        out[17..41].copy_from_slice(&self.table);
        out[41..73].copy_from_slice(&self.key);
        out[73..201].copy_from_slice(&self.value);
        out[201] = self.value_len.min(128);
        for i in 0..4 {
            let off = 202 + i * 4;
            out[off..off + 4].copy_from_slice(&self.vector[i].to_le_bytes());
        }
        out[218..226].copy_from_slice(&self.score_or_weight.to_le_bytes());
        let crc = crc32_ieee(&out[0..226]);
        self.payload_crc = crc;
        out[226..230].copy_from_slice(&crc.to_le_bytes());
    }

    pub fn unpack_from(src: &[u8]) -> Result<Self, BlockError> {
        let kind = ModelRecordKind::from_u8(src[8]);
        if kind == ModelRecordKind::Empty {
            return Ok(Self::empty());
        }
        let stored_crc = u32::from_le_bytes([src[226], src[227], src[228], src[229]]);
        if crc32_ieee(&src[0..226]) != stored_crc {
            return Err(BlockError::ChecksumMismatch);
        }
        let mut table = [0u8; 24];
        table.copy_from_slice(&src[17..41]);
        let mut key = [0u8; 32];
        key.copy_from_slice(&src[41..73]);
        let mut value = [0u8; 128];
        value.copy_from_slice(&src[73..201]);
        let mut vector = [0i32; 4];
        for i in 0..4 {
            let off = 202 + i * 4;
            vector[i] = i32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
        }
        Ok(Self {
            id: u64::from_le_bytes([
                src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
            ]),
            kind,
            epoch: u64::from_le_bytes([
                src[9], src[10], src[11], src[12], src[13], src[14], src[15], src[16],
            ]),
            table,
            key,
            value,
            value_len: src[201].min(128),
            vector,
            score_or_weight: i64::from_le_bytes([
                src[218], src[219], src[220], src[221], src[222], src[223], src[224], src[225],
            ]),
            payload_crc: stored_crc,
        })
    }
}

#[derive(Clone, Copy)]
struct DbDirPage {
    leaf_count: u32,
    next_dir_lba: u64,
    leaf_lbas: [u64; LEAVES_PER_DB_DIR_PAGE],
}

impl DbDirPage {
    const fn empty() -> Self {
        Self {
            leaf_count: 0,
            next_dir_lba: 0,
            leaf_lbas: [0u64; LEAVES_PER_DB_DIR_PAGE],
        }
    }

    fn pack(&self) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&DB_DIR_PAGE_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&self.leaf_count.to_le_bytes());
        buf[8..16].copy_from_slice(&self.next_dir_lba.to_le_bytes());
        for (i, &lba) in self.leaf_lbas.iter().enumerate() {
            let off = 16 + i * 8;
            buf[off..off + 8].copy_from_slice(&lba.to_le_bytes());
        }
        let crc = crc32_ieee(&buf[0..508]);
        buf[508..512].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    fn unpack(buf: &[u8; 512]) -> Result<Self, BlockError> {
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != DB_DIR_PAGE_MAGIC {
            return Err(BlockError::ChecksumMismatch);
        }
        let crc = u32::from_le_bytes([buf[508], buf[509], buf[510], buf[511]]);
        if crc32_ieee(&buf[0..508]) != crc {
            return Err(BlockError::ChecksumMismatch);
        }
        let leaf_count = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if leaf_count as usize > LEAVES_PER_DB_DIR_PAGE {
            return Err(BlockError::ChecksumMismatch);
        }
        let next_dir_lba = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let mut leaf_lbas = [0u64; LEAVES_PER_DB_DIR_PAGE];
        for (i, slot) in leaf_lbas.iter_mut().enumerate() {
            let off = 16 + i * 8;
            *slot = u64::from_le_bytes([
                buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
                buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7],
            ]);
        }
        Ok(Self {
            leaf_count,
            next_dir_lba,
            leaf_lbas,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DbRootHeader {
    magic: u32,
    epoch: u64,
    next_id: u64,
    dir_head_lba: u64,
    next_free_lba: u64,
    active_count: u32,
    table_sha3: [u8; 32],
}

impl DbRootHeader {
    fn pack(&self) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..20].copy_from_slice(&self.next_id.to_le_bytes());
        buf[20..28].copy_from_slice(&self.dir_head_lba.to_le_bytes());
        buf[28..36].copy_from_slice(&self.next_free_lba.to_le_bytes());
        buf[36..40].copy_from_slice(&self.active_count.to_le_bytes());
        buf[40..72].copy_from_slice(&self.table_sha3);
        let crc = crc32_ieee(&buf[0..508]);
        buf[508..512].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    fn unpack(buf: &[u8; 512]) -> Result<Self, BlockError> {
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != DB_ROOT_MAGIC {
            return Err(BlockError::NoValidEpoch);
        }
        let stored_crc = u32::from_le_bytes([buf[508], buf[509], buf[510], buf[511]]);
        if crc32_ieee(&buf[0..508]) != stored_crc {
            return Err(BlockError::ChecksumMismatch);
        }
        let mut table_sha3 = [0u8; 32];
        table_sha3.copy_from_slice(&buf[40..72]);
        Ok(Self {
            magic,
            epoch: u64::from_le_bytes([
                buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
            ]),
            next_id: u64::from_le_bytes([
                buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
            ]),
            dir_head_lba: u64::from_le_bytes([
                buf[20], buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27],
            ]),
            next_free_lba: u64::from_le_bytes([
                buf[28], buf[29], buf[30], buf[31], buf[32], buf[33], buf[34], buf[35],
            ]),
            active_count: u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]),
            table_sha3,
        })
    }
}

/// Persisted Multi-Page Copy-on-Write (CoW) Multi-Model Database:
/// - `base_lba + 0..2`: Ping-Pong Root Slots A/B
/// - Dynamic CoW Page Directory chain (`DbDirPage` -> 60 Leaf LBAs * 2 records = 120 recs/dir page, up to 30,720 records)
pub struct PersistentDatabase {
    base_lba: u64,
    epoch: u64,
    next_id: u64,
    dir_head_lba: u64,
    next_free_lba: u64,
    active_count: u32,
    pub table_sha3: [u8; 32],
}

impl PersistentDatabase {
    pub fn format<D: BlockDevice>(dev: &mut D, base_lba: u64) -> Result<Self, BlockError> {
        Self::format_at(dev, base_lba, base_lba + 2)
    }

    pub fn format_at<D: BlockDevice>(
        dev: &mut D,
        base_lba: u64,
        first_page_lba: u64,
    ) -> Result<Self, BlockError> {
        let mut cursor = first_page_lba.max(base_lba + 2);
        let empty_leaf = [0u8; 512];
        let leaf0_lba = cursor;
        cursor += 1;
        dev.write_sector(leaf0_lba, &empty_leaf)?;

        let mut dir0 = DbDirPage::empty();
        dir0.leaf_count = 1;
        dir0.leaf_lbas[0] = leaf0_lba;
        let dir_head_lba = cursor;
        cursor += 1;
        dev.write_sector(dir_head_lba, &dir0.pack())?;

        let mut db = Self {
            base_lba,
            epoch: 0,
            next_id: 1,
            dir_head_lba,
            next_free_lba: cursor,
            active_count: 0,
            table_sha3: [0u8; 32],
        };
        db.commit_root(dev)?;
        Ok(db)
    }

    pub fn mount<D: BlockDevice>(dev: &D, base_lba: u64) -> Result<Self, BlockError> {
        let mut s_a = [0u8; 512];
        let mut s_b = [0u8; 512];
        dev.read_sector(base_lba, &mut s_a)?;
        dev.read_sector(base_lba + 1, &mut s_b)?;

        let mut candidates = [None, None];
        let mut count = 0usize;
        if let Ok(a) = DbRootHeader::unpack(&s_a) {
            candidates[count] = Some(a);
            count += 1;
        }
        if let Ok(b) = DbRootHeader::unpack(&s_b) {
            candidates[count] = Some(b);
            count += 1;
        }
        if count == 0 {
            return Err(BlockError::NoValidEpoch);
        }
        if count == 2 {
            if let (Some(a), Some(b)) = (candidates[0], candidates[1]) {
                if b.epoch > a.epoch {
                    candidates[0] = Some(b);
                    candidates[1] = Some(a);
                }
            }
        }

        for hdr in candidates.into_iter().flatten() {
            if let Ok(computed) = Self::compute_dir_tree_hash(dev, hdr.dir_head_lba) {
                if computed == hdr.table_sha3 {
                    return Ok(Self {
                        base_lba,
                        epoch: hdr.epoch,
                        next_id: hdr.next_id,
                        dir_head_lba: hdr.dir_head_lba,
                        next_free_lba: hdr.next_free_lba,
                        active_count: hdr.active_count,
                        table_sha3: hdr.table_sha3,
                    });
                }
            }
        }
        Err(BlockError::ChecksumMismatch)
    }

    pub fn ensure_alloc_floor(&mut self, floor_lba: u64) {
        if self.next_free_lba < floor_lba {
            self.next_free_lba = floor_lba;
        }
    }

    pub fn next_free_lba(&self) -> u64 {
        self.next_free_lba
    }

    fn compute_dir_tree_hash<D: BlockDevice>(
        dev: &D,
        dir_head_lba: u64,
    ) -> Result<[u8; 32], BlockError> {
        let mut acc = [0u8; 32];
        let mut dir_lba = dir_head_lba;
        let mut guard = 0usize;
        while dir_lba != 0 {
            guard += 1;
            if guard > MAX_DB_COW_CHAIN {
                return Err(BlockError::OutOfBounds);
            }
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_lba, &mut dbuf)?;
            let page = DbDirPage::unpack(&dbuf)?;
            for l_idx in 0..page.leaf_count as usize {
                let mut lbuf = [0u8; 512];
                dev.read_sector(page.leaf_lbas[l_idx], &mut lbuf)?;
                for i in 0..RECORDS_PER_LEAF {
                    let _ = DbRecord::unpack_from(&lbuf[i * 256..(i + 1) * 256])?;
                }
                let mut h_in = [0u8; 544];
                h_in[0..32].copy_from_slice(&acc);
                h_in[32..544].copy_from_slice(&lbuf);
                acc = sha3_256(&h_in);
            }
            dir_lba = page.next_dir_lba;
        }
        Ok(acc)
    }

    fn commit_root<D: BlockDevice>(&mut self, dev: &mut D) -> Result<u64, BlockError> {
        let table_sha3 = Self::compute_dir_tree_hash(dev, self.dir_head_lba)?;
        let next_epoch = self.epoch + 1;
        let hdr = DbRootHeader {
            magic: DB_ROOT_MAGIC,
            epoch: next_epoch,
            next_id: self.next_id,
            dir_head_lba: self.dir_head_lba,
            next_free_lba: self.next_free_lba,
            active_count: self.active_count,
            table_sha3,
        };
        let slot = if next_epoch % 2 == 1 {
            self.base_lba
        } else {
            self.base_lba + 1
        };
        dev.write_sector(slot, &hdr.pack())?;
        dev.flush_epoch()?;

        self.epoch = next_epoch;
        self.table_sha3 = table_sha3;
        Ok(self.epoch)
    }

    pub fn for_each_record<D: BlockDevice, F: FnMut(&DbRecord)>(
        &self,
        dev: &D,
        mut f: F,
    ) -> Result<(), BlockError> {
        let mut dir_lba = self.dir_head_lba;
        while dir_lba != 0 {
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_lba, &mut dbuf)?;
            let page = DbDirPage::unpack(&dbuf)?;
            for l_idx in 0..page.leaf_count as usize {
                let mut lbuf = [0u8; 512];
                dev.read_sector(page.leaf_lbas[l_idx], &mut lbuf)?;
                for i in 0..RECORDS_PER_LEAF {
                    let rec = DbRecord::unpack_from(&lbuf[i * 256..(i + 1) * 256])?;
                    if rec.kind != ModelRecordKind::Empty {
                        f(&rec);
                    }
                }
            }
            dir_lba = page.next_dir_lba;
        }
        Ok(())
    }

    pub fn put<D: BlockDevice>(
        &mut self,
        dev: &mut D,
        kind: ModelRecordKind,
        table: &[u8],
        key: &[u8],
        value: &[u8],
        vector: [i32; 4],
        score_or_weight: i64,
    ) -> Result<(u64, u64), BlockError> {
        if table.is_empty()
            || table.len() > 24
            || key.is_empty()
            || key.len() > 32
            || value.len() > 128
            || kind == ModelRecordKind::Empty
        {
            return Err(BlockError::InvalidPath);
        }

        let mut dir_chain = [0u64; MAX_DB_COW_CHAIN];
        let mut chain_len = 0usize;
        let mut dir_lba = self.dir_head_lba;
        let mut match_loc: Option<(usize, usize, usize, u64)> = None;
        let mut empty_loc: Option<(usize, usize, usize)> = None;

        while dir_lba != 0 {
            if chain_len >= MAX_DB_COW_CHAIN {
                return Err(BlockError::TableFull);
            }
            dir_chain[chain_len] = dir_lba;
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_lba, &mut dbuf)?;
            let page = DbDirPage::unpack(&dbuf)?;
            for l_idx in 0..page.leaf_count as usize {
                let mut lbuf = [0u8; 512];
                dev.read_sector(page.leaf_lbas[l_idx], &mut lbuf)?;
                for i in 0..RECORDS_PER_LEAF {
                    let rec = DbRecord::unpack_from(&lbuf[i * 256..(i + 1) * 256])?;
                    if kind != ModelRecordKind::ImmutableLog
                        && rec.kind != ModelRecordKind::Empty
                        && rec.table_bytes() == table
                        && rec.key_bytes() == key
                    {
                        match_loc = Some((chain_len, l_idx, i, rec.id));
                        break;
                    } else if rec.kind == ModelRecordKind::Empty && empty_loc.is_none() {
                        empty_loc = Some((chain_len, l_idx, i));
                    }
                }
                if match_loc.is_some() {
                    break;
                }
            }
            chain_len += 1;
            if match_loc.is_some() {
                break;
            }
            dir_lba = page.next_dir_lba;
        }

        let (rec_id, is_new_insert) = match match_loc {
            Some((_, _, _, existing_id)) => (existing_id, false),
            None => {
                let id = self.next_id;
                self.next_id += 1;
                (id, true)
            }
        };

        let mut rec = DbRecord::empty();
        rec.id = rec_id;
        rec.kind = kind;
        rec.epoch = self.epoch + 1;
        rec.table[..table.len()].copy_from_slice(table);
        rec.key[..key.len()].copy_from_slice(key);
        rec.value[..value.len()].copy_from_slice(value);
        rec.value_len = value.len() as u8;
        rec.vector = vector;
        rec.score_or_weight = score_or_weight;

        let target_loc = match_loc.map(|(a, b, c, _)| (a, b, c)).or(empty_loc);
        if let Some((step, leaf_idx, slot_idx)) = target_loc {
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_chain[step], &mut dbuf)?;
            let mut dir_page = DbDirPage::unpack(&dbuf)?;

            let mut lbuf = [0u8; 512];
            dev.read_sector(dir_page.leaf_lbas[leaf_idx], &mut lbuf)?;
            rec.pack_into(&mut lbuf[slot_idx * 256..(slot_idx + 1) * 256]);
            let new_leaf_lba = self.next_free_lba;
            self.next_free_lba += 1;
            dev.write_sector(new_leaf_lba, &lbuf)?;

            dir_page.leaf_lbas[leaf_idx] = new_leaf_lba;
            let mut child_cow_lba = self.next_free_lba;
            self.next_free_lba += 1;
            dev.write_sector(child_cow_lba, &dir_page.pack())?;

            for back in (0..step).rev() {
                let mut pbuf = [0u8; 512];
                dev.read_sector(dir_chain[back], &mut pbuf)?;
                let mut p = DbDirPage::unpack(&pbuf)?;
                p.next_dir_lba = child_cow_lba;
                let new_p_lba = self.next_free_lba;
                self.next_free_lba += 1;
                dev.write_sector(new_p_lba, &p.pack())?;
                child_cow_lba = new_p_lba;
            }
            self.dir_head_lba = child_cow_lba;
        } else {
            // Dynamically allocate a new leaf sector (and chain a new DbDirPage if needed)
            let last_step = chain_len - 1;
            let mut lbuf = [0u8; 512];
            rec.pack_into(&mut lbuf[0..256]);
            let new_leaf_lba = self.next_free_lba;
            self.next_free_lba += 1;
            dev.write_sector(new_leaf_lba, &lbuf)?;

            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_chain[last_step], &mut dbuf)?;
            let mut last_dir = DbDirPage::unpack(&dbuf)?;

            let mut child_cow_lba = if (last_dir.leaf_count as usize) < LEAVES_PER_DB_DIR_PAGE {
                let idx = last_dir.leaf_count as usize;
                last_dir.leaf_lbas[idx] = new_leaf_lba;
                last_dir.leaf_count += 1;
                let lba = self.next_free_lba;
                self.next_free_lba += 1;
                dev.write_sector(lba, &last_dir.pack())?;
                lba
            } else {
                if chain_len >= MAX_DB_COW_CHAIN {
                    return Err(BlockError::TableFull);
                }
                let mut tail_dir = DbDirPage::empty();
                tail_dir.leaf_count = 1;
                tail_dir.leaf_lbas[0] = new_leaf_lba;
                let tail_lba = self.next_free_lba;
                self.next_free_lba += 1;
                dev.write_sector(tail_lba, &tail_dir.pack())?;

                last_dir.next_dir_lba = tail_lba;
                let cow_last_lba = self.next_free_lba;
                self.next_free_lba += 1;
                dev.write_sector(cow_last_lba, &last_dir.pack())?;
                cow_last_lba
            };

            for back in (0..last_step).rev() {
                let mut pbuf = [0u8; 512];
                dev.read_sector(dir_chain[back], &mut pbuf)?;
                let mut p = DbDirPage::unpack(&pbuf)?;
                p.next_dir_lba = child_cow_lba;
                let new_p_lba = self.next_free_lba;
                self.next_free_lba += 1;
                dev.write_sector(new_p_lba, &p.pack())?;
                child_cow_lba = new_p_lba;
            }
            self.dir_head_lba = child_cow_lba;
        }

        if is_new_insert {
            self.active_count += 1;
        }
        let ep = self.commit_root(dev)?;
        Ok((rec_id, ep))
    }

    pub fn get<D: BlockDevice>(
        &self,
        dev: &D,
        table: &[u8],
        key: &[u8],
    ) -> Result<Option<DbRecord>, BlockError> {
        let mut dir_lba = self.dir_head_lba;
        while dir_lba != 0 {
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_lba, &mut dbuf)?;
            let page = DbDirPage::unpack(&dbuf)?;
            for l_idx in 0..page.leaf_count as usize {
                let mut lbuf = [0u8; 512];
                dev.read_sector(page.leaf_lbas[l_idx], &mut lbuf)?;
                for i in 0..RECORDS_PER_LEAF {
                    let rec = DbRecord::unpack_from(&lbuf[i * 256..(i + 1) * 256])?;
                    if rec.kind != ModelRecordKind::Empty
                        && rec.table_bytes() == table
                        && rec.key_bytes() == key
                    {
                        return Ok(Some(rec));
                    }
                }
            }
            dir_lba = page.next_dir_lba;
        }
        Ok(None)
    }

    pub fn delete<D: BlockDevice>(
        &mut self,
        dev: &mut D,
        table: &[u8],
        key: &[u8],
    ) -> Result<u64, BlockError> {
        let mut dir_chain = [0u64; MAX_DB_COW_CHAIN];
        let mut chain_len = 0usize;
        let mut dir_lba = self.dir_head_lba;
        let mut match_loc: Option<(usize, usize, usize)> = None;

        while dir_lba != 0 {
            if chain_len >= MAX_DB_COW_CHAIN {
                return Err(BlockError::TableFull);
            }
            dir_chain[chain_len] = dir_lba;
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_lba, &mut dbuf)?;
            let page = DbDirPage::unpack(&dbuf)?;
            for l_idx in 0..page.leaf_count as usize {
                let mut lbuf = [0u8; 512];
                dev.read_sector(page.leaf_lbas[l_idx], &mut lbuf)?;
                for i in 0..RECORDS_PER_LEAF {
                    let rec = DbRecord::unpack_from(&lbuf[i * 256..(i + 1) * 256])?;
                    if rec.kind != ModelRecordKind::Empty
                        && rec.table_bytes() == table
                        && rec.key_bytes() == key
                    {
                        match_loc = Some((chain_len, l_idx, i));
                        break;
                    }
                }
                if match_loc.is_some() {
                    break;
                }
            }
            chain_len += 1;
            if match_loc.is_some() {
                break;
            }
            dir_lba = page.next_dir_lba;
        }

        let (step, leaf_idx, slot_idx) = match_loc.ok_or(BlockError::NotFound)?;
        let mut dbuf = [0u8; 512];
        dev.read_sector(dir_chain[step], &mut dbuf)?;
        let mut dir_page = DbDirPage::unpack(&dbuf)?;

        let mut lbuf = [0u8; 512];
        dev.read_sector(dir_page.leaf_lbas[leaf_idx], &mut lbuf)?;
        lbuf[slot_idx * 256..(slot_idx + 1) * 256].fill(0);
        let new_leaf_lba = self.next_free_lba;
        self.next_free_lba += 1;
        dev.write_sector(new_leaf_lba, &lbuf)?;

        dir_page.leaf_lbas[leaf_idx] = new_leaf_lba;
        let mut child_cow_lba = self.next_free_lba;
        self.next_free_lba += 1;
        dev.write_sector(child_cow_lba, &dir_page.pack())?;

        for back in (0..step).rev() {
            let mut pbuf = [0u8; 512];
            dev.read_sector(dir_chain[back], &mut pbuf)?;
            let mut p = DbDirPage::unpack(&pbuf)?;
            p.next_dir_lba = child_cow_lba;
            let new_p_lba = self.next_free_lba;
            self.next_free_lba += 1;
            dev.write_sector(new_p_lba, &p.pack())?;
            child_cow_lba = new_p_lba;
        }
        self.dir_head_lba = child_cow_lba;
        self.active_count = self.active_count.saturating_sub(1);
        self.commit_root(dev)
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn active_count(&self) -> usize {
        self.active_count as usize
    }
}
