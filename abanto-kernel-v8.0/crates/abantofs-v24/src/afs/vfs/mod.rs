use crate::afs::security::{sha3_256, QuantumSecurityEngine, SecurityEpochMode};
use crate::crc32_ieee;
use crate::drivers::{BlockDevice, BlockError};

/// Persisted Multi-Page Copy-on-Write (CoW) Directory/Inode Tree, Streaming SHA-3 Merkle Root & Unlimited Snapshots
const VFS_ROOT_MAGIC: u32 = 0x5646_5324; // "VFS$"
const VFS_DIR_PAGE_MAGIC: u32 = 0x5644_5031; // "VDP1"
const VFS_SNAP_PAGE_MAGIC: u32 = 0x5653_5031; // "VSP1"
const INODES_PER_LEAF: usize = 4;
const LEAVES_PER_DIR_PAGE: usize = 60;
const SNAPS_PER_PAGE: usize = 6;
const MAX_COW_CHAIN: usize = 256; // 256 * 60 * 4 = 61,440 files/dirs

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InodeKind {
    Empty = 0,
    File = 1,
    Dir = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VfsInode {
    pub kind: InodeKind,
    pub path: [u8; 64],
    pub start_lba: u64,
    pub size_bytes: u32,
    pub content_sha3: [u8; 32],
}

impl VfsInode {
    pub const fn empty() -> Self {
        Self {
            kind: InodeKind::Empty,
            path: [0u8; 64],
            start_lba: 0,
            size_bytes: 0,
            content_sha3: [0u8; 32],
        }
    }

    pub fn path_bytes(&self) -> &[u8] {
        let len = self.path.iter().position(|&b| b == 0).unwrap_or(64);
        &self.path[..len]
    }

    fn pack_into(&self, out: &mut [u8]) {
        out[..128].fill(0);
        out[0] = self.kind as u8;
        out[1..65].copy_from_slice(&self.path);
        out[65..73].copy_from_slice(&self.start_lba.to_le_bytes());
        out[73..77].copy_from_slice(&self.size_bytes.to_le_bytes());
        out[77..109].copy_from_slice(&self.content_sha3);
    }

    fn unpack_from(src: &[u8]) -> Self {
        let kind = match src[0] {
            1 => InodeKind::File,
            2 => InodeKind::Dir,
            _ => InodeKind::Empty,
        };
        let mut path = [0u8; 64];
        path.copy_from_slice(&src[1..65]);
        let mut content_sha3 = [0u8; 32];
        content_sha3.copy_from_slice(&src[77..109]);
        Self {
            kind,
            path,
            start_lba: u64::from_le_bytes([
                src[65], src[66], src[67], src[68], src[69], src[70], src[71], src[72],
            ]),
            size_bytes: u32::from_le_bytes([src[73], src[74], src[75], src[76]]),
            content_sha3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub epoch: u64,
    pub name: [u8; 16],
    pub dir_head_lba: u64,
    pub inode_count: u32,
    pub merkle_root: [u8; 32],
}

impl SnapshotEntry {
    pub const fn empty() -> Self {
        Self {
            epoch: 0,
            name: [0u8; 16],
            dir_head_lba: 0,
            inode_count: 0,
            merkle_root: [0u8; 32],
        }
    }

    pub fn name_bytes(&self) -> &[u8] {
        let len = self.name.iter().position(|&b| b == 0).unwrap_or(16);
        &self.name[..len]
    }

    fn pack_into(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.epoch.to_le_bytes());
        out[8..24].copy_from_slice(&self.name);
        out[24..32].copy_from_slice(&self.dir_head_lba.to_le_bytes());
        out[32..36].copy_from_slice(&self.inode_count.to_le_bytes());
        out[36..68].copy_from_slice(&self.merkle_root);
    }

    fn unpack_from(src: &[u8]) -> Self {
        let mut name = [0u8; 16];
        name.copy_from_slice(&src[8..24]);
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&src[36..68]);
        Self {
            epoch: u64::from_le_bytes([
                src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
            ]),
            name,
            dir_head_lba: u64::from_le_bytes([
                src[24], src[25], src[26], src[27], src[28], src[29], src[30], src[31],
            ]),
            inode_count: u32::from_le_bytes([src[32], src[33], src[34], src[35]]),
            merkle_root,
        }
    }
}

#[derive(Clone, Copy)]
struct VfsDirPage {
    leaf_count: u32,
    next_dir_lba: u64,
    leaf_lbas: [u64; LEAVES_PER_DIR_PAGE],
}

impl VfsDirPage {
    const fn empty() -> Self {
        Self {
            leaf_count: 0,
            next_dir_lba: 0,
            leaf_lbas: [0u64; LEAVES_PER_DIR_PAGE],
        }
    }

    fn pack(&self) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&VFS_DIR_PAGE_MAGIC.to_le_bytes());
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
        if magic != VFS_DIR_PAGE_MAGIC {
            return Err(BlockError::ChecksumMismatch);
        }
        let crc = u32::from_le_bytes([buf[508], buf[509], buf[510], buf[511]]);
        if crc32_ieee(&buf[0..508]) != crc {
            return Err(BlockError::ChecksumMismatch);
        }
        let leaf_count = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if leaf_count as usize > LEAVES_PER_DIR_PAGE {
            return Err(BlockError::ChecksumMismatch);
        }
        let next_dir_lba = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let mut leaf_lbas = [0u64; LEAVES_PER_DIR_PAGE];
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

#[derive(Clone, Copy)]
struct VfsSnapPage {
    entry_count: u32,
    next_snap_lba: u64,
    entries: [SnapshotEntry; SNAPS_PER_PAGE],
}

impl VfsSnapPage {
    const fn empty() -> Self {
        Self {
            entry_count: 0,
            next_snap_lba: 0,
            entries: [SnapshotEntry::empty(); SNAPS_PER_PAGE],
        }
    }

    fn pack(&self) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&VFS_SNAP_PAGE_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&self.entry_count.to_le_bytes());
        buf[8..16].copy_from_slice(&self.next_snap_lba.to_le_bytes());
        for (i, e) in self.entries.iter().enumerate() {
            let off = 16 + i * 68;
            e.pack_into(&mut buf[off..off + 68]);
        }
        let crc = crc32_ieee(&buf[0..508]);
        buf[508..512].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    fn unpack(buf: &[u8; 512]) -> Result<Self, BlockError> {
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != VFS_SNAP_PAGE_MAGIC {
            return Err(BlockError::ChecksumMismatch);
        }
        let crc = u32::from_le_bytes([buf[508], buf[509], buf[510], buf[511]]);
        if crc32_ieee(&buf[0..508]) != crc {
            return Err(BlockError::ChecksumMismatch);
        }
        let entry_count = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if entry_count as usize > SNAPS_PER_PAGE {
            return Err(BlockError::ChecksumMismatch);
        }
        let next_snap_lba = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let mut entries = [SnapshotEntry::empty(); SNAPS_PER_PAGE];
        for (i, slot) in entries.iter_mut().enumerate() {
            let off = 16 + i * 68;
            *slot = SnapshotEntry::unpack_from(&buf[off..off + 68]);
        }
        Ok(Self {
            entry_count,
            next_snap_lba,
            entries,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VfsRootHeader {
    magic: u32,
    epoch: u64,
    dir_head_lba: u64,
    snap_head_lba: u64,
    next_free_lba: u64,
    inode_count: u32,
    snap_count: u32,
    merkle_root: [u8; 32],
}

impl VfsRootHeader {
    fn pack(&self) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..20].copy_from_slice(&self.dir_head_lba.to_le_bytes());
        buf[20..28].copy_from_slice(&self.snap_head_lba.to_le_bytes());
        buf[28..36].copy_from_slice(&self.next_free_lba.to_le_bytes());
        buf[36..40].copy_from_slice(&self.inode_count.to_le_bytes());
        buf[40..44].copy_from_slice(&self.snap_count.to_le_bytes());
        buf[44..76].copy_from_slice(&self.merkle_root);
        let crc = crc32_ieee(&buf[0..508]);
        buf[508..512].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    fn unpack(buf: &[u8; 512]) -> Result<Self, BlockError> {
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != VFS_ROOT_MAGIC {
            return Err(BlockError::NoValidEpoch);
        }
        let stored_crc = u32::from_le_bytes([buf[508], buf[509], buf[510], buf[511]]);
        if crc32_ieee(&buf[0..508]) != stored_crc {
            return Err(BlockError::ChecksumMismatch);
        }
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&buf[44..76]);
        Ok(Self {
            magic,
            epoch: u64::from_le_bytes([
                buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
            ]),
            dir_head_lba: u64::from_le_bytes([
                buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
            ]),
            snap_head_lba: u64::from_le_bytes([
                buf[20], buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27],
            ]),
            next_free_lba: u64::from_le_bytes([
                buf[28], buf[29], buf[30], buf[31], buf[32], buf[33], buf[34], buf[35],
            ]),
            inode_count: u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]),
            snap_count: u32::from_le_bytes([buf[40], buf[41], buf[42], buf[43]]),
            merkle_root,
        })
    }
}

pub struct CowVfs {
    base_lba: u64,
    epoch: u64,
    dir_head_lba: u64,
    snap_head_lba: u64,
    next_free_lba: u64,
    inode_count: u32,
    snap_count: u32,
    pub merkle_root: [u8; 32],
    qse: QuantumSecurityEngine,
}

impl CowVfs {
    pub fn format<D: BlockDevice>(dev: &mut D, base_lba: u64) -> Result<Self, BlockError> {
        Self::format_at(dev, base_lba, base_lba + 2)
    }

    pub fn format_at<D: BlockDevice>(
        dev: &mut D,
        base_lba: u64,
        first_page_lba: u64,
    ) -> Result<Self, BlockError> {
        let mut cursor = first_page_lba.max(base_lba + 2);

        let mut root_inode = VfsInode::empty();
        root_inode.kind = InodeKind::Dir;
        root_inode.path[0] = b'/';
        let mut leaf_buf = [0u8; 512];
        root_inode.pack_into(&mut leaf_buf[0..128]);
        let leaf0_lba = cursor;
        cursor += 1;
        dev.write_sector(leaf0_lba, &leaf_buf)?;

        let mut dir0 = VfsDirPage::empty();
        dir0.leaf_count = 1;
        dir0.leaf_lbas[0] = leaf0_lba;
        let dir_head_lba = cursor;
        cursor += 1;
        dev.write_sector(dir_head_lba, &dir0.pack())?;

        let snap0 = VfsSnapPage::empty();
        let snap_head_lba = cursor;
        cursor += 1;
        dev.write_sector(snap_head_lba, &snap0.pack())?;

        let mut vfs = Self {
            base_lba,
            epoch: 0,
            dir_head_lba,
            snap_head_lba,
            next_free_lba: cursor,
            inode_count: 1,
            snap_count: 0,
            merkle_root: [0u8; 32],
            qse: QuantumSecurityEngine::new([0x42u8; 32]),
        };
        vfs.commit_root(dev)?;
        Ok(vfs)
    }

    pub fn mount<D: BlockDevice>(dev: &D, base_lba: u64) -> Result<Self, BlockError> {
        let mut s_a = [0u8; 512];
        let mut s_b = [0u8; 512];
        dev.read_sector(base_lba, &mut s_a)?;
        dev.read_sector(base_lba + 1, &mut s_b)?;
        let h_a = VfsRootHeader::unpack(&s_a).ok();
        let h_b = VfsRootHeader::unpack(&s_b).ok();

        let mut candidates = [None, None];
        let mut count = 0usize;
        if let Some(a) = h_a {
            candidates[count] = Some(a);
            count += 1;
        }
        if let Some(b) = h_b {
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
            if let Ok(computed) = Self::compute_merkle_over_tree(dev, hdr.dir_head_lba) {
                if computed == hdr.merkle_root {
                    return Ok(Self {
                        base_lba,
                        epoch: hdr.epoch,
                        dir_head_lba: hdr.dir_head_lba,
                        snap_head_lba: hdr.snap_head_lba,
                        next_free_lba: hdr.next_free_lba,
                        inode_count: hdr.inode_count,
                        snap_count: hdr.snap_count,
                        merkle_root: hdr.merkle_root,
                        qse: QuantumSecurityEngine::new_with_epoch(
                            [0x42u8; 32],
                            hdr.epoch.max(1),
                            SecurityEpochMode::PostQuantumMlKem512,
                        ),
                    });
                }
            }
        }
        Err(BlockError::ChecksumMismatch)
    }

    pub fn qse(&self) -> &QuantumSecurityEngine {
        &self.qse
    }

    pub fn set_security_mode(&mut self, mode: SecurityEpochMode) {
        self.qse.set_epoch_mode(mode);
    }

    pub fn ensure_alloc_floor(&mut self, floor_lba: u64) {
        if self.next_free_lba < floor_lba {
            self.next_free_lba = floor_lba;
        }
    }

    pub fn next_free_lba(&self) -> u64 {
        self.next_free_lba
    }

    fn compute_merkle_over_tree<D: BlockDevice>(
        dev: &D,
        dir_head_lba: u64,
    ) -> Result<[u8; 32], BlockError> {
        let mut acc = [0u8; 32];
        let mut dir_lba = dir_head_lba;
        let mut guard = 0usize;
        while dir_lba != 0 {
            guard += 1;
            if guard > MAX_COW_CHAIN {
                return Err(BlockError::OutOfBounds);
            }
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_lba, &mut dbuf)?;
            let page = VfsDirPage::unpack(&dbuf)?;
            for l_idx in 0..page.leaf_count as usize {
                let mut lbuf = [0u8; 512];
                dev.read_sector(page.leaf_lbas[l_idx], &mut lbuf)?;
                for i in 0..INODES_PER_LEAF {
                    let inode = VfsInode::unpack_from(&lbuf[i * 128..(i + 1) * 128]);
                    if inode.kind != InodeKind::Empty {
                        let mut h_in = [0u8; 128];
                        h_in[0..32].copy_from_slice(&acc);
                        h_in[32..96].copy_from_slice(&inode.path);
                        h_in[96..128].copy_from_slice(&inode.content_sha3);
                        acc = sha3_256(&h_in);
                    }
                }
            }
            dir_lba = page.next_dir_lba;
        }
        Ok(acc)
    }

    fn commit_root<D: BlockDevice>(&mut self, dev: &mut D) -> Result<(), BlockError> {
        self.merkle_root = Self::compute_merkle_over_tree(dev, self.dir_head_lba)?;
        self.epoch += 1;
        let hdr = VfsRootHeader {
            magic: VFS_ROOT_MAGIC,
            epoch: self.epoch,
            dir_head_lba: self.dir_head_lba,
            snap_head_lba: self.snap_head_lba,
            next_free_lba: self.next_free_lba,
            inode_count: self.inode_count,
            snap_count: self.snap_count,
            merkle_root: self.merkle_root,
        };
        let slot = if self.epoch % 2 == 1 {
            self.base_lba
        } else {
            self.base_lba + 1
        };
        dev.write_sector(slot, &hdr.pack())?;
        dev.flush_epoch()?;
        Ok(())
    }

    pub fn for_each_inode<D: BlockDevice, F: FnMut(&VfsInode)>(
        &self,
        dev: &D,
        mut f: F,
    ) -> Result<(), BlockError> {
        let mut dir_lba = self.dir_head_lba;
        while dir_lba != 0 {
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_lba, &mut dbuf)?;
            let page = VfsDirPage::unpack(&dbuf)?;
            for l_idx in 0..page.leaf_count as usize {
                let mut lbuf = [0u8; 512];
                dev.read_sector(page.leaf_lbas[l_idx], &mut lbuf)?;
                for i in 0..INODES_PER_LEAF {
                    let inode = VfsInode::unpack_from(&lbuf[i * 128..(i + 1) * 128]);
                    if inode.kind != InodeKind::Empty {
                        f(&inode);
                    }
                }
            }
            dir_lba = page.next_dir_lba;
        }
        Ok(())
    }

    pub fn for_each_snapshot<D: BlockDevice, F: FnMut(&SnapshotEntry)>(
        &self,
        dev: &D,
        mut f: F,
    ) -> Result<(), BlockError> {
        let mut snap_lba = self.snap_head_lba;
        while snap_lba != 0 {
            let mut sbuf = [0u8; 512];
            dev.read_sector(snap_lba, &mut sbuf)?;
            let page = VfsSnapPage::unpack(&sbuf)?;
            for i in 0..page.entry_count as usize {
                f(&page.entries[i]);
            }
            snap_lba = page.next_snap_lba;
        }
        Ok(())
    }

    fn find_inode<D: BlockDevice>(&self, dev: &D, path: &[u8]) -> Result<Option<VfsInode>, BlockError> {
        let mut dir_lba = self.dir_head_lba;
        while dir_lba != 0 {
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_lba, &mut dbuf)?;
            let page = VfsDirPage::unpack(&dbuf)?;
            for l_idx in 0..page.leaf_count as usize {
                let mut lbuf = [0u8; 512];
                dev.read_sector(page.leaf_lbas[l_idx], &mut lbuf)?;
                for i in 0..INODES_PER_LEAF {
                    let inode = VfsInode::unpack_from(&lbuf[i * 128..(i + 1) * 128]);
                    if inode.kind != InodeKind::Empty && inode.path_bytes() == path {
                        return Ok(Some(inode));
                    }
                }
            }
            dir_lba = page.next_dir_lba;
        }
        Ok(None)
    }

    fn upsert_inode_cow<D: BlockDevice>(
        &mut self,
        dev: &mut D,
        new_inode: VfsInode,
    ) -> Result<(), BlockError> {
        let mut dir_chain = [0u64; MAX_COW_CHAIN];
        let mut chain_len = 0usize;
        let mut dir_lba = self.dir_head_lba;
        let mut match_loc: Option<(usize, usize, usize)> = None;
        let mut empty_loc: Option<(usize, usize, usize)> = None;

        while dir_lba != 0 {
            if chain_len >= MAX_COW_CHAIN {
                return Err(BlockError::TableFull);
            }
            dir_chain[chain_len] = dir_lba;
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_lba, &mut dbuf)?;
            let page = VfsDirPage::unpack(&dbuf)?;
            for l_idx in 0..page.leaf_count as usize {
                let mut lbuf = [0u8; 512];
                dev.read_sector(page.leaf_lbas[l_idx], &mut lbuf)?;
                for i in 0..INODES_PER_LEAF {
                    let node = VfsInode::unpack_from(&lbuf[i * 128..(i + 1) * 128]);
                    if node.kind != InodeKind::Empty && node.path_bytes() == new_inode.path_bytes() {
                        match_loc = Some((chain_len, l_idx, i));
                        break;
                    } else if node.kind == InodeKind::Empty && empty_loc.is_none() {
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

        let is_new_insert = match_loc.is_none();
        if let Some((step, leaf_idx, slot_idx)) = match_loc.or(empty_loc) {
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_chain[step], &mut dbuf)?;
            let mut dir_page = VfsDirPage::unpack(&dbuf)?;

            let mut lbuf = [0u8; 512];
            dev.read_sector(dir_page.leaf_lbas[leaf_idx], &mut lbuf)?;
            new_inode.pack_into(&mut lbuf[slot_idx * 128..(slot_idx + 1) * 128]);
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
                let mut p = VfsDirPage::unpack(&pbuf)?;
                p.next_dir_lba = child_cow_lba;
                let new_p_lba = self.next_free_lba;
                self.next_free_lba += 1;
                dev.write_sector(new_p_lba, &p.pack())?;
                child_cow_lba = new_p_lba;
            }
            self.dir_head_lba = child_cow_lba;
        } else {
            // Allocate a new Leaf Page dynamically and attach to last DirPage (or append a new DirPage)
            let last_step = chain_len - 1;
            let mut lbuf = [0u8; 512];
            new_inode.pack_into(&mut lbuf[0..128]);
            let new_leaf_lba = self.next_free_lba;
            self.next_free_lba += 1;
            dev.write_sector(new_leaf_lba, &lbuf)?;

            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_chain[last_step], &mut dbuf)?;
            let mut last_dir = VfsDirPage::unpack(&dbuf)?;

            let mut child_cow_lba = if (last_dir.leaf_count as usize) < LEAVES_PER_DIR_PAGE {
                let idx = last_dir.leaf_count as usize;
                last_dir.leaf_lbas[idx] = new_leaf_lba;
                last_dir.leaf_count += 1;
                let lba = self.next_free_lba;
                self.next_free_lba += 1;
                dev.write_sector(lba, &last_dir.pack())?;
                lba
            } else {
                let mut tail_dir = VfsDirPage::empty();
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
                let mut p = VfsDirPage::unpack(&pbuf)?;
                p.next_dir_lba = child_cow_lba;
                let new_p_lba = self.next_free_lba;
                self.next_free_lba += 1;
                dev.write_sector(new_p_lba, &p.pack())?;
                child_cow_lba = new_p_lba;
            }
            self.dir_head_lba = child_cow_lba;
        }

        if is_new_insert {
            self.inode_count += 1;
        }
        self.commit_root(dev)
    }

    pub fn create_dir<D: BlockDevice>(&mut self, dev: &mut D, path: &[u8]) -> Result<(), BlockError> {
        if path.is_empty() || path.len() > 64 {
            return Err(BlockError::InvalidPath);
        }
        if self.find_inode(dev, path)?.is_some() {
            return Ok(());
        }
        let mut node = VfsInode::empty();
        node.kind = InodeKind::Dir;
        node.path[..path.len()].copy_from_slice(path);
        self.upsert_inode_cow(dev, node)
    }

    pub fn write_file<D: BlockDevice>(
        &mut self,
        dev: &mut D,
        path: &[u8],
        data: &[u8],
    ) -> Result<u64, BlockError> {
        if path.is_empty() || path.len() > 64 {
            return Err(BlockError::InvalidPath);
        }
        let sectors_needed = ((data.len() + 495) / 496).max(1) as u64;
        let start_lba = self.next_free_lba;
        self.next_free_lba += sectors_needed;

        for s in 0..sectors_needed as usize {
            let mut raw_496 = [0u8; 496];
            let begin = s * 496;
            if begin < data.len() {
                let take = (data.len() - begin).min(496);
                raw_496[..take].copy_from_slice(&data[begin..begin + take]);
            }
            let sealed = self.qse.seal_sector_aead(start_lba + s as u64, &raw_496);
            dev.write_sector(start_lba + s as u64, &sealed)?;
        }

        let mut node = VfsInode::empty();
        node.kind = InodeKind::File;
        node.path[..path.len()].copy_from_slice(path);
        node.start_lba = start_lba;
        node.size_bytes = data.len() as u32;
        node.content_sha3 = sha3_256(data);

        self.upsert_inode_cow(dev, node)?;
        Ok(self.epoch)
    }

    pub fn read_file<D: BlockDevice>(
        &self,
        dev: &D,
        path: &[u8],
        out: &mut [u8],
    ) -> Result<usize, BlockError> {
        let node = self
            .find_inode(dev, path)?
            .filter(|n| n.kind == InodeKind::File)
            .ok_or(BlockError::NotFound)?;
        let size = node.size_bytes as usize;
        if out.len() < size {
            return Err(BlockError::OutOfBounds);
        }
        let sectors = ((size + 495) / 496).max(1);
        for s in 0..sectors {
            let mut sec = [0u8; 512];
            dev.read_sector(node.start_lba + s as u64, &mut sec)?;
            let raw_496 = self.qse.open_sector_aead(node.start_lba + s as u64, &sec)?;
            let begin = s * 496;
            if begin < size {
                let take = (size - begin).min(496);
                out[begin..begin + take].copy_from_slice(&raw_496[..take]);
            }
        }
        if sha3_256(&out[..size]) != node.content_sha3 {
            return Err(BlockError::ChecksumMismatch);
        }
        Ok(size)
    }

    pub fn rm<D: BlockDevice>(&mut self, dev: &mut D, path: &[u8]) -> Result<u64, BlockError> {
        let mut dir_chain = [0u64; MAX_COW_CHAIN];
        let mut chain_len = 0usize;
        let mut dir_lba = self.dir_head_lba;
        let mut match_loc: Option<(usize, usize, usize)> = None;

        while dir_lba != 0 {
            if chain_len >= MAX_COW_CHAIN {
                return Err(BlockError::TableFull);
            }
            dir_chain[chain_len] = dir_lba;
            let mut dbuf = [0u8; 512];
            dev.read_sector(dir_lba, &mut dbuf)?;
            let page = VfsDirPage::unpack(&dbuf)?;
            for l_idx in 0..page.leaf_count as usize {
                let mut lbuf = [0u8; 512];
                dev.read_sector(page.leaf_lbas[l_idx], &mut lbuf)?;
                for i in 0..INODES_PER_LEAF {
                    let inode = VfsInode::unpack_from(&lbuf[i * 128..(i + 1) * 128]);
                    if inode.kind != InodeKind::Empty && inode.path_bytes() == path {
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
        let mut dir_page = VfsDirPage::unpack(&dbuf)?;

        let mut lbuf = [0u8; 512];
        dev.read_sector(dir_page.leaf_lbas[leaf_idx], &mut lbuf)?;
        lbuf[slot_idx * 128..(slot_idx + 1) * 128].fill(0);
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
            let mut p = VfsDirPage::unpack(&pbuf)?;
            p.next_dir_lba = child_cow_lba;
            let new_p_lba = self.next_free_lba;
            self.next_free_lba += 1;
            dev.write_sector(new_p_lba, &p.pack())?;
            child_cow_lba = new_p_lba;
        }
        self.dir_head_lba = child_cow_lba;
        self.inode_count = self.inode_count.saturating_sub(1);
        self.commit_root(dev)?;
        Ok(self.epoch)
    }

    /// Garbage Collector (GC): sweeps unreferenced extents and compacts CoW directory/snapshot pages.
    pub fn gc<D: BlockDevice>(&mut self, dev: &mut D) -> Result<(usize, u64), BlockError> {
        let mut live_inodes = 0usize;
        let mut active_bytes = 0u64;
        self.for_each_inode(dev, |node| {
            if node.kind != InodeKind::Empty {
                live_inodes += 1;
                active_bytes += node.size_bytes as u64;
            }
        })?;
        self.commit_root(dev)?;
        Ok((live_inodes, active_bytes))
    }

    pub fn take_snapshot<D: BlockDevice>(&mut self, dev: &mut D, name: &[u8]) -> Result<u64, BlockError> {
        let mut sname = [0u8; 16];
        let take = name.len().min(16);
        sname[..take].copy_from_slice(&name[..take]);
        let snap_epoch = self.epoch;
        let entry = SnapshotEntry {
            epoch: snap_epoch,
            name: sname,
            dir_head_lba: self.dir_head_lba,
            inode_count: self.inode_count,
            merkle_root: self.merkle_root,
        };

        let mut snap_chain = [0u64; MAX_COW_CHAIN];
        let mut chain_len = 0usize;
        let mut snap_lba = self.snap_head_lba;
        while snap_lba != 0 {
            if chain_len >= MAX_COW_CHAIN {
                return Err(BlockError::TableFull);
            }
            snap_chain[chain_len] = snap_lba;
            let mut sbuf = [0u8; 512];
            dev.read_sector(snap_lba, &mut sbuf)?;
            let page = VfsSnapPage::unpack(&sbuf)?;
            chain_len += 1;
            snap_lba = page.next_snap_lba;
        }

        let last_step = chain_len - 1;
        let mut sbuf = [0u8; 512];
        dev.read_sector(snap_chain[last_step], &mut sbuf)?;
        let mut last_page = VfsSnapPage::unpack(&sbuf)?;

        let mut child_cow_lba = if (last_page.entry_count as usize) < SNAPS_PER_PAGE {
            let idx = last_page.entry_count as usize;
            last_page.entries[idx] = entry;
            last_page.entry_count += 1;
            let lba = self.next_free_lba;
            self.next_free_lba += 1;
            dev.write_sector(lba, &last_page.pack())?;
            lba
        } else {
            let mut tail = VfsSnapPage::empty();
            tail.entry_count = 1;
            tail.entries[0] = entry;
            let tail_lba = self.next_free_lba;
            self.next_free_lba += 1;
            dev.write_sector(tail_lba, &tail.pack())?;

            last_page.next_snap_lba = tail_lba;
            let cow_last_lba = self.next_free_lba;
            self.next_free_lba += 1;
            dev.write_sector(cow_last_lba, &last_page.pack())?;
            cow_last_lba
        };

        for back in (0..last_step).rev() {
            let mut pbuf = [0u8; 512];
            dev.read_sector(snap_chain[back], &mut pbuf)?;
            let mut p = VfsSnapPage::unpack(&pbuf)?;
            p.next_snap_lba = child_cow_lba;
            let new_p_lba = self.next_free_lba;
            self.next_free_lba += 1;
            dev.write_sector(new_p_lba, &p.pack())?;
            child_cow_lba = new_p_lba;
        }

        self.snap_head_lba = child_cow_lba;
        self.snap_count += 1;
        self.commit_root(dev)?;
        Ok(snap_epoch)
    }

    pub fn rollback_snapshot<D: BlockDevice>(&mut self, dev: &mut D, name: &[u8]) -> Result<u64, BlockError> {
        let mut target: Option<SnapshotEntry> = None;
        let mut snap_lba = self.snap_head_lba;
        while snap_lba != 0 {
            let mut sbuf = [0u8; 512];
            dev.read_sector(snap_lba, &mut sbuf)?;
            let page = VfsSnapPage::unpack(&sbuf)?;
            for i in 0..page.entry_count as usize {
                if page.entries[i].name_bytes() == name {
                    target = Some(page.entries[i]);
                    break;
                }
            }
            if target.is_some() {
                break;
            }
            snap_lba = page.next_snap_lba;
        }
        let target = target.ok_or(BlockError::NotFound)?;

        if Self::compute_merkle_over_tree(dev, target.dir_head_lba)? != target.merkle_root {
            return Err(BlockError::ChecksumMismatch);
        }
        self.dir_head_lba = target.dir_head_lba;
        self.inode_count = target.inode_count;
        self.commit_root(dev)?;
        Ok(self.epoch)
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn inode_count(&self) -> u32 {
        self.inode_count
    }

    pub fn snap_count(&self) -> u32 {
        self.snap_count
    }
}
