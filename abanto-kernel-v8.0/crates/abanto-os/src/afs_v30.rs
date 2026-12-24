//! Thin VFS Proxy Client for Hot-Swappable Filesystem Drivers (`abantofs.adm`)
//!
//! Zero filesystem format logic lives inside `abanto-os.aos`. Every command
//! (`ls`, `mkdir`, `write`, `cat`, `rm`, `snapshot`, `rollback`, `scrub`, `db`, `gc`)
//! is marshaled into a `VfsOpRequest` and dispatched via `SyscallNumber::VfsDispatch`
//! into whichever `.adm` filesystem driver is currently mounted (`abantofs.adm`).

use abanto_abi::module_lifecycle::{
    AbantoUri, VfsOpKind, VfsOpRequest, ADM_VFS_DATA_MAX, URI_ABANTO_ROOT, URI_SCHEME_ABANTO,
};
use abanto_abi::syscall::{sys_vfs_dispatch, SyscallError};

pub const MAX_VFS_IO_BYTES: usize = ADM_VFS_DATA_MAX;

pub fn crc32c_hw_fold(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

pub struct FsClient {
    pub fs_cap: u64,
    pub disk_backed: bool,
    pub active_epoch: u64,
    pub total_sectors: u64,
    pub free_sectors: u64,
    pub inode_count: u32,
    pub snap_count: u32,
    pub healed_count: u32,
    pub horizon_year: u32,
    pub magic: u32,
    pub format_version: u16,
    pub active_engines: u16,
    pub merkle_root: [u8; 32],
    pub driver_label: [u8; 32],
}

impl FsClient {
    pub const fn new(fs_cap: u64) -> Self {
        Self {
            fs_cap,
            disk_backed: false,
            active_epoch: 0,
            total_sectors: 0,
            free_sectors: 0,
            inode_count: 0,
            snap_count: 0,
            healed_count: 0,
            horizon_year: 0,
            magic: 0,
            format_version: 0,
            active_engines: 0,
            merkle_root: [0; 32],
            driver_label: [0; 32],
        }
    }

    pub fn driver_label_bytes(&self) -> &[u8] {
        let len = self
            .driver_label
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.driver_label.len());
        &self.driver_label[..len]
    }

    fn sync_from_req(&mut self, req: &VfsOpRequest) {
        self.disk_backed = req.disk_backed != 0;
        self.active_epoch = req.epoch;
        self.total_sectors = req.total_sectors;
        self.free_sectors = req.free_sectors;
        self.inode_count = req.inode_count;
        self.snap_count = req.snap_count;
        self.healed_count = req.healed_count;
        self.horizon_year = req.horizon_year;
        self.magic = req.magic;
        self.format_version = req.format_version;
        self.active_engines = req.active_engines;
        self.merkle_root = req.merkle_root;
        self.driver_label = req.driver_label;
    }

    pub fn compute_state_hash(&self, mesh_seq: u64) -> u64 {
        let merkle_lo = u64::from_le_bytes([
            self.merkle_root[0],
            self.merkle_root[1],
            self.merkle_root[2],
            self.merkle_root[3],
            self.merkle_root[4],
            self.merkle_root[5],
            self.merkle_root[6],
            self.merkle_root[7],
        ]);
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        h ^= self.active_epoch;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
        h ^= merkle_lo;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
        h ^= mesh_seq;
        h
    }

    pub fn refresh_status(&mut self) -> i64 {
        if self.fs_cap == 0 {
            return -2;
        }
        let mut req = VfsOpRequest::new(VfsOpKind::Status, URI_ABANTO_ROOT, b"");
        let rc = sys_vfs_dispatch(self.fs_cap, &mut req);
        if rc >= 0 {
            self.sync_from_req(&req);
        }
        rc
    }

    fn dispatch_with_buf(
        &mut self,
        op: VfsOpKind,
        uri: &[u8],
        arg: &[u8],
        in_len: usize,
        buf: &mut [u8],
        strict_uri: bool,
    ) -> Result<usize, i64> {
        if self.fs_cap == 0 {
            return Err(-2);
        }
        let mut req = if strict_uri {
            if AbantoUri::parse(uri).is_err() {
                return Err(SyscallError::InvalidUriScheme as i64);
            }
            VfsOpRequest::try_new(op, uri, arg).map_err(|_| SyscallError::InvalidUriScheme as i64)?
        } else {
            let mut r = VfsOpRequest::new(op, uri, arg);
            // Non-path ops (DbPut/DbQuery table names, Format/VerifyDisk disk labels)
            // always target the primary abanto:// volume.
            r.uri_scheme = URI_SCHEME_ABANTO;
            r
        };
        let cap = buf.len().min(MAX_VFS_IO_BYTES);
        req.data_ptr = if cap > 0 { buf.as_mut_ptr() as u64 } else { 0 };
        req.data_cap = cap as u32;
        req.data_len = in_len.min(cap) as u32;
        let rc = sys_vfs_dispatch(self.fs_cap, &mut req);
        self.sync_from_req(&req);
        if rc < 0 {
            return Err(rc);
        }
        Ok((req.bytes_transferred as usize).min(cap))
    }

    pub fn format_disk(&mut self, disk: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        self.dispatch_with_buf(VfsOpKind::Format, URI_ABANTO_ROOT, disk, 0, out, false)
    }

    pub fn verify_disk(&mut self, disk: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        self.dispatch_with_buf(VfsOpKind::VerifyDisk, URI_ABANTO_ROOT, disk, 0, out, false)
    }

    pub fn ls(&mut self, uri: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        let target = if uri.is_empty() { URI_ABANTO_ROOT } else { uri };
        self.dispatch_with_buf(VfsOpKind::Ls, target, b"", 0, out, true)
    }

    pub fn mkdir(&mut self, uri: &[u8]) -> Result<(), i64> {
        let mut dummy = [0u8; 0];
        self.dispatch_with_buf(VfsOpKind::Mkdir, uri, b"", 0, &mut dummy, true)
            .map(|_| ())
    }

    pub fn write_file(&mut self, uri: &[u8], data: &[u8], scratch: &mut [u8]) -> Result<(), i64> {
        if AbantoUri::parse(uri).is_err() {
            return Err(SyscallError::InvalidUriScheme as i64);
        }
        let n = data.len().min(scratch.len()).min(MAX_VFS_IO_BYTES);
        scratch[..n].copy_from_slice(&data[..n]);
        self.dispatch_with_buf(VfsOpKind::Write, uri, b"", n, scratch, true)
            .map(|_| ())
    }

    pub fn write_file_from_scratch(
        &mut self,
        uri: &[u8],
        len: usize,
        scratch: &mut [u8],
    ) -> Result<(), i64> {
        if AbantoUri::parse(uri).is_err() {
            return Err(SyscallError::InvalidUriScheme as i64);
        }
        let n = len.min(scratch.len()).min(MAX_VFS_IO_BYTES);
        self.dispatch_with_buf(VfsOpKind::Write, uri, b"", n, scratch, true)
            .map(|_| ())
    }

    pub fn cat(&mut self, uri: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        self.dispatch_with_buf(VfsOpKind::Cat, uri, b"", 0, out, true)
    }

    pub fn rm(&mut self, uri: &[u8]) -> Result<(), i64> {
        let mut dummy = [0u8; 0];
        self.dispatch_with_buf(VfsOpKind::Rm, uri, b"", 0, &mut dummy, true)
            .map(|_| ())
    }

    pub fn snapshot(&mut self, name: &[u8]) -> Result<(), i64> {
        let mut dummy = [0u8; 0];
        self.dispatch_with_buf(VfsOpKind::Snapshot, URI_ABANTO_ROOT, name, 0, &mut dummy, true)
            .map(|_| ())
    }

    pub fn rollback(&mut self, epoch_or_name: &[u8]) -> Result<(), i64> {
        let mut dummy = [0u8; 0];
        self.dispatch_with_buf(VfsOpKind::Rollback, URI_ABANTO_ROOT, epoch_or_name, 0, &mut dummy, true)
            .map(|_| ())
    }

    pub fn scrub(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        self.dispatch_with_buf(VfsOpKind::Scrub, URI_ABANTO_ROOT, b"", 0, out, true)
    }

    pub fn db_put(
        &mut self,
        table: &[u8],
        key: &[u8],
        val: &[u8],
        scratch: &mut [u8],
    ) -> Result<usize, i64> {
        let n = val.len().min(scratch.len()).min(128);
        scratch[..n].copy_from_slice(&val[..n]);
        self.dispatch_with_buf(VfsOpKind::DbPut, table, key, n, scratch, false)
    }

    pub fn db_query(&mut self, table: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        self.dispatch_with_buf(VfsOpKind::DbQuery, table, b"", 0, out, false)
    }

    pub fn gc(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        self.dispatch_with_buf(VfsOpKind::Gc, URI_ABANTO_ROOT, b"", 0, out, true)
    }

    pub fn list_snaps(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        self.dispatch_with_buf(VfsOpKind::ListSnaps, URI_ABANTO_ROOT, b"", 0, out, true)
    }
}
