//! AbantoFS v24 (`abantofs.adm` / `abantofs_v25.adm`) Hot-Swappable Driver Module
//!
//! Standalone 100% `#![no_std]` Ring-3 `.adm` filesystem engine implementing the
//! full 10-subsystem AFS-ULTIMA (`0xAF240001` / `0xCE240000`) architecture:
//! - Triple-mirrored Superblock (`[0, 16384, 32766]`) & UltimaDescriptor (`[32000, 32001, 32767]`)
//! - Copy-on-Write (`CowVfs`) directory/inode tree with streaming SHA3-256 Merkle root
//! - ChaCha20-Poly1305 AEAD sector sealing (496-byte payload stride)
//! - Multi-Model `PersistentDatabase` (`DME2` at LBA `24576`)
//! - Unlimited CoW snapshots, rollback, GC, and `TriaxRecoveryEngine` GF(2^16) RS(512, 480)
//!
//! Packed with the 32-byte `ADM8` header (`module_id = 200`, `0xFFFF:0xAF24`).
//! Executes strictly inside its isolated Ring-3 CR3 sandbox via `DriverContext.block_ops`
//! backed by the caller's attenuated `CapabilityKind::NvmeNamespace` token.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[path = "drivers/block_device.rs"]
pub mod drivers;

#[path = "drivers/virtio_blk.rs"]
pub mod virtio_blk;

pub mod afs;

use abanto_abi::module_lifecycle::{
    format_abanto_uri, format_vfs_abs_path, AdmModuleFn, BlockIoOps, DriverContext, VfsOpKind,
    VfsOpRequest, ADM_VFS_DATA_MAX, ADM_VFS_DATA_VA, AFS_ONLY_REQUIRED_ERR_MSG, URI_SCHEME_ABANTO,
    URI_SCHEME_USB0,
};
use abanto_abi::syscall::{
    sys_console_write, sys_exit, sys_nvme_read_blocks, sys_nvme_write_blocks,
};
use abanto_abi::ABANTO_ABI_MAGIC;
use afs::database::{ModelRecordKind, PersistentDatabase};
use afs::format::{mount_and_heal_mirrors, Afs24UltimaDescriptor, Afs24UltimaSuperBlock};
use afs::security::{AbantoFsV30Driver, AfsV30Superblock, QuantumSecurityEngine, SecurityEpochMode, AFS_V30_MAGIC};
use afs::vfs::{CowVfs, InodeKind};
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use drivers::{BlockDevice, BlockError};

pub const AFS_V24_MAGIC_SUPERBLOCK: u32 = 0xAF24_0001;
pub const AFS_V24_MAGIC_ULTIMA: u32 = 0xCE24_0000;
pub const AFS_V24_FORMAT_VERSION: u16 = 0x2400;
pub const AFS_V24_DATA_START_LBA: u64 = 32_768;
pub const AFS_V24_DB_START_LBA: u64 = 24_576;
pub const AFS_V24_ETERNITY_HORIZON: u32 = 2426;
pub const AFS_V24_RAM_BUDGET_KIB: u32 = 32_768;
pub const SUPERBLOCK_MIRROR_LBAS: [u64; 3] = [0, 16_384, 32_766];
pub const DESCRIPTOR_MIRROR_LBAS: [u64; 3] = [32_000, 32_001, 32_767];

#[cfg(feature = "v2")]
const DRIVER_LABEL: &[u8] = b"abantofs-v25";
#[cfg(not(feature = "v2"))]
const DRIVER_LABEL: &[u8] = b"abantofs-v24";

#[cfg(feature = "v2")]
const DRIVER_REV: u16 = 25;
#[cfg(not(feature = "v2"))]
const DRIVER_REV: u16 = 24;

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmModuleFn; 2] = [module_init, module_unload];

/// Error codes returned by `vfs_dispatch`.
const ERR_INVALID_ARG: i64 = -1;
const ERR_BAD_MAGIC: i64 = -2;
const ERR_NO_DISK: i64 = -10;
const ERR_IO: i64 = -11;
const ERR_NOT_FOUND: i64 = -12;
const ERR_CORRUPT: i64 = -13;
const ERR_INVALID_PATH: i64 = -14;
const ERR_FULL: i64 = -15;
const ERR_UNSUPPORTED_OP: i64 = -16;
const ERR_USB_NOT_ATTACHED: i64 = -17;
const ERR_INVALID_URI_SCHEME: i64 = -18;

fn block_err_code(err: BlockError) -> i64 {
    match err {
        BlockError::NotFound => ERR_NOT_FOUND,
        BlockError::ChecksumMismatch
        | BlockError::AuthenticationFailed
        | BlockError::ParityMismatch
        | BlockError::NoValidEpoch => ERR_CORRUPT,
        BlockError::InvalidPath => ERR_INVALID_PATH,
        BlockError::TableFull | BlockError::OutOfBounds | BlockError::BudgetExceeded => ERR_FULL,
        _ => ERR_IO,
    }
}

#[inline]
fn is_valid_user_ptr<T>(ptr: *const T) -> bool {
    let addr = ptr as usize;
    let align = core::mem::align_of::<T>();
    !ptr.is_null()
        && addr >= 0x1000
        && addr < 0x0000_8000_0000_0000
        && (addr & (align - 1)) == 0
}

/// Ring-3 block callback bridging `BlockIoOps.read_sector` to `sys_nvme_read_blocks`.
extern "C" fn abanto_block_read_sector(ctx_ptr: *mut u8, lba: u64, out_buf: *mut u8) -> i32 {
    if !is_valid_user_ptr(ctx_ptr as *const DriverContext) || !is_valid_user_ptr(out_buf) {
        return -1;
    }
    let ctx = unsafe { &*(ctx_ptr as *const DriverContext) };
    if ctx.abi_magic != ABANTO_ABI_MAGIC || !ctx.nvme_cap.is_valid() || lba >= ctx.block_ops.total_sectors {
        return -2;
    }
    let abs_lba = match ctx.block_ops.part_base_lba.checked_add(lba) {
        Some(v) => v,
        None => return -3,
    };
    let slice = unsafe { core::slice::from_raw_parts_mut(out_buf, 512) };
    let rc = sys_nvme_read_blocks(ctx.nvme_cap.handle, abs_lba, slice, 1);
    if rc >= 0 { 0 } else { rc as i32 }
}

/// Ring-3 block callback bridging `BlockIoOps.write_sector` to `sys_nvme_write_blocks`.
extern "C" fn abanto_block_write_sector(ctx_ptr: *mut u8, lba: u64, in_buf: *const u8) -> i32 {
    if !is_valid_user_ptr(ctx_ptr as *const DriverContext) || !is_valid_user_ptr(in_buf) {
        return -1;
    }
    let ctx = unsafe { &*(ctx_ptr as *const DriverContext) };
    if ctx.abi_magic != ABANTO_ABI_MAGIC || !ctx.nvme_cap.is_valid() || lba >= ctx.block_ops.total_sectors {
        return -2;
    }
    let abs_lba = match ctx.block_ops.part_base_lba.checked_add(lba) {
        Some(v) => v,
        None => return -3,
    };
    let slice = unsafe { core::slice::from_raw_parts(in_buf, 512) };
    let rc = sys_nvme_write_blocks(ctx.nvme_cap.handle, abs_lba, slice, 1);
    if rc >= 0 { 0 } else { rc as i32 }
}

/// Synchronous write-through flush callback.
extern "C" fn abanto_block_flush_epoch(_ctx_ptr: *mut u8) -> i32 {
    0
}

/// `BlockDevice` adapter backed exclusively by `DriverContext.block_ops`.
struct DriverContextBlockDevice {
    ops: BlockIoOps,
}

impl DriverContextBlockDevice {
    fn from_ctx(ctx: *const DriverContext) -> Option<Self> {
        if !is_valid_user_ptr(ctx) {
            return None;
        }
        let c = unsafe { &*ctx };
        if c.abi_magic != ABANTO_ABI_MAGIC
            || c.block_ops.total_sectors == 0
            || c.block_ops.read_sector.is_none()
            || !is_valid_user_ptr(c.block_ops.ctx_ptr as *const DriverContext)
        {
            return None;
        }
        Some(Self { ops: c.block_ops })
    }
}

impl BlockDevice for DriverContextBlockDevice {
    fn total_sectors(&self) -> u64 {
        self.ops.total_sectors
    }

    fn read_sector(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), BlockError> {
        if lba >= self.ops.total_sectors {
            return Err(BlockError::OutOfBounds);
        }
        let f = self.ops.read_sector.ok_or(BlockError::IoFailure)?;
        if f(self.ops.ctx_ptr, lba, out.as_mut_ptr()) == 0 {
            Ok(())
        } else {
            Err(BlockError::IoFailure)
        }
    }

    fn write_sector(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), BlockError> {
        if lba >= self.ops.total_sectors {
            return Err(BlockError::OutOfBounds);
        }
        let f = self.ops.write_sector.ok_or(BlockError::IoFailure)?;
        if f(self.ops.ctx_ptr, lba, data.as_ptr()) == 0 {
            Ok(())
        } else {
            Err(BlockError::IoFailure)
        }
    }

    fn flush_epoch(&mut self) -> Result<(), BlockError> {
        if let Some(f) = self.ops.flush_epoch {
            if f(self.ops.ctx_ptr) != 0 {
                return Err(BlockError::IoFailure);
            }
        }
        Ok(())
    }
}

#[repr(C, align(4096))]
struct Aligned4Kn([u8; 4096]);

// Large 4Kn sector & AFS v30 structures live in `.bss`, never on the 64 KiB Ring-3 stack.
static mut V30_SECTOR_BSS: Aligned4Kn = Aligned4Kn([0u8; 4096]);
static mut V30_DRIVER_BSS: AbantoFsV30Driver = AbantoFsV30Driver::ZEROED;

struct FsRuntimeState {
    mounted: bool,
    has_v30_sb: bool,
    healed_total: u32,
    sb: Option<Afs24UltimaSuperBlock>,
    desc: Option<Afs24UltimaDescriptor>,
    qse: Option<QuantumSecurityEngine>,
    vfs: Option<CowVfs>,
    db: Option<PersistentDatabase>,
}

impl FsRuntimeState {
    const fn empty() -> Self {
        Self {
            mounted: false,
            has_v30_sb: false,
            healed_total: 0,
            sb: None,
            desc: None,
            qse: None,
            vfs: None,
            db: None,
        }
    }

    #[inline(never)]
    fn reset_in_place(&mut self) {
        self.mounted = false;
        self.has_v30_sb = false;
        self.healed_total = 0;
        self.sb = None;
        self.desc = None;
        self.qse = None;
        self.vfs = None;
        self.db = None;
    }
}

struct FsStateCell(UnsafeCell<FsRuntimeState>);
// SAFETY: `.adm` driver CR3 executes single-threaded under kernel dispatch lock.
unsafe impl Sync for FsStateCell {}

static FS_STATE: FsStateCell = FsStateCell(UnsafeCell::new(FsRuntimeState::empty()));

struct ByteWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> ByteWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn push_bytes(&mut self, src: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = src.len().min(avail);
        if n > 0 {
            self.buf[self.pos..self.pos + n].copy_from_slice(&src[..n]);
            self.pos += n;
        }
    }

    fn push_u64_dec(&mut self, mut v: u64) {
        let mut tmp = [0u8; 20];
        if v == 0 {
            self.push_bytes(b"0");
            return;
        }
        let mut i = tmp.len();
        while v > 0 {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        self.push_bytes(&tmp[i..]);
    }

    fn push_hex8(&mut self, v: u8) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let out = [HEX[(v >> 4) as usize], HEX[(v & 0x0F) as usize]];
        self.push_bytes(&out);
    }

    fn len(&self) -> usize {
        self.pos
    }
}

fn parse_u64_dec(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(val)
}

fn sync_alloc_floors(vfs: &mut CowVfs, db: &mut PersistentDatabase) {
    let top = vfs.next_free_lba().max(db.next_free_lba());
    vfs.ensure_alloc_floor(top);
    db.ensure_alloc_floor(top);
}

fn fill_status(st: &FsRuntimeState, req: &mut VfsOpRequest) {
    req.driver_label = [0u8; 32];
    let n = DRIVER_LABEL.len().min(32);
    req.driver_label[..n].copy_from_slice(&DRIVER_LABEL[..n]);
    req.healed_count = st.healed_total;
    req.disk_backed = if st.mounted { 1 } else { 0 };
    if let Some(sb) = st.sb {
        req.magic = sb.magic;
        req.format_version = sb.fs_version;
        req.total_sectors = sb.total_sectors;
        req.free_sectors = sb.free_sectors;
    } else if st.has_v30_sb {
        let v30 = unsafe { &(*core::ptr::addr_of!(V30_DRIVER_BSS)).superblock };
        req.magic = AFS_V24_MAGIC_SUPERBLOCK;
        req.format_version = v30.format_version as u16;
        req.total_sectors = v30.total_sectors;
        req.horizon_year = v30.eternity_horizon_year;
    }
    if let Some(desc) = st.desc {
        req.horizon_year = desc.eternity_horizon_year;
        req.active_engines = desc.active_engines;
    }
    if let Some(ref vfs) = st.vfs {
        req.epoch = vfs.epoch();
        req.inode_count = vfs.inode_count();
        req.snap_count = vfs.snap_count();
        req.merkle_root = vfs.merkle_root;
    }
}

fn detect_foreign_fs<D: BlockDevice>(dev: &D) -> Option<&'static [u8]> {
    let mut sec0 = [0u8; 512];
    if dev.read_sector(0, &mut sec0).is_ok() {
        if &sec0[3..11] == b"NTFS    " {
            return Some(b"NTFS");
        }
        if sec0[510] == 0x55 && sec0[511] == 0xAA {
            if &sec0[82..87] == b"FAT32" || &sec0[54..57] == b"FAT" {
                return Some(b"FAT32");
            }
        }
    }
    let mut sec2 = [0u8; 512];
    if dev.read_sector(2, &mut sec2).is_ok() {
        if u16::from_le_bytes([sec2[0x38], sec2[0x39]]) == 0xEF53 {
            return Some(b"ext4");
        }
    }
    None
}

fn verify_afs24_strict<D: BlockDevice>(dev: &D) -> Result<(u8, u8), &'static [u8]> {
    if dev.total_sectors() <= AFS_V24_DATA_START_LBA {
        return Err(AFS_ONLY_REQUIRED_ERR_MSG.as_bytes());
    }
    let mut good_sb = 0u8;
    for &lba in SUPERBLOCK_MIRROR_LBAS.iter() {
        let mut buf = [0u8; 512];
        if dev.read_sector(lba, &mut buf).is_ok() {
            if Afs24UltimaSuperBlock::unpack(&buf).is_ok() {
                good_sb += 1;
            }
        }
    }
    let mut good_desc = 0u8;
    for &lba in DESCRIPTOR_MIRROR_LBAS.iter() {
        let mut buf = [0u8; 512];
        if dev.read_sector(lba, &mut buf).is_ok() {
            if let Ok(desc) = Afs24UltimaDescriptor::unpack(&buf) {
                if desc.eternity_horizon_year == AFS_V24_ETERNITY_HORIZON {
                    good_desc += 1;
                }
            }
        }
    }
    if good_sb == 0 || good_desc == 0 {
        return Err(AFS_ONLY_REQUIRED_ERR_MSG.as_bytes());
    }
    Ok((good_sb, good_desc))
}

#[inline(never)]
fn format_afs24_volume(
    ctx: *const DriverContext,
    st_ptr: *mut FsRuntimeState,
    out_buf: &mut [u8],
) -> (i64, usize) {
    if !is_valid_user_ptr(ctx) || !is_valid_user_ptr(st_ptr) {
        return (ERR_INVALID_ARG, 0);
    }
    let st = unsafe { &mut *st_ptr };
    let mut dev = match DriverContextBlockDevice::from_ctx(ctx) {
        Some(d) => d,
        None => {
            st.mounted = false;
            return (ERR_NO_DISK, 0);
        }
    };
    if dev.total_sectors() <= AFS_V24_DATA_START_LBA + 64 {
        return (ERR_FULL, 0);
    }

    let mut vfs = match CowVfs::format(&mut dev, AFS_V24_DATA_START_LBA) {
        Ok(v) => v,
        Err(e) => return (block_err_code(e), 0),
    };
    for dir in [b"/system".as_slice(), b"/system/drivers", b"/apps", b"/samples", b"/updates"] {
        if let Err(e) = vfs.create_dir(&mut dev, dir) {
            return (block_err_code(e), 0);
        }
    }
    let mut db = match PersistentDatabase::format_at(&mut dev, AFS_V24_DB_START_LBA, vfs.next_free_lba()) {
        Ok(d) => d,
        Err(e) => return (block_err_code(e), 0),
    };
    sync_alloc_floors(&mut vfs, &mut db);

    let mut sb = Afs24UltimaSuperBlock::new(dev.total_sectors(), vfs.next_free_lba(), b"ABANTO-AFS24");
    let sb_raw = sb.pack();
    for &lba in SUPERBLOCK_MIRROR_LBAS.iter() {
        if let Err(e) = dev.write_sector(lba, &sb_raw) {
            return (block_err_code(e), 0);
        }
    }
    let desc = Afs24UltimaDescriptor::new(vfs.merkle_root);
    let desc_raw = desc.pack();
    for &lba in DESCRIPTOR_MIRROR_LBAS.iter() {
        if let Err(e) = dev.write_sector(lba, &desc_raw) {
            return (block_err_code(e), 0);
        }
    }
    let _ = dev.flush_epoch();

    let qse = QuantumSecurityEngine::new_with_epoch(
        [0x42u8; 32],
        vfs.epoch().max(1),
        SecurityEpochMode::PostQuantumMlKem512,
    );
    unsafe {
        let drv = &mut *core::ptr::addr_of_mut!(V30_DRIVER_BSS);
        drv.init_volume_in_place(dev.total_sectors(), [0x42u8; 32]);
        drv.superblock.pqc_epoch = qse.pqc_epoch();
        drv.superblock.pqc_pk_digest = qse.pk_digest();
        drv.superblock.merkle_root_hash = vfs.merkle_root;
        drv.superblock.header_crc32 = drv.superblock.compute_checksum();
    }

    st.sb = Some(sb);
    st.desc = Some(desc);
    st.has_v30_sb = true;
    st.qse = Some(qse);
    st.vfs = Some(vfs);
    st.db = Some(db);
    st.mounted = true;

    let mut w = ByteWriter::new(out_buf);
    w.push_bytes(b"[AFS-FORMAT] Formatted AbantoFS v24 (0xAF240001 3x SB + 2426 CE 3x Desc).\n");
    w.push_bytes(b"[AFS-FORMAT] Created official root: abanto:// (system/drivers, apps, samples, updates)\n");
    w.push_bytes(b"[AFS-FORMAT] Ready for OS installation and boot.\n");
    (0, w.len())
}

#[inline(never)]
fn try_read_v30_superblock_into_bss<D: BlockDevice>(dev: &D) -> bool {
    if dev.total_sectors() < 8 {
        return false;
    }
    unsafe {
        let scratch = &mut *core::ptr::addr_of_mut!(V30_SECTOR_BSS);
        let base_ptr = scratch.0.as_mut_ptr();
        let sec0: &mut [u8; 512] = &mut *(base_ptr as *mut [u8; 512]);
        if dev.read_sector(0, sec0).is_err() {
            return false;
        }
        let magic = u64::from_le_bytes([
            scratch.0[0], scratch.0[1], scratch.0[2], scratch.0[3],
            scratch.0[4], scratch.0[5], scratch.0[6], scratch.0[7],
        ]);
        if magic != AFS_V30_MAGIC {
            return false;
        }
        for s in 1..8usize {
            let slice: &mut [u8; 512] = &mut *(base_ptr.add(s * 512) as *mut [u8; 512]);
            if dev.read_sector(s as u64, slice).is_err() {
                return false;
            }
        }
        let drv = &mut *core::ptr::addr_of_mut!(V30_DRIVER_BSS);
        core::ptr::copy_nonoverlapping(
            scratch.0.as_ptr(),
            (&mut drv.superblock as *mut AfsV30Superblock) as *mut u8,
            core::mem::size_of::<AfsV30Superblock>(),
        );
        drv.superblock.validate() == Ok(30)
    }
}

#[inline(never)]
fn mount_v30_into_state(dev: &mut DriverContextBlockDevice, st: &mut FsRuntimeState) -> i64 {
    let mut vfs = match CowVfs::mount(dev, AFS_V24_DATA_START_LBA) {
        Ok(v) => v,
        Err(e) => {
            st.mounted = false;
            return block_err_code(e);
        }
    };
    let mut db = match PersistentDatabase::mount(dev, AFS_V24_DB_START_LBA) {
        Ok(d) => d,
        Err(_) => match PersistentDatabase::format_at(dev, AFS_V24_DB_START_LBA, vfs.next_free_lba()) {
            Ok(d) => d,
            Err(e) => {
                st.mounted = false;
                return block_err_code(e);
            }
        },
    };
    sync_alloc_floors(&mut vfs, &mut db);
    let pqc_epoch = unsafe { (*core::ptr::addr_of!(V30_DRIVER_BSS)).superblock.pqc_epoch.max(1) };
    let qse = QuantumSecurityEngine::new_with_epoch(
        [0x42u8; 32],
        pqc_epoch,
        SecurityEpochMode::PostQuantumMlKem512,
    );
    unsafe {
        let drv = &mut *core::ptr::addr_of_mut!(V30_DRIVER_BSS);
        drv.security.init_in_place([0x42u8; 32], pqc_epoch);
        drv.snapshots.reset_in_place();
        drv.mounted_mode = SecurityEpochMode::PostQuantumMlKem512;
    }
    st.sb = None;
    st.desc = None;
    st.has_v30_sb = true;
    st.qse = Some(qse);
    st.vfs = Some(vfs);
    st.db = Some(db);
    st.mounted = true;
    0
}

#[inline(never)]
fn mount_v24_into_state(dev: &mut DriverContextBlockDevice, st: &mut FsRuntimeState) -> i64 {
    if verify_afs24_strict(dev).is_err() {
        st.mounted = false;
        return ERR_NO_DISK;
    }
    let (sb, desc, healed) = match mount_and_heal_mirrors(dev) {
        Ok(res) => res,
        Err(_) => {
            st.mounted = false;
            return ERR_NO_DISK;
        }
    };
    if sb.magic != AFS_V24_MAGIC_SUPERBLOCK
        || desc.magic != AFS_V24_MAGIC_ULTIMA
        || desc.eternity_horizon_year != AFS_V24_ETERNITY_HORIZON
    {
        st.mounted = false;
        return ERR_NO_DISK;
    }
    let mut vfs = match CowVfs::mount(dev, AFS_V24_DATA_START_LBA) {
        Ok(v) => v,
        Err(e) => {
            st.mounted = false;
            return block_err_code(e);
        }
    };
    let mut db = match PersistentDatabase::mount(dev, AFS_V24_DB_START_LBA) {
        Ok(d) => d,
        Err(_) => match PersistentDatabase::format_at(dev, AFS_V24_DB_START_LBA, vfs.next_free_lba()) {
            Ok(d) => d,
            Err(e) => {
                st.mounted = false;
                return block_err_code(e);
            }
        },
    };
    sync_alloc_floors(&mut vfs, &mut db);

    let qse = QuantumSecurityEngine::new_with_epoch(
        [0x42u8; 32],
        vfs.epoch().max(1),
        SecurityEpochMode::PostQuantumMlKem512,
    );
    unsafe {
        let drv = &mut *core::ptr::addr_of_mut!(V30_DRIVER_BSS);
        drv.init_volume_in_place(sb.total_sectors, [0x42u8; 32]);
        drv.superblock.pqc_epoch = qse.pqc_epoch();
        drv.superblock.pqc_pk_digest = qse.pk_digest();
        drv.superblock.merkle_root_hash = vfs.merkle_root;
        drv.superblock.header_crc32 = drv.superblock.compute_checksum();
        let _ = drv.superblock.validate();
    }

    st.healed_total = st.healed_total.saturating_add(healed as u32);
    st.sb = Some(sb);
    st.desc = Some(desc);
    st.has_v30_sb = true;
    st.qse = Some(qse);
    st.vfs = Some(vfs);
    st.db = Some(db);
    st.mounted = true;
    0
}

#[inline(never)]
fn mount_volume(ctx: *const DriverContext, st_ptr: *mut FsRuntimeState) -> i64 {
    if !is_valid_user_ptr(ctx) || !is_valid_user_ptr(st_ptr) {
        return ERR_INVALID_ARG;
    }
    let st = unsafe { &mut *st_ptr };
    let mut dev = match DriverContextBlockDevice::from_ctx(ctx) {
        Some(d) => d,
        None => {
            st.mounted = false;
            return ERR_NO_DISK;
        }
    };
    if try_read_v30_superblock_into_bss(&dev) {
        return mount_v30_into_state(&mut dev, st);
    }
    mount_v24_into_state(&mut dev, st)
}

fn log_msg(ctx: &DriverContext, msg: &[u8]) {
    if ctx.console_cap.is_valid() {
        let _ = sys_console_write(ctx.console_cap.handle, msg);
    }
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx: *mut DriverContext) -> i64 {
    if !is_valid_user_ptr(ctx) {
        return ERR_INVALID_ARG;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return ERR_BAD_MAGIC;
    }

    d.driver_rev = DRIVER_REV;
    d.driver_name = [0u8; 32];
    let n = DRIVER_LABEL.len().min(32);
    d.driver_name[..n].copy_from_slice(&DRIVER_LABEL[..n]);

    // Install Ring-3 block I/O wrappers when kernel supplied partition geometry + NVMe cap.
    if d.nvme_cap.is_valid() && d.block_ops.total_sectors > 0 {
        if d.block_ops.read_sector.is_none() {
            d.block_ops.read_sector = Some(abanto_block_read_sector);
            d.block_ops.write_sector = Some(abanto_block_write_sector);
            d.block_ops.flush_epoch = Some(abanto_block_flush_epoch);
        }
        if !is_valid_user_ptr(d.block_ops.ctx_ptr as *const DriverContext) {
            d.block_ops.ctx_ptr = ctx as *mut u8;
        }
    }

    d.vfs_dispatch = Some(vfs_dispatch);
    d.fs_state_ptr = FS_STATE.0.get() as u64;
    d.status_flags = 0x1;

    let st_ptr = FS_STATE.0.get();
    if !is_valid_user_ptr(st_ptr) {
        return ERR_INVALID_ARG;
    }
    unsafe { (&mut *st_ptr).reset_in_place() };
    let mount_rc = mount_volume(ctx as *const DriverContext, st_ptr);
    if mount_rc == 0 {
        d.status_flags |= 0x2;
        if cfg!(feature = "v2") {
            log_msg(d, b"[ADM:abantofs] v25 hot-swap live-mounted GPT Part2 ABANTO-AFS24 (AES/ChaCha20 + RS512,480).\n");
        } else {
            log_msg(d, b"[ADM:abantofs] v30 PQC (ML-KEM-512) + v24 AFS-ULTIMA hybrid mounted GPT Part2 ABANTO-AFS24 (horizon 2426, Ring-3 CR3).\n");
        }
    } else {
        log_msg(d, b"[ERROR] AbantoFS v24 format required! Use 'afs format <disk>' first.\n");
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    if !is_valid_user_ptr(ctx) {
        return ERR_INVALID_ARG;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return ERR_BAD_MAGIC;
    }
    if let Some(mut dev) = DriverContextBlockDevice::from_ctx(ctx as *const DriverContext) {
        let _ = dev.flush_epoch();
    }
    let st_ptr = FS_STATE.0.get();
    if !is_valid_user_ptr(st_ptr) {
        return ERR_INVALID_ARG;
    }
    let st = unsafe { &mut *st_ptr };
    st.reset_in_place();
    unsafe {
        (*core::ptr::addr_of_mut!(V30_DRIVER_BSS)).superblock.magic = 0;
    }
    d.vfs_dispatch = None;
    d.status_flags = 0;
    log_msg(d, b"[ADM:abantofs] flushed epoch & unmounted cleanly for hot-swap.\n");
    0
}

#[no_mangle]
#[link_section = ".text.vfs_dispatch"]
pub extern "C" fn vfs_dispatch(ctx: *mut DriverContext, req: *mut VfsOpRequest) -> i64 {
    if !is_valid_user_ptr(ctx) || !is_valid_user_ptr(req) {
        return ERR_INVALID_ARG;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return ERR_BAD_MAGIC;
    }
    let r = unsafe { &mut *req };
    if d.nvme_cap.is_valid()
        && d.block_ops.total_sectors > 0
        && !is_valid_user_ptr(d.block_ops.ctx_ptr as *const DriverContext)
    {
        d.block_ops.ctx_ptr = ctx as *mut u8;
    }
    let st_ptr = FS_STATE.0.get();
    if !is_valid_user_ptr(st_ptr) {
        return ERR_INVALID_ARG;
    }
    let st = unsafe { &mut *st_ptr };

    let op = match r.op {
        1 => VfsOpKind::Mount,
        2 => VfsOpKind::Unmount,
        3 => VfsOpKind::Status,
        4 => VfsOpKind::Ls,
        5 => VfsOpKind::Mkdir,
        6 => VfsOpKind::Write,
        7 => VfsOpKind::Cat,
        8 => VfsOpKind::Rm,
        9 => VfsOpKind::Snapshot,
        10 => VfsOpKind::Rollback,
        11 => VfsOpKind::Scrub,
        12 => VfsOpKind::DbPut,
        13 => VfsOpKind::DbQuery,
        14 => VfsOpKind::Gc,
        15 => VfsOpKind::ListSnaps,
        16 => VfsOpKind::Format,
        17 => VfsOpKind::VerifyDisk,
        _ => {
            r.status_code = ERR_UNSUPPORTED_OP as i32;
            return ERR_UNSUPPORTED_OP;
        }
    };

    let data_cap = (r.data_cap as usize).min(ADM_VFS_DATA_MAX);
    let data_buf: &mut [u8] = if data_cap > 0 {
        unsafe { core::slice::from_raw_parts_mut(ADM_VFS_DATA_VA as *mut u8, data_cap) }
    } else {
        &mut []
    };

    if matches!(op, VfsOpKind::Status) {
        fill_status(st, r);
        r.status_code = 0;
        return 0;
    }

    if matches!(op, VfsOpKind::Format) {
        let (rc, written) = format_afs24_volume(ctx as *const DriverContext, st_ptr, data_buf);
        r.bytes_transferred = written as u32;
        fill_status(st, r);
        r.status_code = rc as i32;
        return rc;
    }

    if matches!(op, VfsOpKind::VerifyDisk) {
        let dev = match DriverContextBlockDevice::from_ctx(ctx as *const DriverContext) {
            Some(dev) => dev,
            None => {
                let mut w = ByteWriter::new(data_buf);
                w.push_bytes(AFS_ONLY_REQUIRED_ERR_MSG.as_bytes());
                w.push_bytes(b"\n");
                r.bytes_transferred = w.len() as u32;
                fill_status(st, r);
                r.status_code = ERR_NO_DISK as i32;
                return ERR_NO_DISK;
            }
        };
        let mut w = ByteWriter::new(data_buf);
        match verify_afs24_strict(&dev) {
            Ok((sb_cnt, desc_cnt)) => {
                w.push_bytes(b"[AFS-VERIFY] OK: 0xAF240001 SB ");
                w.push_u64_dec(sb_cnt as u64);
                w.push_bytes(b"/3 | 2426 CE Desc ");
                w.push_u64_dec(desc_cnt as u64);
                w.push_bytes(b"/3 | root=abanto://\n");
                r.bytes_transferred = w.len() as u32;
                fill_status(st, r);
                r.status_code = 0;
                return 0;
            }
            Err(msg) => {
                if let Some(foreign) = detect_foreign_fs(&dev) {
                    w.push_bytes(b"[AFS-VERIFY] Detected unsupported filesystem: ");
                    w.push_bytes(foreign);
                    w.push_bytes(b"\n");
                }
                w.push_bytes(msg);
                w.push_bytes(b"\n");
                r.bytes_transferred = w.len() as u32;
                fill_status(st, r);
                r.status_code = ERR_NO_DISK as i32;
                return ERR_NO_DISK;
            }
        }
    }

    if matches!(op, VfsOpKind::Mount) {
        let rc = mount_volume(ctx as *const DriverContext, st_ptr);
        fill_status(st, r);
        r.status_code = rc as i32;
        return rc;
    }

    if matches!(op, VfsOpKind::Unmount) {
        if let Some(mut dev) = DriverContextBlockDevice::from_ctx(ctx as *const DriverContext) {
            let _ = dev.flush_epoch();
        }
        st.mounted = false;
        fill_status(st, r);
        r.status_code = 0;
        return 0;
    }

    if r.uri_scheme != URI_SCHEME_ABANTO && r.uri_scheme != URI_SCHEME_USB0 {
        r.status_code = ERR_INVALID_URI_SCHEME as i32;
        return ERR_INVALID_URI_SCHEME;
    }

    if r.uri_scheme == URI_SCHEME_USB0 {
        r.status_code = ERR_USB_NOT_ATTACHED as i32;
        return ERR_USB_NOT_ATTACHED;
    }

    if !st.mounted {
        let rc = mount_volume(ctx as *const DriverContext, st_ptr);
        if rc != 0 {
            fill_status(st, r);
            r.status_code = rc as i32;
            return rc;
        }
    }

    let mut dev = match DriverContextBlockDevice::from_ctx(ctx as *const DriverContext) {
        Some(dev) => dev,
        None => {
            r.status_code = ERR_NO_DISK as i32;
            return ERR_NO_DISK;
        }
    };

    let mut abs_path_buf = [0u8; 64];
    let abs_path: &[u8] = if matches!(op, VfsOpKind::DbPut | VfsOpKind::DbQuery) {
        b"/"
    } else {
        match format_vfs_abs_path(r.path_bytes(), &mut abs_path_buf) {
            Ok((_scheme, p)) => p,
            Err(_) => {
                r.status_code = ERR_INVALID_URI_SCHEME as i32;
                return ERR_INVALID_URI_SCHEME;
            }
        }
    };

    let rc: i64 = match op {
        VfsOpKind::Ls => {
            let Some(ref vfs) = st.vfs else {
                r.status_code = ERR_NO_DISK as i32;
                return ERR_NO_DISK;
            };
            let mut w = ByteWriter::new(data_buf);
            let mut uri_fmt = [0u8; 96];
            let res = vfs.for_each_inode(&dev, |node| {
                let p = node.path_bytes();
                let show = abs_path == b"/"
                    || p == abs_path
                    || (p.len() > abs_path.len() && &p[..abs_path.len()] == abs_path);
                if show {
                    let kind_tag: &[u8] = match node.kind {
                        InodeKind::Dir => b"[DIR]  ",
                        InodeKind::File => b"[FILE] ",
                        InodeKind::Empty => return,
                    };
                    w.push_bytes(kind_tag);
                    let display = format_abanto_uri(URI_SCHEME_ABANTO, p, &mut uri_fmt);
                    w.push_bytes(display);
                    if node.kind == InodeKind::File {
                        w.push_bytes(b"  (");
                        w.push_u64_dec(node.size_bytes as u64);
                        w.push_bytes(b" B)");
                    }
                    w.push_bytes(b"\n");
                }
            });
            match res {
                Ok(()) => {
                    r.bytes_transferred = w.len() as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Mkdir => {
            let (Some(ref mut vfs), Some(ref mut db)) = (st.vfs.as_mut(), st.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            match vfs.create_dir(&mut dev, abs_path) {
                Ok(()) => {
                    sync_alloc_floors(vfs, db);
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Write => {
            let (Some(ref mut vfs), Some(ref mut db)) = (st.vfs.as_mut(), st.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            let take = (r.data_len as usize).min(data_buf.len());
            match vfs.write_file(&mut dev, abs_path, &data_buf[..take]) {
                Ok(_epoch) => {
                    sync_alloc_floors(vfs, db);
                    r.bytes_transferred = take as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Cat => {
            let Some(ref vfs) = st.vfs else {
                return ERR_NO_DISK;
            };
            match vfs.read_file(&dev, abs_path, data_buf) {
                Ok(n) => {
                    r.bytes_transferred = n as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Rm => {
            let (Some(ref mut vfs), Some(ref mut db)) = (st.vfs.as_mut(), st.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            match vfs.rm(&mut dev, abs_path) {
                Ok(_epoch) => {
                    sync_alloc_floors(vfs, db);
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Snapshot => {
            let (Some(ref mut vfs), Some(ref mut db)) = (st.vfs.as_mut(), st.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            let raw_name = if !r.arg_bytes().is_empty() {
                r.arg_bytes()
            } else {
                r.path_bytes()
            };
            let snap_name = if raw_name.is_empty() { b"snap".as_slice() } else { raw_name };
            match vfs.take_snapshot(&mut dev, snap_name) {
                Ok(_ep) => {
                    sync_alloc_floors(vfs, db);
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Rollback => {
            let (Some(ref mut vfs), Some(ref mut db)) = (st.vfs.as_mut(), st.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            let target_raw = if !r.arg_bytes().is_empty() {
                r.arg_bytes()
            } else {
                r.path_bytes()
            };
            let mut resolved_name = [0u8; 16];
            let mut resolved_len = 0usize;
            if let Some(target_epoch) = parse_u64_dec(target_raw) {
                let _ = vfs.for_each_snapshot(&dev, |snap| {
                    if snap.epoch == target_epoch {
                        let nb = snap.name_bytes();
                        let cp = nb.len().min(16);
                        resolved_name[..cp].copy_from_slice(&nb[..cp]);
                        resolved_len = cp;
                    }
                });
            }
            let target_name = if resolved_len > 0 {
                &resolved_name[..resolved_len]
            } else {
                target_raw
            };
            match vfs.rollback_snapshot(&mut dev, target_name) {
                Ok(_ep) => {
                    sync_alloc_floors(vfs, db);
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Scrub => {
            match mount_and_heal_mirrors(&mut dev) {
                Ok((sb, desc, healed)) => {
                    st.sb = Some(sb);
                    st.desc = Some(desc);
                    st.healed_total = st.healed_total.saturating_add(healed as u32);
                    // Re-verify Merkle root of mounted CowVfs.
                    match CowVfs::mount(&dev, AFS_V24_DATA_START_LBA) {
                        Ok(v) => {
                            let mut w = ByteWriter::new(data_buf);
                            w.push_bytes(b"Scrub OK | healed=");
                            w.push_u64_dec(healed as u64);
                            w.push_bytes(b" | epoch=");
                            w.push_u64_dec(v.epoch());
                            w.push_bytes(b" | merkle=");
                            for &b in &v.merkle_root[..8] {
                                w.push_hex8(b);
                            }
                            w.push_bytes(b"\n");
                            r.bytes_transferred = w.len() as u32;
                            st.vfs = Some(v);
                            0
                        }
                        Err(e) => block_err_code(e),
                    }
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::DbPut => {
            let (Some(ref mut vfs), Some(ref mut db)) = (st.vfs.as_mut(), st.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            let table = r.path_bytes();
            let key = r.arg_bytes();
            let take = (r.data_len as usize).min(data_buf.len()).min(128);
            match db.put(
                &mut dev,
                ModelRecordKind::RelationalRow,
                table,
                key,
                &data_buf[..take],
                [0, 0, 0, 0],
                1,
            ) {
                Ok((rec_id, ep)) => {
                    sync_alloc_floors(vfs, db);
                    let mut w = ByteWriter::new(data_buf);
                    w.push_bytes(b"DB PUT id=");
                    w.push_u64_dec(rec_id);
                    w.push_bytes(b" epoch=");
                    w.push_u64_dec(ep);
                    w.push_bytes(b"\n");
                    r.bytes_transferred = w.len() as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::DbQuery => {
            let Some(ref db) = st.db else {
                return ERR_NO_DISK;
            };
            let filter_table = r.path_bytes();
            let mut w = ByteWriter::new(data_buf);
            let res = db.for_each_record(&dev, |rec| {
                if filter_table.is_empty() || filter_table == b"*" || rec.table_bytes() == filter_table {
                    w.push_bytes(b"[");
                    w.push_bytes(rec.table_bytes());
                    w.push_bytes(b"] ");
                    w.push_bytes(rec.key_bytes());
                    w.push_bytes(b" = ");
                    w.push_bytes(rec.value_bytes());
                    w.push_bytes(b"\n");
                }
            });
            match res {
                Ok(()) => {
                    r.bytes_transferred = w.len() as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Gc => {
            let (Some(ref mut vfs), Some(ref mut db)) = (st.vfs.as_mut(), st.db.as_mut()) else {
                return ERR_NO_DISK;
            };
            match vfs.gc(&mut dev) {
                Ok((live, bytes)) => {
                    sync_alloc_floors(vfs, db);
                    let mut w = ByteWriter::new(data_buf);
                    w.push_bytes(b"GC OK | live_inodes=");
                    w.push_u64_dec(live as u64);
                    w.push_bytes(b" | active_bytes=");
                    w.push_u64_dec(bytes);
                    w.push_bytes(b"\n");
                    r.bytes_transferred = w.len() as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::ListSnaps => {
            let Some(ref vfs) = st.vfs else {
                return ERR_NO_DISK;
            };
            let mut w = ByteWriter::new(data_buf);
            let res = vfs.for_each_snapshot(&dev, |snap| {
                w.push_bytes(b"epoch=");
                w.push_u64_dec(snap.epoch);
                w.push_bytes(b" name=");
                w.push_bytes(snap.name_bytes());
                w.push_bytes(b" inodes=");
                w.push_u64_dec(snap.inode_count as u64);
                w.push_bytes(b"\n");
            });
            match res {
                Ok(()) => {
                    r.bytes_transferred = w.len() as u32;
                    0
                }
                Err(e) => block_err_code(e),
            }
        }
        VfsOpKind::Mount
        | VfsOpKind::Unmount
        | VfsOpKind::Status
        | VfsOpKind::Format
        | VfsOpKind::VerifyDisk => 0,
    };

    fill_status(st, r);
    r.status_code = rc as i32;
    rc
}
