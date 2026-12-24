//! Thin `#![no_std]` VFS Client, Text Formatter, and HID/PS2 Key Decoder for `asutra-gui.aui`.

use abanto_abi::input_ring::{AsutraInputEvent, InputEventKind};
use abanto_abi::module_lifecycle::{
    AbantoUri, VfsOpKind, VfsOpRequest, ADM_VFS_DATA_MAX, URI_ABANTO_ROOT, URI_SCHEME_ABANTO,
};
use abanto_abi::syscall::{sys_vfs_dispatch, SyscallError};

pub const MAX_VFS_IO_BYTES: usize = ADM_VFS_DATA_MAX;

pub struct LineFmt {
    buf: [u8; 112],
    len: usize,
}

impl LineFmt {
    pub const fn new() -> Self {
        Self {
            buf: [0; 112],
            len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Returns slice guaranteed to contain only ASCII `0x20..=0x7E` and fit inline `draw_text` (<= 92 bytes).
    pub fn as_draw_bytes(&self, max_chars: usize) -> &[u8] {
        let cap = self.len.min(max_chars).min(92);
        &self.buf[..cap]
    }

    pub fn push_byte(&mut self, b: u8) {
        if self.len < self.buf.len() {
            let safe = if (0x20..=0x7E).contains(&b) { b } else { b' ' };
            self.buf[self.len] = safe;
            self.len += 1;
        }
    }

    pub fn push_bytes(&mut self, src: &[u8]) {
        for &b in src {
            if self.len >= self.buf.len() {
                break;
            }
            let safe = if (0x20..=0x7E).contains(&b) { b } else { b' ' };
            self.buf[self.len] = safe;
            self.len += 1;
        }
    }

    pub fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    pub fn push_padded(&mut self, src: &[u8], width: usize) {
        let show = src.len().min(width);
        self.push_bytes(&src[..show]);
        for _ in show..width {
            self.push_byte(b' ');
        }
    }

    pub fn push_u64(&mut self, mut val: u64) {
        if val == 0 {
            self.push_byte(b'0');
            return;
        }
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        while val > 0 {
            i -= 1;
            tmp[i] = b'0' + (val % 10) as u8;
            val /= 10;
        }
        self.push_bytes(&tmp[i..]);
    }

    pub fn push_u64_2d(&mut self, val: u64) {
        let v = val % 100;
        self.push_byte(b'0' + (v / 10) as u8);
        self.push_byte(b'0' + (v % 10) as u8);
    }

    pub fn push_hex16(&mut self, val: u16) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for i in 0..4 {
            let shift = (3 - i) * 4;
            self.push_byte(HEX[((val >> shift) & 0xF) as usize]);
        }
    }

    pub fn push_hex_bytes(&mut self, bytes: &[u8]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for &b in bytes {
            self.push_byte(HEX[(b >> 4) as usize]);
            self.push_byte(HEX[(b & 0xF) as usize]);
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum KeyAction {
    None,
    Char(u8),
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
}

/// Decodes `AsutraInputEvent` (`KeyPress`) from either PS/2, COM1, or USB xHCI HID.
/// Fills in punctuation that kernel `hid_usage_to_ascii` left as `ascii=0` (e.g. `-`, `=`, `/`, `.`, `:`, `;`).
pub fn decode_key_event(ev: &AsutraInputEvent) -> KeyAction {
    if ev.kind != InputEventKind::KeyPress as u16 {
        return KeyAction::None;
    }

    // Handle USB HID non-ASCII control/navigation usages first when hid_usage is USB page 0x07
    match ev.hid_usage {
        0x52 => return KeyAction::Up,
        0x51 => return KeyAction::Down,
        0x50 => return KeyAction::Left,
        0x4F => return KeyAction::Right,
        0x4B => return KeyAction::PageUp,
        0x4E => return KeyAction::PageDown,
        _ => {}
    }

    match ev.ascii {
        b'\n' | b'\r' => return KeyAction::Enter,
        0x08 | 0x7F => return KeyAction::Backspace,
        b'\t' => return KeyAction::Tab,
        0x1B => return KeyAction::Escape,
        b if (0x20..=0x7E).contains(&b) => return KeyAction::Char(b),
        _ => {}
    }

    // USB HID fallback for symbol keys (`xhci.rs` sets hid_usage cleanly for Boot Keyboard)
    let shift = (ev.modifiers & 0x22) != 0;
    let ch = match ev.hid_usage {
        0x2D => if shift { b'_' } else { b'-' },
        0x2E => if shift { b'+' } else { b'=' },
        0x2F => if shift { b'{' } else { b'[' },
        0x30 => if shift { b'}' } else { b']' },
        0x31 => if shift { b'|' } else { b'\\' },
        0x33 => if shift { b':' } else { b';' },
        0x34 => if shift { b'"' } else { b'\'' },
        0x35 => if shift { b'~' } else { b'`' },
        0x36 => if shift { b'<' } else { b',' },
        0x37 => if shift { b'>' } else { b'.' },
        0x38 => if shift { b'?' } else { b'/' },
        0x28 => return KeyAction::Enter,
        0x29 => return KeyAction::Escape,
        0x2A => return KeyAction::Backspace,
        0x2B => return KeyAction::Tab,
        _ => 0,
    };
    if ch != 0 {
        KeyAction::Char(ch)
    } else {
        KeyAction::None
    }
}

pub struct GuiVfsClient {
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

impl GuiVfsClient {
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

    pub fn gc(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        self.dispatch_with_buf(VfsOpKind::Gc, URI_ABANTO_ROOT, b"", 0, out, true)
    }

    pub fn list_snaps(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        self.dispatch_with_buf(VfsOpKind::ListSnaps, URI_ABANTO_ROOT, b"", 0, out, true)
    }
}
