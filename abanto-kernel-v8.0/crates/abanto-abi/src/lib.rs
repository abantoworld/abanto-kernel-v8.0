//! ABANTO-KERNEL v8.0 Shared ABI Contract (`abanto-abi`)

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod asutra_ring;
pub mod capability;
pub mod gdi;
pub mod handoff;
pub mod input_ring;
pub mod module_format;
pub mod module_lifecycle;
pub mod net_ring;
pub mod net_socket;
pub mod syscall;

/// Magic identifier: "ABNT80\0\0" in little-endian u64.
pub const ABANTO_ABI_MAGIC: u64 = 0x0000_3038_544E_4241;

/// Major ABI contract version. Kernel and OS/GUI validate this on handshake.
pub const ABANTO_ABI_MAJOR: u16 = 8;
pub const ABANTO_ABI_MINOR: u16 = 2;

pub const PAGE_SIZE_4K: usize = 4096;
pub const CACHE_LINE_SIZE: usize = 64;
