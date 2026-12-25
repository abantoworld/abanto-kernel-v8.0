//! Client-Side GDI v1.0 Abstraction API (`#![no_std]`, zero heap, zero direct BAR/MMIO/FB access)

pub mod gdi_client;

pub use gdi_client::GdiClient;
