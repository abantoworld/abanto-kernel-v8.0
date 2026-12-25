#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![allow(dead_code)]

//! ABANTO-KERNEL v8.1 `asutra_gpu.adm` Library Surface
//!
//! Exports clean `#![no_std]`, zero-heap hardware probe, VirtIO-GPU, vendor probes,
//! CPUID-gated AVX2/Scalar blitter, display scanout, and GDI v1.0 execution modules.

pub mod amd;
pub mod device;
pub mod display;
pub mod intel;
pub mod nvidia;
pub mod pcie;
pub mod simd;
pub mod virtio;
