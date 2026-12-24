# ABANTO-KERNEL v8.0 — Formally Verified & Autonomous Hybrid OS

A bare-metal `x86_64` operating system and micro-kernel workspace written in **100% `#![no_std]` Rust** with strict binary & architectural separation between the Ring-0 hardware kernel (`abanto-kernel.akb`), the independent Ring-3 OS (`abanto-os.aos`), and the independent GPU-native UI engine (`asutra-gui.aui`).

## Workspace Modules

| Crate | Output Binary | Privilege & Tiers | Purpose |
| :--- | :--- | :--- | :--- |
| `crates/abanto-abi` | `rlib` (`#![no_std]`) | Shared Contract | 32-byte `AKB8`/`AOS8`/`AUI8`/`ADM8`/`AEP8`, `VfsOpRequest`, `BlockIoOps`, `DriverContext`, syscalls (`1..=16, 60`) |
| `crates/abanto-kernel` | `build/abanto-kernel.akb` (`AKB8`) | Ring-0 · Tier 0, 1, 2, 4 | SMP wakeup, paging, Kani proofs, NVMe GPT `ABANTO-AFS24` scan, `abanto_bin`, `ADM8`/`AEP8` CR3 isolation & `VfsDispatch` |
| `crates/abanto-os` | `build/abanto-os.aos` (`AOS8`) | Ring-3 · Tier 3, 5 | Thin `FsClient` VFS proxy (`abanto://`, `usb0://`), `0xAB80` Mesh, `apm` live hot-swap & CLI (`ls/mkdir/write/cat/rm/snap/db`) |
| `crates/asutra-gui` | `build/asutra-gui.aui` (`AUI8`) | Ring-3 · Tier 6 | Lock-free `ASBC` glass UI, Abanto Package & Module Manager (`apm`), `> RUN APP`, live `.aep` app compositor |
| `crates/abantofs-v24` | `build/abantofs.adm`, `abantofs_v25.adm` (`ADM8`) | Ring-3 · Hot-Swap FS Driver | Full 10-subsystem AFS-ULTIMA (`0xAF240001`, horizon 2426, ChaCha20-Poly1305 AEAD, SHA3-256 Merkle, `DME2` DB, RS(512,480)) |
| `crates/sample-audio-driver` | `build/audio.adm`, `audio_v2.adm` (`ADM8`) | Ring-3 · Hot-Plug Driver | Example `#![no_std]` PCIe/DMA audio driver exporting `module_init` & `module_unload` |
| `crates/sample-videoplayer-app` | `build/videoplayer.aep` (`AEP8`) | Ring-3 · Zero-HW App | Sandboxed video player app (`Heap + AFS + AsutraCommandRing` only; ZERO MMIO/DMA/IRQ) |
| `crates/sample-firefox-app` | `build/firefox.aep` (`AEP8`) | Ring-3 · Zero-HW App | Sandboxed browser shell (`Heap + AFS + AsutraCommandRing` only; ZERO MMIO/DMA/IRQ) |
| `crates/abanto-bios-boot` | `abanto-bios-boot.elf` | BIOS Stage-1/Stage-2 | Self-contained Legacy BIOS MBR + VBE LFB + E820 + ACPI SMP + `AKB8`/`ADM8`/`AEP8` loader |
| `crates/abanto-uefi-boot` | `build/BOOTX64.EFI` | UEFI Application | Native `#![no_std]` PE32+ UEFI loader verifying `AKB8` and loading `AOS8`/`AUI8`/`ADM8`/`AEP8` from FAT32 ESP |
| `xtask` | Host CLI tool | Build System | `cargo xtask build --release` packing `AKB8`/`AOS8`/`AUI8`/`ADM8`/`AEP8` and building 192 MiB Dual-GPT `build/abanto.img` |

## Quick Start

```bash
# 1. Build all binaries, hot-swap abantofs.adm/abantofs_v25.adm, and 192 MiB Dual-GPT build/abanto.img
cargo xtask build --release

# 2. Boot directly in QEMU (Legacy BIOS + -vga std + SMP 4 + COM1 stdio)
qemu-system-x86_64 -machine pc -cpu Skylake-Server,+pku -vga std -m 256M -smp 4 -drive format=raw,file=build/abanto.img -boot c -serial stdio -no-reboot

# 3. Strict AFS-Only formatting & official URI commands inside ABANTO OS
afs format nvme0
install nvme0
apm install abanto://samples/audio.adm
apm update abantofs usb0://abantofs_v25.adm
apm run abanto://apps/firefox.aep
apm list

# 4. Incremental single-module rebuilds without touching the kernel or OS
cargo xtask build --release --only-os
cargo xtask build --release --only-gui
cargo xtask build --release --only-kernel

# 5. Run Kani formal verification proofs
cargo xtask kani
```

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Tier 0–6 stack, strict Ring-0 / Ring-3 isolation, and hybrid boot architecture.
- [`docs/ABI_SPEC.md`](docs/ABI_SPEC.md) — Syscall ABI, `CapabilityToken` sealing, `BootHandoffBlock`, and lock-free shared rings.
- [`docs/HARDWARE_DRIVERS.md`](docs/HARDWARE_DRIVERS.md) — ACPI/PCIe, NVMe 4Kn I/O, xHCI USB 3.0 HID + PS/2/COM1, e1000e/RTL8169/VirtIO-Net, and ASUTRA-GPU rasterizer.
- [`docs/BUILD_AND_BOOT.md`](docs/BUILD_AND_BOOT.md) — `cargo xtask` workflow, QEMU execution, real hardware USB flashing, and Limine UEFI usage.
# abanto-kernel
# abanto-kernel
# abanto-kernel
