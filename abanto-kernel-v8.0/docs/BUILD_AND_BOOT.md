# Building, Testing & Booting ABANTO-KERNEL v8.0

## 1. Prerequisites

- Rust nightly toolchain (`nightly-2025-02-01`) with `rust-src` and `llvm-tools-preview`:
  ```bash
  rustup toolchain install nightly-2025-02-01
  rustup component add --toolchain nightly-2025-02-01 rust-src llvm-tools-preview clippy
  rustup target add --toolchain nightly-2025-02-01 x86_64-unknown-none x86_64-unknown-uefi
  ```
- QEMU (`qemu-system-x86_64`) for emulated x86_64 Legacy BIOS / UEFI testing.
- Optional: `kani-verifier` (`cargo kani`) for formal proofs.

## 2. Building with `cargo xtask`

No external disk utilities (`parted`, `mkfs.fat`, `mtools`, `nasm`) are required — `xtask` builds every Rust binary and synthesizes the entire **192 MiB Dual-GPT** (`ABANTO-ESP` FAT32 + `ABANTO-AFS24` AbantoFS v24) + Protective MBR + Legacy BIOS Stage-1/Stage-2 image in pure Rust:

```bash
cd abanto-kernel-v8.0
cargo xtask build --release
```

Generated artifacts in `build/` and ESP/AFS24:
- `build/abanto-kernel.akb` (Ring-0 Hybrid Kernel — 32-byte `AKB8` header + flat payload + FNV-1a checksum)
- `build/abanto-os.aos` (Ring-3 OS — 32-byte `AOS8` header + flat payload + FNV-1a checksum)
- `build/asutra-gui.aui` (Ring-3 GUI — 32-byte `AUI8` header + flat payload + FNV-1a checksum)
- `build/abantofs.adm` & `build/abantofs_v25.adm` (Hot-swappable AbantoFS v24/v25 drivers packed with `ADM8`, `id=200`, `0xFFFF:0xAF24`)
- `build/ata_ahci.adm` (Independent ATA PIO & SATA AHCI storage driver packed with `ADM8`, `id=210`, staged at `abanto://samples/ata_ahci.adm`)
- `build/audio.adm` & `build/audio_v2.adm` (Sample Ring-3 `.adm` drivers packed with `ADM8`, staged at `abanto://samples/`)
- `build/videoplayer.aep` & `build/firefox.aep` (Sample Zero-HW Ring-3 `.aep` apps packed with `AEP8`, staged at `abanto://samples/`)
- `build/BOOTX64.EFI` (Native UEFI PE32+ Bootloader verifying `AKB8`)
- `build/abanto.img` (192 MiB Dual-GPT Hybrid BIOS + UEFI Raw Disk Image)

### Incremental Updates (Zero Kernel Recompilation)

```bash
cargo xtask build --release --only-os      # Rebuild only abanto-os.aos & update build/abanto.img
cargo xtask build --release --only-gui     # Rebuild only asutra-gui.aui & update build/abanto.img
cargo xtask build --release --only-kernel  # Rebuild only abanto-kernel.akb & update build/abanto.img
```

## 3. Running on QEMU (Legacy BIOS + Standard VGA + SMP 4)

```bash
qemu-system-x86_64 -machine pc -cpu Skylake-Server,+pku -vga std -m 256M -smp 4 -drive format=raw,file=build/abanto.img -boot c -serial stdio -no-reboot
```

Or simply:
```bash
cargo xtask run --release
```

In the serial console (`-serial stdio`), interactive CLI commands are immediately active:
- `help` — list shell, `abanto://` filesystem, `apm` package manager, & time-travel debugger commands
- `ls [abanto://path]` — list files/directories inside mounted `abantofs.adm` volume
- `mkdir abanto://docs` / `write abanto://docs/note.txt hello` / `cat abanto://docs/note.txt` / `rm abanto://docs/note.txt` — encrypted AEAD CoW file operations
- `db put users alice admin` / `db query users` — persistent `DME2` multi-model database operations
- `scrub` / `gc` — self-heal triple mirrors & run CoW garbage collection
- `afs format <disk>` / `afs verify <disk>` / `afs status` — format & strictly verify `0xAF240001` 3x SB + `2426 CE` descriptor (blocks FAT32/NTFS/ext4/unformatted disks)
- `install <disk>` — install OS only after strict AbantoFS v24 check passes
- `apm update abantofs usb0://abantofs_v25.adm` — live hot-swap filesystem engine from external USB (`usb0://`) with zero reboot and zero kernel/OS recompile
- `apm list` / `apm install abanto://samples/audio.adm` / `apm install abanto://samples/videoplayer.aep` / `apm run abanto://apps/firefox.aep` / `apm remove videoplayer` — unified package management (official `abanto://` & `usb0://` URIs only)
- `status` — display SMP, RAM, NVMe, NIC, and mounted `abantofs.adm` epoch/merkle/horizon status
- `snapshot [name]` / `snap` / `history` / `rollback <epoch|name>` — atomic CoW snapshots & deterministic rollback
- `mesh` — inspect discovered `0xAB80` peer nodes

## 4. Flashing to Real Hardware (UEFI & BIOS USB)

Identify your USB drive carefully (`lsblk`), then write `build/abanto.img`:

```bash
sudo dd if=build/abanto.img of=/dev/sdX bs=4M status=progress oflag=sync
```

For Limine-based UEFI ISO/USB builds (requiring `parted`, `mkfs.fat`, `mtools`, `git`), `scripts/build-uefi-image.sh` is also included.
