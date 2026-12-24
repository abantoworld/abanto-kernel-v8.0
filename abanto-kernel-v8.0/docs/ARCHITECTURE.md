# ABANTO-KERNEL v8.0 Architecture Specification (Tier 0 -> Tier 6)

## 1. Strict Separation Principle

ABANTO-KERNEL v8.0 enforces an absolute compile-time and runtime boundary between the **Ring-0 hardware nucleus (`abanto-kernel.akb`)** and the **Ring-3 operating system & spatial UI (`abanto-os.aos`, `asutra-gui.aui`)**:

- `abanto-os` and `asutra-gui` have **zero Cargo dependency** on `abanto-kernel`.
- All cross-domain data structures, syscall numbers, and lock-free DMA/scanout rings are defined solely in `crates/abanto-abi` (`#![no_std]`).
- You can recompile and replace `abanto-os.aos` or `asutra-gui.aui` using `--only-os` / `--only-gui` without recompiling `abanto-kernel.akb`, and vice versa.

## 2. Tiered Architecture Mapping

### Tier 0 — Bare-Metal Hardware & P2P Interconnect (`abanto-kernel.akb`)
- **ACPI & PCIe Discovery**: Parses RSDP v1/v2, RSDT/XSDT, and MCFG ECAM regions with PCI Type-1 (`0xCF8`/`0xCFC`) fallback.
- **NVMe 1.4+ Storage**: Admin SQ/CQ + I/O SQ/CQ for 4Kn (`4096 B`) and `512 B` sector DMA reads & writes.
- **xHCI USB 3.0 HID + Legacy Input**: BIOS `USBLEGSUP` handoff, DCBAA, Command/Event rings, Boot HID keyboard/mouse decoding, plus PS/2 i8042 and COM1 RX fallback feeding `AsutraInputRing`.
- **PCIe Networking**: Intel `e1000`/`e1000e`, Realtek `RTL8169`/`8168`, and `VirtIO-Net` mapped to `AsutraNetRing`.

### Tier 1 — Formally Verified Nano-Nucleus (`abanto-kernel.akb`)
- **Physical Frame Allocator**: Lock-protected bitmap allocator initialized from UEFI/E820 memory maps (`#[cfg(kani)]` conservation and 4K alignment proofs).
- **4-Level Paging (`PML4 -> PDPT -> PD -> PT`)**: Per-domain CR3 isolation where user PML4 entries `0..256` are cleared per domain (`#[cfg(kani)]` bounds and isolation proofs).
- **SMP Multi-Core**: Limine SMP & ACPI MADT INIT-SIPI-SIPI bringup for up to 64 cores with per-core `GDT`, `TSS`, `RSP0`, `PerCoreRunQueue`, and AP #1 offloaded NIC DMA pumping.

### Tier 2 — Unified Zero-Copy Memory & Compute Engine (`abanto-kernel.akb`)
- Shared cache-line-aligned SPSC ring buffers mapped directly into Ring-3 domain address spaces without copying packet payloads or framebuffers through syscalls.

### Tier 3 — Autonomous AMIS, Hot-Swap AbantoFS v24 & Distributed Kernel Mesh (`abanto-os.aos` + `abantofs.adm`)
- **Hot-Swappable AbantoFS v24 (`abantofs.adm`)**: Full 10-subsystem AFS-ULTIMA (`0xAF240001` / `0xCE240000`, horizon `2426`, ChaCha20-Poly1305 AEAD, SHA3-256 Merkle root, `DME2` multi-model database, `RS(512,480)` self-healing) runs exclusively as a standalone Ring-3 `.adm` module (`module_id = 200`). `abanto-os.aos` accesses it through a thin `FsClient` proxy over `SyscallNumber::VfsDispatch (16)`.
- **Distributed Kernel Mesh**: Transmits and receives `EtherType 0xAB80` Ethernet II mesh discovery frames via `AsutraNetRing`.

### Tier 4 — Zero-Bypass Data Plane & Dual `.adm`/`.aep` Sandboxes (`abanto-kernel.akb`)
- Unforgeable `CapabilityToken` handles sealed with a kernel secret (`mint_seal`) verified on every `SYSCALL`.
- `abanto_bin` custom loader enforcing `AKB8`/`AOS8`/`AUI8` 32-byte `AbantoModuleHeader` magic, version (`0x0800`), 64-bit FNV-1a checksum verification, and strict `NX` Ring-3 stack isolation (foreign ELF/PE binaries are immediately rejected).
- `adm_mgr` 64-slot Unified Package Registry isolating hardware `.adm` drivers (`ADM8`, granted MMIO BAR0/DMA/IRQ/Console — and attenuated `NvmeNamespace` strictly for `ADM_ID_ABANTOFS`) and user `.aep` apps (`AEP8`, granted **ZERO** hardware access — ONLY isolated heap RAM, `AfsUserFile`, `ConsolePort`, and `AsutraCommandRing`) inside separate Ring-3 CR3 address spaces.

### Tier 5 — Independent CLI & Time-Travel Debugger (`abanto-os.aos`)
- Interactive shell over `AsutraInputRing` + `ConsoleWrite` enforcing strict AFS-only checks (`afs format <disk>`, `afs verify <disk>`, `install <disk>`) and official `abanto://` & `usb0://` URIs (`ls`, `mkdir`, `write`, `cat`, `rm`, `snapshot`/`snap`, `history`, `rollback <epoch|name>`, `scrub`, `gc`, `db put`, `db query`), `status`, `mesh`, and `apm` (`install abanto://samples/audio.adm`, `update abantofs usb0://abantofs_v25.adm`, `run abanto://apps/firefox.aep`, `remove`, `list`).

### Tier 6 — GPU-Native Spatial Rendering & Package Manager (`asutra-gui.aui` + `abanto-kernel.akb` Scanout)
- `asutra-gui.aui` renders the interactive **ABANTO PACKAGE & MODULE MANAGER (`apm`)** window using `ASBC` shader panels, live URI file browser (`abanto://samples`, `abanto://system/drivers`, `abanto://apps`), clickable `+ INSTALL`, `> RUN APP`, `^ UPDATE`, and `- REMOVE` controls, live `.aep` app windows, and automatic sync with CLI changes.
- `abanto-kernel.akb` decodes `ASBC` bytecode, evaluates rounded SDF corners + frosted-glass alpha blending in a cache-warm RAM backbuffer, and flushes dirty `64x64` tiles via 64-bit writes to GOP / VBE linear framebuffers.

## 3. Dual Legacy BIOS + UEFI Hybrid Boot Flow

`build/abanto.img` carries both boot paths and persistent storage on a single **192 MiB Dual-GPT + Protective MBR** disk:
1. **GPT Partition 1 (`ABANTO-ESP`, FAT32, LBA `2048..=133119`, 64 MiB)**:
   - Holds `/EFI/BOOT/BOOTX64.EFI`, `/boot/abanto-kernel.akb`, `/boot/abanto-os.aos`, `/boot/asutra-gui.aui`, `/samples/abantofs.adm`, and `/updates/abantofs_v25.adm` (staged to the kernel with official `abanto://...` URIs).
2. **GPT Partition 2 (`ABANTO-AFS24`, AbantoFS v24, LBA `133120..=393182`, ~127 MiB)**:
   - Strictly verified triple-mirrored `0xAF240001` superblock (`[0, 16384, 32766]`), triple-mirrored `2426 CE` `UltimaDescriptor` (`[32000, 32001, 32767]`), `DME2` database (`24576`), and `CowVfs` (`32768+`) exposed as `abanto://` (`abanto://samples/*`, `abanto://system/drivers/abantofs.adm`, `abanto://apps/`, `abanto://updates/abantofs_v25.adm`) sealed with ChaCha20-Poly1305 AEAD.
3. **Legacy BIOS (`qemu-system-x86_64 -machine pc -vga std`)**:
   - LBA 0 Stage-1 MBR loads Stage-2 (`abanto-bios-boot`) from LBA 35, configures a 32-bpp VBE LFB, loads `.akb`/`.aos`/`.aui`/`.adm`/`.aep` via `AbantoBootManifest` (LBA 34), enters 64-bit Long Mode with HHDM, wakes AP cores via ACPI MADT INIT-SIPI-SIPI, populates `.limine_requests`, and jumps to `_start`.
4. **Real x86_64 UEFI**:
   - Firmware reads GPT Partition 1 (`ABANTO-ESP`) and runs `/EFI/BOOT/BOOTX64.EFI`, transferring control identically.
