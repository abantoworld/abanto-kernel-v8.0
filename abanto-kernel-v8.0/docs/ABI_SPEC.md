# ABANTO-ABI v8.2 Contract Specification

All structures are defined in `crates/abanto-abi/src/` using `#![no_std]` and `#[repr(C)]` for deterministic binary compatibility across independently compiled custom-format modules (`AKB8`, `AOS8`, `AUI8`).

## 1. Boot Handoff (`BootHandoffBlock`)

Passed in `RDI` at Ring-3 `_start(handoff_ptr: *const BootHandoffBlock)`:
- `abi_magic`: `0x4142_414E_544F_0800`
- `abi_major` / `abi_minor`: `8` / `2`
- `role`: `ProcessRole` (`AbantoOs = 1`, `AsutraGui = 2`, `UserService = 3`)
- `hardware`: `HardwareInventoryHeader` (RAM bytes, ACPI RSDP physical address, PCI/NVMe/GPU/xHCI/NIC counts, online CPU count, GOP/VBE scanout dimensions)
- `capabilities`: up to 16 sealed `CapabilityToken` entries.

## 2. Capability Tokens (`CapabilityToken`)

Each `CapabilityToken` binds:
- `handle: u64`: domain-unique handle
- `kind: CapabilityKind`: `MemoryRegion`, `GpuCommandRing`, `NvmeNamespace`, `ConsolePort`, `IpcEndpoint`, `InputEventRing`, `NetDeviceRing`, `AfsUserFile`, `FsVfsEndpoint` (`13`), etc.
- `rights: CapabilityRights`: bitmask (`READ`, `WRITE`, `GPU_RING_SUBMIT`, `NVME_BLOCK_IO`, `CONSOLE_IO`, `IPC_SEND`, `IPC_RECV`, `TIME_TRAVEL_SNAP`, `INPUT_READ`, `NET_IO`, `MESH_ROUTE`, `AFS_USER_FILE_IO`, `FS_VFS_OP` (`1 << 16`))
- `base_vaddr` / `byte_len`: virtual mapping in the domain's isolated CR3
- `kernel_seal: u64`: cryptographic/keyed kernel seal validated on every syscall.

## 3. x86_64 Syscall ABI

Uses native `SYSCALL` / `SYSRETQ` (`RAX` = syscall number, `RDI`, `RSI`, `RDX`, `R10` = arguments, `RAX` = return value or negative `SyscallError`):

| ID | `SyscallNumber` | Arguments | Capability Required |
| :--- | :--- | :--- | :--- |
| 1 | `ConsoleWrite` | `(cap, buf_va, len)` | `ConsolePort` + `CONSOLE_IO` |
| 2 | `Yield` | `()` | Cooperative Ring-3 CR3 switch |
| 3 | `GpuSubmit` | `(cap)` | `GpuCommandRing` + `GPU_RING_SUBMIT` |
| 4 | `NvmeReadBlocks` | `(cap, lba, dst_va, sectors)` | `NvmeNamespace` + `NVME_BLOCK_IO \| READ` |
| 5 | `IpcSend` | `(cap, src_va, len)` | `IpcEndpoint` + `IPC_SEND` |
| 6 | `IpcRecv` | `(cap, dst_va, max_len)` | `IpcEndpoint` + `IPC_RECV` |
| 7 | `QueryClock` | `()` | Returns kernel tick counter |
| 8 | `NvmeWriteBlocks` | `(cap, lba, src_va, sectors)` | `NvmeNamespace` + `NVME_BLOCK_IO \| WRITE` |
| 9 | `InputPoll` | `(cap)` | `InputEventRing` + `INPUT_READ` |
| 10 | `NetKick` | `(cap)` | `NetDeviceRing` + `NET_IO` |
| 11 | `ModuleInstall` | `(cap, req_va, len)` | `ModuleManager` + `MODULE_ADMIN` |
| 12 | `ModuleUpdate` | `(cap, req_va, len)` | `ModuleManager` + `MODULE_ADMIN` |
| 13 | `ModuleRemove` | `(cap, req_va, len)` | `ModuleManager` + `MODULE_ADMIN` |
| 14 | `ModuleList` | `(cap, out_va, len, flags)` | `ModuleManager` + `READ` (`0`=active, `1`=catalog) |
| 15 | `PackageRun` | `(cap, req_va, len)` | `ModuleManager` + `MODULE_ADMIN` (launches `.aep` app window) |
| 16 | `VfsDispatch` | `(cap, req_va)` | `FsVfsEndpoint` + `FS_VFS_OP` (routes to active `abantofs.adm` CR3) |
| 60 | `ExitDomain` | `(exit_code)` | Terminates domain (and driver/app `ret` trampoline) |

## 4. Zero-Copy Shared Ring Buffers

1. **`AsutraCommandRing`** (4K aligned, 256 x 128B `AsutraGpuCommand` slots):
   - Opcodes: `ClearScanout`, `DrawSpatialPanel`, `DrawComputeQuad`, `UploadShaderProgram`, `DrawCursor`, `PresentFlip`, `FenceSignal`, `DrawText`.
2. **`AsutraInputRing`** (4K aligned, 64 x 24B `AsutraInputEvent` slots + atomic `cursor_x`, `cursor_y`, `buttons`).
3. **`AsutraNetRing`** (4K aligned, 16 TX + 16 RX 2048B DMA frame slots, `ABANTO_MESH_ETHERTYPE = 0xAB80`).

## 5. Custom 32-Byte Binary Format (`AbantoModuleHeader`)

Standard ELF headers are stripped during `cargo xtask build`. Every loadable module begins with a `#[repr(C, packed)]` 32-byte `AbantoModuleHeader` verified by both bootloaders and `abanto-kernel`'s `abanto_bin` loader:

| Offset | Field | Type | Value / Semantics |
| :--- | :--- | :--- | :--- |
| `0x00` | `magic` | `[u8; 4]` | `b"AKB8"` (`abanto-kernel.akb`), `b"AOS8"` (`abanto-os.aos`), `b"AUI8"` (`asutra-gui.aui`) |
| `0x04` | `version` | `u16` | `0x0800` (v8.0) |
| `0x06` | `module_type` | `u16` | `1` = Kernel, `2` = OS, `3` = GUI |
| `0x08` | `entry_offset` | `u64` | Offset from canonical virtual base (`0xffffffff80000000`, `0x400000`, `0x800000`) |
| `0x10` | `payload_size` | `u64` | Flat machine code + rodata + data + zero-initialized `.bss` length |
| `0x18` | `checksum` | `u64` | 64-bit FNV-1a checksum (`0xCBF29CE484222325` basis, `0x0100000001B3` prime) |

## 6. Hot-Plug `.adm` Driver Module Protocol (`ADM8`)

Dynamic drivers (`crates/abanto-abi/src/module_lifecycle.rs`) use a 32-byte `#[repr(C, packed)]` **`AdmModuleHeader`**:

| Offset | Field | Type | Value / Semantics |
| :--- | :--- | :--- | :--- |
| `0x00` | `magic` | `[u8; 4]` | `b"ADM8"` (`[0x41, 0x44, 0x4D, 0x38]`) |
| `0x04` | `version` | `u16` | `0x0800` |
| `0x06` | `module_id` | `u16` | Driver identifier |
| `0x08` | `pci_vendor_id` | `u16` | Target PCIe Vendor ID (`0xFFFF` = platform/virtual) |
| `0x0A` | `pci_device_id` | `u16` | Target PCIe Device ID |
| `0x0C` | `entry_offset` | `u32` | Offset of `module_init(ctx: *mut DriverContext) -> i64` |
| `0x10` | `unload_offset` | `u32` | Offset of `module_unload(ctx: *mut DriverContext) -> i64` |
| `0x14` | `payload_size` | `u32` | Payload byte length mapped at `0x0200_0000` inside isolated Ring-3 CR3 |
| `0x18` | `checksum` | `u64` | 64-bit FNV-1a integrity checksum |

## 7. Sandboxed User Application Protocol (`AEP8` / `.aep`)

User applications (`crates/abanto-abi/src/module_lifecycle.rs`) use a 32-byte `#[repr(C, packed)]` **`AepAppHeader`** (`b"AEP8"`). Unlike `.adm` drivers, `.aep` sandboxes receive **strictly ZERO hardware privileges** (NO MMIO, NO DMA, NO IRQ, NO raw NVMe block I/O) — only isolated heap RAM (`0x0028_0000_0000`), `AfsUserFile`, `ConsolePort`, and `AsutraCommandRing` (`0x0020_0000_0000`):

| Offset | Field | Type | Value / Semantics |
| :--- | :--- | :--- | :--- |
| `0x00` | `magic` | `[u8; 4]` | `b"AEP8"` (`[0x41, 0x45, 0x50, 0x38]`) |
| `0x04` | `version` | `u16` | `0x0800` |
| `0x06` | `app_id` | `u16` | Application identifier |
| `0x08` | `app_rev` | `u16` | Application revision |
| `0x0A` | `window_flags` | `u16` | Window compositor flags (`1` = standard spatial glass window) |
| `0x0C` | `entry_offset` | `u32` | Offset of `app_main(ctx: *mut AppContext) -> i64` |
| `0x10` | `exit_offset` | `u32` | Offset of `app_close(ctx: *mut AppContext) -> i64` |
| `0x14` | `payload_size` | `u32` | Payload byte length mapped at `0x0300_0000` inside isolated Zero-HW Ring-3 CR3 |
| `0x18` | `checksum` | `u64` | 64-bit FNV-1a integrity checksum |

## 8. Hot-Swappable Filesystem Driver Contract (`abantofs.adm` / `ADM_ID_ABANTOFS = 200`)

AbantoFS v24 (`AFS-ULTIMA`) is **never hardcoded** inside `abanto-kernel.akb` or `abanto-os.aos`. It compiles as `crates/abantofs-v24` -> `build/abantofs.adm` (`ADM8`, `module_id = 200`, `vid:did = 0xFFFF:0xAF24`) and is isolated in its own Ring-3 CR3 sandbox:
- **Block Bridge (`BlockIoOps`)**: `DriverContext.block_ops` carries GPT Partition 2 geometry (`part_base_lba`, `total_sectors`) and Ring-3 callbacks backed by an attenuated `CapabilityKind::NvmeNamespace` token minted exclusively for `ADM_ID_ABANTOFS`.
- **VFS Dispatch (`VfsOpRequest`)**: `abanto-os.aos` issues `SyscallNumber::VfsDispatch (16)` with `ADM_VFS_REQ_VA` (`0x62_0000_0000`) and 32 KiB data window `ADM_VFS_DATA_VA` (`0x64_0000_0000`), supporting `Mount`, `Unmount`, `Status`, `Ls`, `Mkdir`, `Write`, `Cat`, `Rm`, `Snapshot`, `Rollback`, `Scrub`, `DbPut`, `DbQuery`, `Gc`, `ListSnaps`, `Format`, and `VerifyDisk`.
- **Strict URI & AFS-Only Contract (`AbantoUri`)**: `abanto-abi` enforces ONLY `abanto://` and `usb0://` (rejecting Windows `C:/...` and legacy bare `/path` with `SyscallError::InvalidUriScheme = -10`). Unformatted or foreign (`FAT32`/`NTFS`/`ext4`) disks are rejected with `SyscallError::AfsFormatRequired = -11` (`[ERROR] AbantoFS v24 format required! Use 'afs format <disk>' first.`).
