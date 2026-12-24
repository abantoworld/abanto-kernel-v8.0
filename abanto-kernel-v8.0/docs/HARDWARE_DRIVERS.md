# Hardware Drivers & Scanout Engine (`abanto-kernel.akb`)

## 1. ACPI & PCIe Enumeration (`hw/acpi.rs`, `hw/pcie.rs`)
- Validates RSDP v1 (20-byte checksum) and RSDP v2 (36-byte extended checksum).
- Walks `XSDT`/`RSDT` to locate `MCFG` and extracts ECAM MMIO base addresses.
- Enumerates PCIe devices (`bus 0..255` via ECAM or legacy PCI `0xCF8`/`0xCFC` fallback), decodes 32-bit and 64-bit BAR0/BAR2 addresses, and enables Bus Mastering + Memory Space access.

## 2. NVMe Storage Driver (`hw/nvme.rs`)
- Maps NVMe BAR0 registers via HHDM (`CAP`, `VS`, `CC`, `CSTS`, `AQA`, `ASQ`, `ACQ`).
- Resets controller (`CC.EN = 0 -> 1`), sets up 4K-aligned Admin SQ/CQ and I/O SQ/CQ.
- Issues `Identify Controller` (`CNS=1`) and `Identify Namespace` (`CNS=0, NSID=1`) to detect LBA format (`4Kn` 4096B vs 512B) and namespace sector count.
- Executes synchronous DMA block reads (`Opcode 0x02`) and writes (`Opcode 0x01`) for AFS v30.

## 3. Input Subsystem: xHCI USB 3.0 + PS/2 + COM1 (`hw/xhci.rs`)
- Scans PCIe class `0x0C:0x03:0x30` (xHCI), performs BIOS-to-OS handoff via `USBLEGSUP`, halts and resets controller, configures DCBAA, Command Ring, Event Ring (ERST), and probes Root Hub ports.
- Enumerates USB Boot HID Keyboards and Mice (`Enable Slot`, `Address Device`, `GET_DESCRIPTOR`, `Configure Endpoint`) and arms Interrupt IN TRBs.
- **Fallback Pollers**: Also drains PS/2 i8042 (`0x64`/`0x60` Set-1 scancodes) and COM1 UART RX (`0x3F8`), pushing unified `AsutraInputEvent` packets into `AsutraInputRing` so `-machine pc -serial stdio` and `-vga std` work seamlessly.

## 4. Network Controllers (`hw/nic.rs`)
- Detects PCIe class `0x02:0x00` and initializes:
  - **Intel `e1000` / `e1000e`** (`0x8086`): TDBA/RDBA descriptor rings, MAC extraction from EEPROM/RAL0, link bringup.
  - **Realtek `RTL8169` / `8168`** (`0x10EC`): MMIO reset, TxConfig/RxConfig, Tx/Rx descriptor rings.
  - **VirtIO-Net** (`0x1AF4`): Virtqueue TX/RX ring initialization and `DRIVER_OK` handshake.
- Transfers packets directly from/to `AsutraNetRing` (`kick_and_poll_nic`), with AP #1 offloading low-latency RX/TX polling when SMP >= 2 cores.

## 5. ASUTRA Tile-Based Scanout Rasterizer (`hw/gpu.rs`)
- Consumes `AsutraCommandRing` packets into a RAM backbuffer with `64x64` tile dirty tracking (`dirty_tiles: [u64; 36]`).
- Decodes `ASBC` shader bytecode (`EMIT_QUAD`, `SAMPLE_GRADIENT`, `ROUNDED_SDF_CLIP`, `GLASS_ALPHA`, `BORDER_HAIRLINE`), renders alpha-blended rounded SDF panels, 8x8 scaled bitmap text (`DrawText`), and pointer sprites, then flushes dirty tiles using aligned 64-bit stores to UEFI GOP or VBE LFB BARs.
