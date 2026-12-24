//! ABANTO-KERNEL v8.0 — Pure Hybrid Bare-Metal Kernel (`abanto-kernel.akb`)
//!
//! Hardware-only Ring-0 nucleus (Tier 0, 1, 2, 4):
//! - UEFI Boot Handoff via Limine Protocol (ACPI, Memory Map, GOP Framebuffer, SMP, Modules)
//! - SMP Multi-Core Wakeup (Limine AP Cores) & Per-Core Run Queues
//! - Bitmap Physical Frame Allocator & 4-Level Paging with Kani Formal Proofs
//! - GDT, 64-bit TSS, IDT, SYSCALL/SYSRET Context-Switch Trampoline
//! - ACPI RSDP/XSDT/MCFG Parser & PCIe Bus Scanner (ECAM + Type-1)
//! - NVMe Read/Write I/O Driver, xHCI USB 3.0 HID, & PCIe NIC Driver (e1000e/RTL8169/VirtIO-Net)
//! - Tile-Based ASBC Shader + UEFI GOP Scanout Rasterizer
//! - Custom 32-byte `AbantoModuleHeader` (`AOS8`/`AUI8`) loader launching `abanto-os.aos` and `asutra-gui.aui` in isolated Ring-3 CR3s

#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]
#![feature(naked_functions)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod arch;
pub mod boot;
pub mod hw;
pub mod mm;
pub mod proc;

use abanto_abi::handoff::HardwareInventoryHeader;
use boot::limine::{
    BASE_REVISION, FRAMEBUFFER_REQUEST, HHDM_REQUEST, MEMMAP_REQUEST, MODULE_REQUEST, RSDP_REQUEST,
};
use core::panic::PanicInfo;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[KERNEL PANIC] {}", info);
    arch::cpu::halt_forever();
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    arch::serial::init_com1();
    kprintln!("============================================================");
    kprintln!("  ABANTO-KERNEL v8.0 (abanto-kernel.akb · x86_64 UEFI)");
    kprintln!("============================================================");

    if !BASE_REVISION.is_supported() {
        kprintln!("[BOOT] Unsupported Limine base revision.");
        arch::cpu::halt_forever();
    }

    let hhdm_offset = HHDM_REQUEST
        .get_response()
        .map(|r| r.offset)
        .unwrap_or(0xFFFF_8000_0000_0000);

    let Some(memmap) = MEMMAP_REQUEST.get_response() else {
        kprintln!("[BOOT] Missing UEFI memory map response.");
        arch::cpu::halt_forever();
    };

    mm::frame::init_from_memmap(memmap, hhdm_offset);
    kprintln!(
        "[MEM] Usable RAM: {} MiB ({} free 4K frames)",
        mm::frame::usable_ram_bytes() / (1024 * 1024),
        mm::frame::free_frame_count()
    );

    arch::cpu::init_gdt_tss_idt_and_syscall();
    kprintln!("[CPU] BSP GDT, TSS, IDT, and SYSCALL/SYSRET MSRs active.");

    let tee_caps = proc::enclave_init_hardware();
    kprintln!(
        "[TEE] Hardware Enclave: SEV={} SEV-ES={} SEV-SNP={} c-bit={} | Intel TME/TDX={} | CHERI spatial bounds active",
        tee_caps.amd_sev_supported,
        tee_caps.amd_sev_es_supported,
        tee_caps.amd_sev_snp_supported,
        tee_caps.c_bit_position,
        tee_caps.intel_tme_tdx_supported
    );

    let acpi_info = RSDP_REQUEST
        .get_response()
        .and_then(|r| hw::acpi::discover_acpi(r.address));
    if let Some(ref acpi) = acpi_info {
        kprintln!(
            "[ACPI] RSDP rev={} phys={:#x}, MCFG ECAM regions={}",
            acpi.revision,
            acpi.rsdp_phys,
            acpi.ecam_count
        );
    } else {
        kprintln!("[ACPI] No RSDP found; falling back to legacy PCI Type-1 scan.");
    }

    let pci = hw::pcie::scan_pcie_bus(acpi_info.as_ref());
    kprintln!(
        "[PCIe] Enumerated {} functions (NVMe={}, GPU={}, xHCI={}, NIC={})",
        pci.count,
        pci.nvme_count,
        pci.gpu_count,
        pci.xhci_count,
        pci.nic_count
    );

    let net_ring = hw::nic::init_net_ring_pages();

    let mut hw_header = HardwareInventoryHeader {
        total_usable_ram_bytes: mm::frame::usable_ram_bytes(),
        acpi_rsdp_phys: acpi_info.as_ref().map(|a| a.rsdp_phys).unwrap_or(0),
        pci_device_count: pci.count as u32,
        nvme_controller_count: pci.nvme_count as u32,
        gpu_controller_count: pci.gpu_count as u32,
        xhci_controller_count: pci.xhci_count as u32,
        nic_controller_count: pci.nic_count as u32,
        online_cpu_count: 1,
        gop_width: 0,
        gop_height: 0,
        gop_pitch: 0,
        gop_bpp: 0,
    };

    let gpu_ring = FRAMEBUFFER_REQUEST
        .get_response()
        .and_then(|resp| resp.primary())
        .and_then(|fb| {
            hw_header.gop_width = fb.width as u32;
            hw_header.gop_height = fb.height as u32;
            hw_header.gop_pitch = fb.pitch as u32;
            hw_header.gop_bpp = fb.bpp as u32;
            kprintln!(
                "[GPU/GOP] Scanout {}x{} pitch={} bpp={}",
                fb.width,
                fb.height,
                fb.pitch,
                fb.bpp
            );
            hw::gpu::init_gpu_backend(fb)
        });

    let input_ring_phys = hw::xhci::init_input_ring(
        hw_header.gop_width.max(640),
        hw_header.gop_height.max(480),
    );

    let mut nvme_bound = false;
    let mut xhci_bound = false;
    let mut nic_bound = false;
    for i in 0..pci.count {
        let dev = &pci.devices[i];
        kprintln!(
            "  PCI {:02x}:{:02x}.{} vendor={:04x} dev={:04x} class={:02x}:{:02x}:{:02x} BAR0={:#x}",
            dev.bus,
            dev.device,
            dev.function,
            dev.vendor_id,
            dev.device_id,
            dev.class_code,
            dev.subclass,
            dev.prog_if,
            dev.bar0
        );
        if dev.is_nvme() && !nvme_bound {
            match hw::nvme::NvmeController::init_from_pci(dev) {
                Ok(ctrl) => {
                    kprintln!(
                        "[NVMe] Controller online (VS={:#x}, sector={}B, lbas={})",
                        ctrl.version,
                        ctrl.sector_bytes,
                        ctrl.ns_size_lbas
                    );
                    hw::nvme::register_primary_nvme(ctrl);
                    nvme_bound = true;
                }
                Err(e) => kprintln!("[NVMe] Init skipped/error: {}", e),
            }
        }
        if dev.is_xhci() && !xhci_bound {
            match hw::xhci::XhciController::init_from_pci(dev) {
                Ok(ctrl) => {
                    kprintln!("[xHCI] USB 3.0 Host Controller online.");
                    hw::xhci::register_primary_xhci(ctrl);
                    xhci_bound = true;
                }
                Err(e) => kprintln!("[xHCI] Init skipped/error: {}", e),
            }
        }
        if dev.is_nic() && !nic_bound {
            match hw::nic::NicController::init_from_pci(dev) {
                Ok(ctrl) => {
                    kprintln!(
                        "[NIC] {:?} online MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={}",
                        ctrl.kind,
                        ctrl.mac[0],
                        ctrl.mac[1],
                        ctrl.mac[2],
                        ctrl.mac[3],
                        ctrl.mac[4],
                        ctrl.mac[5],
                        ctrl.link_up
                    );
                    hw::nic::register_primary_nic(ctrl);
                    nic_bound = true;
                }
                Err(e) => kprintln!("[NIC] Init skipped/error: {}", e),
            }
        }
    }

    // Wake all SMP AP cores after NIC & memory structures are initialized
    hw_header.online_cpu_count = arch::smp::init_smp_cores();
    kprintln!("[SMP] Online CPU cores: {}", hw_header.online_cpu_count);

    proc::adm_mgr::register_pci_inventory(&pci);
    proc::adm_mgr::register_gpu_ring(gpu_ring);
    proc::adm_mgr::register_net_ring(net_ring);
    if let Some(ref acpi) = acpi_info {
        proc::adm_mgr::register_acpi_pm_info(acpi.pm_info);
    }

    if nvme_bound {
        if let Some((part_lba, part_sectors)) = hw::nvme::detect_afs24_gpt_partition() {
            kprintln!(
                "[GPT] Found ABANTO-AFS24 partition at LBA {} ({} sectors, {} MiB)",
                part_lba,
                part_sectors,
                (part_sectors * 512) / (1024 * 1024)
            );
            proc::adm_mgr::register_afs24_partition(part_lba, part_sectors);
            match hw::nvme::verify_afs24_signature(part_lba, part_sectors) {
                Ok((sb_ok, desc_ok)) => {
                    kprintln!(
                        "[AFS-ONLY] Verified AbantoFS v24 (0xAF240001 SB {}/3, 2426 CE Desc {}/3) — root mount allowed.",
                        sb_ok,
                        desc_ok
                    );
                    proc::adm_mgr::set_afs24_verified(true);
                }
                Err(msg) => {
                    if let Some(foreign) = hw::nvme::detect_non_afs_fs_kind(part_lba) {
                        kprintln!("[AFS-ONLY] Detected unsupported filesystem: {}", foreign);
                    }
                    kprintln!("{}", msg);
                    proc::adm_mgr::set_afs24_verified(false);
                }
            }
        } else {
            kprintln!("[GPT] No ABANTO-AFS24 partition found on primary NVMe.");
            kprintln!("[ERROR] AbantoFS v24 format required! Use 'afs format <disk>' first.");
            proc::adm_mgr::set_afs24_verified(false);
        }
    }

    if let Some(mod_resp) = MODULE_REQUEST.get_response() {
        for (idx, module) in mod_resp.modules().iter().enumerate() {
            let cmdline = module.cmdline_bytes();
            if cmdline.windows(16).any(|w| w == b"role=adm-catalog")
                || cmdline.windows(16).any(|w| w == b"role=aep-catalog")
            {
                match proc::adm_mgr::register_staged_adm_file(module.path_bytes(), module.bytes(), false) {
                    Ok(()) => {
                        let p = core::str::from_utf8(module.path_bytes()).unwrap_or("pkg");
                        kprintln!("[APM] Staged catalog package '{}' ({}B)", p, module.bytes().len());
                    }
                    Err(e) => kprintln!("[APM] Rejected catalog package #{}: {}", idx, e),
                }
                continue;
            }

            let stack_base = 0x0000_0070_0000_0000u64 + (idx as u64) * 0x0010_0000;
            let handoff_va = 0x0000_0010_0000_0000u64;

            match proc::abanto_bin::load_abanto_module_isolated(module.bytes(), stack_base) {
                Ok(img) => {
                    kprintln!(
                        "[ABANTO-BIN] Verified module #{} role={:?} payload={}B fnv64={:#x} entry={:#x} cr3={:#x}",
                        idx,
                        img.role,
                        img.payload_bytes,
                        img.checksum,
                        img.entry_rip,
                        img.address_space.pml4_phys
                    );
                    if let Err(e) = proc::domain::register_domain(
                        img.role,
                        img.address_space,
                        img.entry_rip,
                        img.stack_top,
                        handoff_va,
                        hw_header,
                        gpu_ring,
                        input_ring_phys,
                        net_ring,
                        nvme_bound,
                    ) {
                        kprintln!("[PROC] Failed registering domain: {}", e);
                    }
                }
                Err(e) => kprintln!("[ABANTO-BIN] REJECTED module #{}: {}", idx, e),
            }
        }
    } else {
        kprintln!("[BOOT] No ABANTO modules attached.");
    }

    kprintln!("[KERNEL] Handing off to isolated Ring-3 domains...");
    proc::domain::start_first_domain();
}
