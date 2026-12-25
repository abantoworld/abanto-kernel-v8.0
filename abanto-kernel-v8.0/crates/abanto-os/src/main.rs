//! ABANTO-OS (`abanto-os.aos` — Independent Ring-3 Operating System Binary, Tier 3 & Tier 5)
//!
//! No filesystem format is hardcoded in `abanto-os.aos`: on boot, it hot-loads
//! `abanto://samples/abantofs.adm` (`ADM8`, `module_id = 200`) into an isolated Ring-3 CR3
//! sandbox via `sys_module_install`, then routes all `abanto://` & `usb0://` I/O
//! through `FsClient` (`sys_vfs_dispatch`).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod afs_v30;
mod cli;
mod mesh;
mod services;

use abanto_abi::capability::{CapabilityKind, CapabilityToken};
use abanto_abi::handoff::{BootHandoffBlock, ProcessRole};
use abanto_abi::input_ring::{AsutraInputRing, InputEventKind};
use abanto_abi::module_lifecycle::AdmLifecycleRequest;
use abanto_abi::net_ring::AsutraNetRing;
use abanto_abi::syscall::{sys_console_write, sys_exit, sys_module_install, sys_yield};
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(101);
}

fn find_cap(handoff: &BootHandoffBlock, kind: CapabilityKind) -> Option<CapabilityToken> {
    let count = (handoff.capability_count as usize).min(handoff.capabilities.len());
    for i in 0..count {
        let c = handoff.capabilities[i];
        if c.is_valid() && c.kind == kind {
            return Some(c);
        }
    }
    None
}

#[no_mangle]
pub extern "C" fn _start(handoff_ptr: *const BootHandoffBlock) -> ! {
    if handoff_ptr.is_null() {
        sys_exit(1);
    }
    let handoff = unsafe { &*handoff_ptr };
    if !handoff.is_compatible() || handoff.role != ProcessRole::AbantoOs {
        sys_exit(2);
    }

    let console_cap = find_cap(handoff, CapabilityKind::ConsolePort)
        .map(|c| c.handle)
        .unwrap_or(0);
    let ipc_cap = find_cap(handoff, CapabilityKind::IpcEndpoint).map(|c| c.handle);
    let nvme_cap = find_cap(handoff, CapabilityKind::NvmeNamespace).map(|c| c.handle);
    let input_cap = find_cap(handoff, CapabilityKind::InputEventRing);
    let net_cap_tok = find_cap(handoff, CapabilityKind::NetDeviceRing);
    let mod_cap = find_cap(handoff, CapabilityKind::ModuleManager).map(|c| c.handle);
    if let Some(mc) = mod_cap {
        cli::set_cli_mod_cap(mc);
    }
    let power_cap = find_cap(handoff, CapabilityKind::PowerControl).map(|c| c.handle);
    let net_sock_cap = find_cap(handoff, CapabilityKind::NetSocketEndpoint).map(|c| c.handle);
    let fs_cap = find_cap(handoff, CapabilityKind::FsVfsEndpoint)
        .map(|c| c.handle)
        .unwrap_or(0);

    services::init_registry();
    cli::write_str(console_cap, "[ABANTO-OS] abanto-os.aos online (ABI v8.2).\n");
    cli::write_str(console_cap, "[ABANTO-OS] SMP_cores=");
    cli::write_u64_dec(console_cap, handoff.hardware.online_cpu_count as u64);
    cli::write_str(console_cap, " RAM_MiB=");
    cli::write_u64_dec(console_cap, handoff.hardware.total_usable_ram_bytes / (1024 * 1024));
    cli::write_str(console_cap, " NICs=");
    cli::write_u64_dec(console_cap, handoff.hardware.nic_controller_count as u64);
    cli::write_str(console_cap, "\n");

    // Hot-load storage driver (ata_ahci.adm) then AbantoFS v24 (abantofs.adm) as independent `.adm` modules.
    if let Some(mc) = mod_cap {
        let ata_path = b"abanto://samples/ata_ahci.adm";
        if cli::is_pkg_in_catalog(mc, ata_path) {
            let ata_req = AdmLifecycleRequest::from_path(b"ata_ahci", ata_path, None);
            let rc_ata = sys_module_install(mc, &ata_req);
            if rc_ata >= 0 {
                let _ = services::register_service(
                    abanto_sdk::SVC_BLOCK_ATA_AHCI,
                    abanto_abi::module_lifecycle::ADM_ID_ATA_AHCI,
                    abanto_abi::module_lifecycle::PKG_KIND_ADM,
                    abanto_abi::module_lifecycle::ADM_VERSION,
                    nvme_cap.unwrap_or(0),
                    0,
                );
                cli::write_str(console_cap, "[APM-BOOT] Hot-loaded abanto://samples/ata_ahci.adm into slot #");
                cli::write_u64_dec(console_cap, rc_ata as u64);
                cli::write_str(console_cap, " (svc=block.ata_ahci)\n");
            } else {
                cli::write_str(console_cap, "[APM-BOOT] ata_ahci.adm not auto-loaded (install via `apm install abanto://samples/ata_ahci.adm`)\n");
            }
        } else {
            cli::write_str(console_cap, "[APM-BOOT] ata_ahci.adm not staged in catalog; skipping auto-load.\n");
        }

        let afs_path = b"abanto://samples/abantofs.adm";
        if cli::is_pkg_in_catalog(mc, afs_path) {
            let req = AdmLifecycleRequest::from_path(b"abantofs", afs_path, None);
            let rc = sys_module_install(mc, &req);
            if rc >= 0 {
                let _ = services::register_service(
                    abanto_sdk::SVC_FS_ABANTOFS,
                    abanto_abi::module_lifecycle::ADM_ID_ABANTOFS,
                    abanto_abi::module_lifecycle::PKG_KIND_ADM,
                    abanto_abi::module_lifecycle::ADM_VERSION,
                    fs_cap,
                    0,
                );
                cli::write_str(console_cap, "[APM-BOOT] Hot-loaded abanto://samples/abantofs.adm into slot #");
                cli::write_u64_dec(console_cap, rc as u64);
                cli::write_str(console_cap, " (svc=fs.abantofs)\n");
            } else {
                cli::write_str(console_cap, "[APM-BOOT] abantofs.adm not auto-loaded (install via `apm install abanto://samples/abantofs.adm`)\n");
            }
        } else {
            cli::write_str(console_cap, "[APM-BOOT] abantofs.adm not staged in catalog; skipping auto-load.\n");
        }
    }

    let mut volume = afs_v30::FsClient::new(fs_cap);
    if volume.refresh_status() >= 0 && volume.disk_backed {
        cli::write_str(console_cap, "[VFS] Driver=");
        let _ = sys_console_write(console_cap, volume.driver_label_bytes());
        cli::write_str(console_cap, " root=abanto:// epoch=");
        cli::write_u64_dec(console_cap, volume.active_epoch);
        cli::write_str(console_cap, " horizon=");
        cli::write_u64_dec(console_cap, volume.horizon_year as u64);
        cli::write_str(console_cap, " healed=");
        cli::write_u64_dec(console_cap, volume.healed_count as u64);
        cli::write_str(console_cap, " merkle=");
        cli::write_hex_prefix(console_cap, &volume.merkle_root[..8]);
        cli::write_str(console_cap, "\n");
    } else {
        cli::write_str(console_cap, abanto_abi::module_lifecycle::AFS_ONLY_REQUIRED_ERR_MSG);
        cli::write_str(console_cap, "\n");
    }

    if let Some(mc) = mod_cap {
        cli::boot_autoload_power_driver(console_cap, mc, &mut volume);
        cli::boot_autoload_netstack_driver(console_cap, mc, &mut volume);
        // Exclusive unified input driver (hybrid_input.adm) prevents port-stealing conflict on 0x60/0x64.
        cli::boot_autoload_hybrid_input_driver(console_cap, mc, &mut volume);
        // Standalone hardware GPU / GDI v1.0 driver (asutra_gpu.adm)
        cli::boot_autoload_gpu_driver(console_cap, mc, &mut volume);
        // Dynamic Auto-ID Disk Setup & OS Deployment driver (disk_setup.adm, id=0 -> >=1000)
        cli::boot_autoload_disk_setup_driver(console_cap, mc, &mut volume);
    }

    let input_ring = input_cap
        .filter(|t| t.base_vaddr != 0)
        .map(|t| unsafe { &*(t.base_vaddr as *const AsutraInputRing) });

    let net_ring = net_cap_tok
        .filter(|t| t.base_vaddr != 0)
        .map(|t| unsafe { &*(t.base_vaddr as *const AsutraNetRing) });
    let net_cap = net_cap_tok.map(|t| t.handle);

    let mut peers = mesh::PeerMeshTable::new();
    let mut shell = cli::CliShell::new();
    shell.print_banner(console_cap);

    let mut mesh_seq: u64 = 1;
    let mut tick: u64 = 0;

    loop {
        if let Some(ring) = input_ring {
            while let Some(ev) = ring.try_pop() {
                if ev.kind == InputEventKind::KeyPress as u16 && ev.ascii != 0 {
                    let state_changed = shell.feed_key(
                        console_cap,
                        ev.ascii,
                        &mut volume,
                        &handoff.hardware,
                        net_ring,
                        net_cap,
                        net_sock_cap,
                        mod_cap,
                        power_cap,
                        &peers,
                        &mut mesh_seq,
                    );
                    if state_changed {
                        if let Some(ipc) = ipc_cap {
                            let _ = mesh::broadcast_telemetry_to_gui(
                                ipc,
                                handoff.domain_id as u32,
                                volume.active_epoch,
                                &handoff.hardware,
                                nvme_cap.is_some(),
                                volume.disk_backed,
                            );
                        }
                    }
                }
            }
        }

        if let (Some(nr), Some(nc)) = (net_ring, net_cap) {
            let _ = mesh::poll_mesh_rx(nr, nc, &mut peers, tick);
            if tick % 300 == 0 {
                mesh_seq = mesh_seq.wrapping_add(1);
                let hash = volume.compute_state_hash(mesh_seq);
                let _ = mesh::broadcast_mesh_discovery(
                    nr,
                    nc,
                    handoff.domain_id as u32,
                    volume.active_epoch,
                    mesh_seq,
                    hash,
                    &handoff.hardware,
                    2,
                );
            }
        }

        if tick % 240 == 0 {
            if let Some(ipc) = ipc_cap {
                let _ = mesh::broadcast_telemetry_to_gui(
                    ipc,
                    handoff.domain_id as u32,
                    volume.active_epoch,
                    &handoff.hardware,
                    nvme_cap.is_some(),
                    volume.disk_backed,
                );
            }
        }

        tick = tick.wrapping_add(1);
        sys_yield();
    }
}
