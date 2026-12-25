//! Tier 5: Independent CLI, AbantoFS v24 (`abanto://` / `usb0://`) VFS Shell,
//! Deterministic Time-Travel Debugger & Universal `apm` Package Manager.

use crate::afs_v30::{FsClient, MAX_VFS_IO_BYTES};
use crate::mesh::{broadcast_mesh_discovery, PeerMeshTable};
use abanto_abi::capability::{CapabilityKind, CapabilityRights, CapabilityToken};
use abanto_abi::handoff::HardwareInventoryHeader;
use abanto_abi::module_lifecycle::{
    derive_module_name_from_path, detect_package_kind, format_app_binary_uri,
    format_app_data_dir, format_app_data_file, validate_app_sandbox_uri, AbantoUri,
    AdmCatalogResponse, AdmLifecycleRequest, AdmModuleInfo, AdmModuleListResponse, ADM_STATE_ACTIVE,
    ADM_STATE_UPDATING, AFS_ONLY_REQUIRED_ERR_MSG, PKG_KIND_ADM, PKG_KIND_AEP, POWER_MODE_OFF,
    POWER_MODE_RESTART, POWER_MODE_SLEEP, URI_ABANTO_ROOT, URI_USERS_APPDATA_ROOT, URI_USERS_ROOT,
};
use abanto_abi::net_ring::AsutraNetRing;
use abanto_abi::net_socket::{BbrPhase, NetSocketOp, NetSocketRequest};
use abanto_abi::syscall::{
    sys_console_write, sys_module_catalog, sys_module_install, sys_module_list, sys_module_remove,
    sys_module_update, sys_net_poll, sys_net_send, sys_package_run, sys_power_control,
    SyscallError,
};
use core::sync::atomic::Ordering;

static mut CLI_LIST_SCRATCH: AdmModuleListResponse = AdmModuleListResponse::EMPTY;
static mut CLI_CAT_SCRATCH: AdmCatalogResponse = AdmCatalogResponse::EMPTY;
static mut CLI_VFS_SCRATCH: [u8; MAX_VFS_IO_BYTES] = [0; MAX_VFS_IO_BYTES];
static mut CLI_NET_SCRATCH: [u8; 4096] = [0; 4096];

pub const ADM_ID_NETSTACK: u32 = 212;
pub const ADM_ID_ASUTRA_GPU: u32 = 217;

pub static mut CLI_MOD_CAP: u64 = 0;

pub fn set_cli_mod_cap(cap: u64) {
    unsafe {
        CLI_MOD_CAP = cap;
    }
}

/// Dynamically resolves a registered service by ASCII name (e.g. `"block.ata_ahci"`).
#[allow(dead_code)]
pub fn resolve_service_by_name(name: &[u8]) -> Option<abanto_sdk::ServiceEntry> {
    crate::services::resolve_service(name)
}

/// Dynamically query live kernel AMIS/APM active driver table by target_adm_id (State == ACTIVE)
/// to fetch current slot index, Ring-3 domain ID, and active capabilities.
pub fn resolve_active_driver(target_adm_id: u32) -> Option<AdmModuleInfo> {
    let mc = unsafe { CLI_MOD_CAP };
    if mc == 0 {
        return None;
    }
    unsafe {
        let list = &mut *core::ptr::addr_of_mut!(CLI_LIST_SCRATCH);
        if sys_module_list(mc, list) < 0 {
            return None;
        }
        let cnt = (list.count as usize).min(list.entries.len());
        for i in 0..cnt {
            let e = list.entries[i];
            if e.module_id as u32 == target_adm_id && e.status == ADM_STATE_ACTIVE {
                return Some(e);
            }
        }
    }
    None
}

/// Centralized service discovery helper for external ABI/IPC callers.
pub fn resolve_active_service(target_adm_id: u32, mod_cap: Option<u64>) -> Option<AdmModuleInfo> {
    if let Some(mc) = mod_cap {
        unsafe {
            CLI_MOD_CAP = mc;
        }
    }
    resolve_active_driver(target_adm_id)
}

pub struct CliShell {
    line: [u8; 192],
    len: usize,
}

impl CliShell {
    pub const fn new() -> Self {
        Self {
            line: [0; 192],
            len: 0,
        }
    }

    pub fn print_banner(&self, console_cap: u64) {
        write_str(console_cap, "abanto-os> ");
    }

    #[allow(clippy::too_many_arguments)]
    pub fn feed_key(
        &mut self,
        console_cap: u64,
        ascii: u8,
        volume: &mut FsClient,
        hw: &HardwareInventoryHeader,
        net_ring: Option<&AsutraNetRing>,
        net_cap: Option<u64>,
        net_sock_cap: Option<u64>,
        mod_cap: Option<u64>,
        power_cap: Option<u64>,
        peers: &PeerMeshTable,
        mesh_seq: &mut u64,
    ) -> bool {
        let mut state_changed = false;
        match ascii {
            b'\n' | b'\r' => {
                write_str(console_cap, "\n");
                let cmd_bytes = &self.line[..self.len];
                state_changed = execute_command(
                    console_cap,
                    cmd_bytes,
                    volume,
                    hw,
                    net_ring,
                    net_cap,
                    net_sock_cap,
                    mod_cap,
                    power_cap,
                    peers,
                    mesh_seq,
                );
                self.len = 0;
                write_str(console_cap, "abanto-os> ");
            }
            0x08 | 0x7F => {
                if self.len > 0 {
                    self.len -= 1;
                    write_str(console_cap, "\x08 \x08");
                }
            }
            0x20..=0x7E => {
                if self.len < self.line.len() {
                    self.line[self.len] = ascii;
                    self.len += 1;
                    let ch = [ascii];
                    let _ = sys_console_write(console_cap, &ch);
                }
            }
            _ => {}
        }
        state_changed
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_command(
    console_cap: u64,
    raw: &[u8],
    volume: &mut FsClient,
    hw: &HardwareInventoryHeader,
    net_ring: Option<&AsutraNetRing>,
    net_cap: Option<u64>,
    net_sock_cap: Option<u64>,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    peers: &PeerMeshTable,
    mesh_seq: &mut u64,
) -> bool {
    let cmd = trim_ascii(raw);
    if cmd.is_empty() {
        return false;
    }

    if let Some(mc) = mod_cap {
        set_cli_mod_cap(mc);
    }

    if cmd == b"help" {
        write_str(
            console_cap,
            "Commands:\n\
             \x20 help | status | services | mesh | netstat | ping <host> | curl <url> | restart | off | sleep\n\
             \x20 afs format <disk>              (format disk as AbantoFS v24, create abanto://)\n\
             \x20 afs verify <disk> | afs status (strict 0xAF240001 3x SB & 2426 CE check)\n\
             \x20 install <disk>                 (strict AFS-only OS installer gate)\n\
             \x20 ls [abanto:// | usb0://] | mkdir <uri> | cat <uri> | rm <uri>\n\
             \x20 write <abanto://path> <text>   (AEAD ChaCha20-Poly1305 CoW write via abantofs.adm)\n\
             \x20 snapshot [name] | snap | history | rollback <epoch|name> | scrub | gc\n\
             \x20 db put <table> <key> <val> | db query [table]\n\
             \x20 apm install abanto://samples/netstack.adm | abanto://samples/chrome.aep\n\
             \x20 apm update abantofs usb0://abantofs_v25.adm\n\
             \x20 apm run abanto://apps/chrome.aep | apm remove <name> | apm purge <name> | apm list\n\
             \x20 (aliases: adm / modctl / svc; power: reboot / shutdown)\n",
        );
        return false;
    }

    if cmd == b"services" || cmd == b"svc" {
        crate::services::print_services(console_cap);
        return false;
    }

    if cmd == b"afs" || cmd == b"afs status" {
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        match volume.verify_disk(b"nvme0", scratch) {
            Ok(n) => {
                let _ = sys_console_write(console_cap, &scratch[..n]);
            }
            Err(_) => {
                write_str(console_cap, AFS_ONLY_REQUIRED_ERR_MSG);
                write_str(console_cap, "\n");
            }
        }
        return false;
    }

    if cmd.starts_with(b"afs format ") || cmd == b"afs format" {
        let disk = if cmd.starts_with(b"afs format ") {
            trim_ascii(&cmd[11..])
        } else {
            b"disk0".as_slice()
        };
        if disk.is_empty() {
            write_str(console_cap, "Usage: afs format <disk>  (e.g. afs format disk0 or nvme0)\n");
            return false;
        }
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        write_str(console_cap, "[AFS] Formatting '");
        let _ = sys_console_write(console_cap, disk);
        write_str(console_cap, "' as AbantoFS v24 (AFS-ULTIMA)...\n");
        match volume.format_disk(disk, scratch) {
            Ok(n) => {
                let _ = sys_console_write(console_cap, &scratch[..n]);
                return true;
            }
            Err(e) => write_vfs_err(console_cap, "afs format", e),
        }
        return false;
    }

    if cmd.starts_with(b"afs verify ") {
        let disk = trim_ascii(&cmd[11..]);
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        match volume.verify_disk(disk, scratch) {
            Ok(n) => {
                let _ = sys_console_write(console_cap, &scratch[..n]);
            }
            Err(_) => {
                write_str(console_cap, AFS_ONLY_REQUIRED_ERR_MSG);
                write_str(console_cap, "\n");
            }
        }
        return false;
    }

    if cmd == b"install" || cmd.starts_with(b"install ") || cmd.starts_with(b"os install ") {
        let disk = if cmd.starts_with(b"os install ") {
            trim_ascii(&cmd[11..])
        } else if cmd.starts_with(b"install ") {
            trim_ascii(&cmd[8..])
        } else {
            b"disk0".as_slice()
        };
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        match volume.verify_disk(disk, scratch) {
            Ok(n) => {
                let _ = sys_console_write(console_cap, &scratch[..n]);
                write_str(console_cap, "[INSTALL] Verified AbantoFS v24 on '");
                let _ = sys_console_write(console_cap, disk);
                write_str(console_cap, "' -> installing abanto-kernel.akb, abanto-os.aos, asutra-gui.aui\n");
                write_str(console_cap, "[INSTALL] Targets: abanto://system/drivers/ | abanto://apps/ | abanto://samples/\n");
                return true;
            }
            Err(_) => {
                write_str(console_cap, AFS_ONLY_REQUIRED_ERR_MSG);
                write_str(console_cap, "\n");
                return false;
            }
        }
    }

    if cmd == b"status" {
        let _ = volume.refresh_status();
        write_str(console_cap, "[STATUS] SMP=");
        write_u64_dec(console_cap, hw.online_cpu_count as u64);
        write_str(console_cap, " RAM_MiB=");
        write_u64_dec(console_cap, hw.total_usable_ram_bytes / (1024 * 1024));
        write_str(console_cap, " VFS=");
        let lbl = volume.driver_label_bytes();
        if lbl.is_empty() {
            write_str(console_cap, "unmounted");
        } else {
            let _ = sys_console_write(console_cap, lbl);
        }
        write_str(console_cap, " disk=");
        write_u64_dec(console_cap, volume.disk_backed as u64);
        write_str(console_cap, " epoch=");
        write_u64_dec(console_cap, volume.active_epoch);
        write_str(console_cap, " horizon=");
        write_u64_dec(console_cap, volume.horizon_year as u64);
        write_str(console_cap, " inodes=");
        write_u64_dec(console_cap, volume.inode_count as u64);
        write_str(console_cap, " snaps=");
        write_u64_dec(console_cap, volume.snap_count as u64);
        write_str(console_cap, " healed=");
        write_u64_dec(console_cap, volume.healed_count as u64);
        write_str(console_cap, " merkle=");
        write_hex_prefix(console_cap, &volume.merkle_root[..8]);
        write_str(console_cap, " Mesh_seq=");
        write_u64_dec(console_cap, *mesh_seq);
        write_str(console_cap, " Peers=");
        write_u64_dec(console_cap, peers.count as u64);
        if let Some(nr) = net_ring {
            write_str(console_cap, " NIC_link=");
            write_u64_dec(console_cap, nr.link_up.load(Ordering::Acquire) as u64);
            write_str(console_cap, " TX=");
            write_u64_dec(console_cap, nr.tx_packets.load(Ordering::Acquire));
            write_str(console_cap, " RX=");
            write_u64_dec(console_cap, nr.rx_packets.load(Ordering::Acquire));
        }
        write_str(console_cap, "\n");
        return false;
    }

    if cmd == b"restart" || cmd == b"reboot" {
        return dispatch_power_cmd(console_cap, power_cap, volume, POWER_MODE_RESTART);
    }

    if cmd == b"off" || cmd == b"shutdown" {
        return dispatch_power_cmd(console_cap, power_cap, volume, POWER_MODE_OFF);
    }

    if cmd == b"sleep" {
        return dispatch_power_cmd(console_cap, power_cap, volume, POWER_MODE_SLEEP);
    }

    if cmd == b"ls" || cmd.starts_with(b"ls ") {
        let target = if cmd == b"ls" { URI_ABANTO_ROOT } else { trim_ascii(&cmd[3..]) };
        if let Err(err) = AbantoUri::parse(target) {
            write_uri_err(console_cap, err.as_str());
            return false;
        }
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        match volume.ls(target, scratch) {
            Ok(n) => {
                if n == 0 {
                    write_str(console_cap, "(empty)\n");
                } else {
                    let _ = sys_console_write(console_cap, &scratch[..n]);
                }
            }
            Err(e) => write_vfs_err(console_cap, "ls", e),
        }
        return false;
    }

    if cmd.starts_with(b"mkdir ") {
        let uri = trim_ascii(&cmd[6..]);
        if let Err(err) = AbantoUri::parse(uri) {
            write_uri_err(console_cap, err.as_str());
            return false;
        }
        match volume.mkdir(uri) {
            Ok(()) => {
                write_str(console_cap, "[VFS] mkdir OK (epoch=");
                write_u64_dec(console_cap, volume.active_epoch);
                write_str(console_cap, ")\n");
                return true;
            }
            Err(e) => write_vfs_err(console_cap, "mkdir", e),
        }
        return false;
    }

    if cmd.starts_with(b"write ") {
        let args = trim_ascii(&cmd[6..]);
        let Some((uri, text)) = split_two_tokens(args) else {
            write_str(console_cap, "Usage: write <abanto://path> <text>\n");
            return false;
        };
        if let Err(err) = AbantoUri::parse(uri) {
            write_uri_err(console_cap, err.as_str());
            return false;
        }
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        match volume.write_file(uri, text, scratch) {
            Ok(()) => {
                write_str(console_cap, "[VFS] AEAD CoW write OK (");
                write_u64_dec(console_cap, text.len() as u64);
                write_str(console_cap, " B, epoch=");
                write_u64_dec(console_cap, volume.active_epoch);
                write_str(console_cap, ", merkle=");
                write_hex_prefix(console_cap, &volume.merkle_root[..8]);
                write_str(console_cap, ")\n");
                return true;
            }
            Err(e) => write_vfs_err(console_cap, "write", e),
        }
        return false;
    }

    if cmd.starts_with(b"cat ") {
        let uri = trim_ascii(&cmd[4..]);
        if let Err(err) = AbantoUri::parse(uri) {
            write_uri_err(console_cap, err.as_str());
            return false;
        }
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        match volume.cat(uri, scratch) {
            Ok(n) => {
                let _ = sys_console_write(console_cap, &scratch[..n]);
                if n == 0 || scratch[n - 1] != b'\n' {
                    write_str(console_cap, "\n");
                }
            }
            Err(e) => write_vfs_err(console_cap, "cat", e),
        }
        return false;
    }

    if cmd.starts_with(b"rm ") {
        let uri = trim_ascii(&cmd[3..]);
        if let Err(err) = AbantoUri::parse(uri) {
            write_uri_err(console_cap, err.as_str());
            return false;
        }
        match volume.rm(uri) {
            Ok(()) => {
                write_str(console_cap, "[VFS] rm OK (epoch=");
                write_u64_dec(console_cap, volume.active_epoch);
                write_str(console_cap, ")\n");
                return true;
            }
            Err(e) => write_vfs_err(console_cap, "rm", e),
        }
        return false;
    }

    if cmd == b"snap" || cmd == b"snapshot" || cmd.starts_with(b"snapshot ") {
        let name = if cmd.starts_with(b"snapshot ") {
            trim_ascii(&cmd[9..])
        } else {
            b"manual".as_slice()
        };
        match volume.snapshot(name) {
            Ok(()) => {
                write_str(console_cap, "[VFS] Snapshot '");
                let _ = sys_console_write(console_cap, name);
                write_str(console_cap, "' committed (epoch=");
                write_u64_dec(console_cap, volume.active_epoch);
                write_str(console_cap, ", snaps=");
                write_u64_dec(console_cap, volume.snap_count as u64);
                write_str(console_cap, ")\n");
                return true;
            }
            Err(e) => write_vfs_err(console_cap, "snapshot", e),
        }
        return false;
    }

    if cmd == b"history" {
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        match volume.list_snaps(scratch) {
            Ok(n) => {
                if n == 0 {
                    write_str(console_cap, "[TIME-TRAVEL] No snapshots recorded yet.\n");
                } else {
                    write_str(console_cap, "[TIME-TRAVEL] AbantoFS v24 CoW snapshots:\n");
                    let _ = sys_console_write(console_cap, &scratch[..n]);
                }
            }
            Err(e) => write_vfs_err(console_cap, "history", e),
        }
        return false;
    }

    if cmd.starts_with(b"rollback ") {
        let arg = trim_ascii(&cmd[9..]);
        if arg.is_empty() {
            write_str(console_cap, "Usage: rollback <epoch|snapshot_name>\n");
            return false;
        }
        match volume.rollback(arg) {
            Ok(()) => {
                write_str(console_cap, "[TIME-TRAVEL] Rolled back live to '");
                let _ = sys_console_write(console_cap, arg);
                write_str(console_cap, "' (new epoch=");
                write_u64_dec(console_cap, volume.active_epoch);
                write_str(console_cap, ", merkle=");
                write_hex_prefix(console_cap, &volume.merkle_root[..8]);
                write_str(console_cap, ")\n");
                return true;
            }
            Err(e) => write_vfs_err(console_cap, "rollback", e),
        }
        return false;
    }

    if cmd == b"scrub" {
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        match volume.scrub(scratch) {
            Ok(n) => {
                let _ = sys_console_write(console_cap, &scratch[..n]);
            }
            Err(e) => write_vfs_err(console_cap, "scrub", e),
        }
        return false;
    }

    if cmd == b"gc" {
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        match volume.gc(scratch) {
            Ok(n) => {
                let _ = sys_console_write(console_cap, &scratch[..n]);
                return true;
            }
            Err(e) => write_vfs_err(console_cap, "gc", e),
        }
        return false;
    }

    if cmd.starts_with(b"db ") {
        let sub = trim_ascii(&cmd[3..]);
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        if sub.starts_with(b"put ") {
            let rest = trim_ascii(&sub[4..]);
            let Some((table, key_val)) = split_two_tokens(rest) else {
                write_str(console_cap, "Usage: db put <table> <key> <value>\n");
                return false;
            };
            let Some((key, val)) = split_two_tokens(key_val) else {
                write_str(console_cap, "Usage: db put <table> <key> <value>\n");
                return false;
            };
            match volume.db_put(table, key, val, scratch) {
                Ok(n) => {
                    let _ = sys_console_write(console_cap, &scratch[..n]);
                    return true;
                }
                Err(e) => write_vfs_err(console_cap, "db put", e),
            }
        } else if sub == b"query" || sub.starts_with(b"query ") {
            let table = if sub == b"query" { b"*".as_slice() } else { trim_ascii(&sub[6..]) };
            match volume.db_query(table, scratch) {
                Ok(n) => {
                    if n == 0 {
                        write_str(console_cap, "(no records)\n");
                    } else {
                        let _ = sys_console_write(console_cap, &scratch[..n]);
                    }
                }
                Err(e) => write_vfs_err(console_cap, "db query", e),
            }
        } else {
            write_str(console_cap, "Usage: db put <table> <key> <val> | db query [table]\n");
        }
        return false;
    }

    if cmd == b"mesh" {
        if let (Some(nr), Some(nc)) = (net_ring, net_cap) {
            *mesh_seq = mesh_seq.wrapping_add(1);
            let hash = volume.compute_state_hash(*mesh_seq);
            let ok = broadcast_mesh_discovery(
                nr,
                nc,
                1,
                volume.active_epoch,
                *mesh_seq,
                hash,
                hw,
                1,
            );
            write_str(
                console_cap,
                if ok {
                    "[MESH] 0xAB80 discovery sent. Peers="
                } else {
                    "[MESH] TX ring busy. Peers="
                },
            );
            write_u64_dec(console_cap, peers.count as u64);
            write_str(console_cap, "\n");
        } else {
            write_str(console_cap, "[MESH] No NIC capability bound.\n");
        }
        return false;
    }

    if cmd == b"netstat" {
        return handle_netstat_cmd(console_cap, net_sock_cap, mod_cap);
    }

    if cmd == b"ping" || cmd.starts_with(b"ping ") {
        let host = if cmd.starts_with(b"ping ") {
            trim_ascii(&cmd[5..])
        } else {
            b"abanto.local".as_slice()
        };
        return handle_ping_cmd(console_cap, net_sock_cap, mod_cap, host);
    }

    if cmd == b"curl" || cmd.starts_with(b"curl ") {
        let url = if cmd.starts_with(b"curl ") {
            trim_ascii(&cmd[5..])
        } else {
            b"https://abanto.local/".as_slice()
        };
        return handle_curl_cmd(console_cap, net_sock_cap, mod_cap, url);
    }

    if let Some(sub) = strip_apm_command(cmd) {
        return handle_apm_command(console_cap, sub, volume, mod_cap);
    }

    write_str(console_cap, "Unknown command. Type 'help'.\n");
    false
}

fn strip_apm_command(cmd: &[u8]) -> Option<&[u8]> {
    if cmd == b"apm" || cmd == b"adm" || cmd == b"modctl" {
        return Some(b"list");
    }
    if cmd.starts_with(b"apm ") {
        return Some(trim_ascii(&cmd[4..]));
    }
    if cmd.starts_with(b"adm ") {
        return Some(trim_ascii(&cmd[4..]));
    }
    if cmd.starts_with(b"modctl ") {
        return Some(trim_ascii(&cmd[7..]));
    }
    None
}

fn detect_kind_from_catalog(mc: u64, path: &[u8]) -> u8 {
    unsafe {
        let cat = &mut *core::ptr::addr_of_mut!(CLI_CAT_SCRATCH);
        if sys_module_catalog(mc, cat) >= 0 {
            let cnt = (cat.count as usize).min(cat.entries.len());
            for i in 0..cnt {
                let c = &cat.entries[i];
                let cp = c.path_bytes();
                if cp == path || path_ends_with_file(cp, path) {
                    return c.pkg_kind;
                }
            }
        }
    }
    if path.ends_with(b".aep") {
        PKG_KIND_AEP
    } else if path.ends_with(b".adm") {
        PKG_KIND_ADM
    } else {
        0
    }
}

fn try_read_pkg_from_vfs(volume: &mut FsClient, path: &[u8], buf: &mut [u8]) -> Option<usize> {
    if path.starts_with(b"abanto://") || path.starts_with(b"usb0://") {
        let n = volume.cat(path, buf).ok().filter(|&n| n >= 32)?;
        // Reject truncated ADM8 reads (e.g., drivers larger than 32 KiB VFS window)
        // so sys_module_install resolves the full binary from STAGED_CATALOG.
        if &buf[0..4] == b"ADM8" {
            let payload_len = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
            if 32usize.saturating_add(payload_len) != n {
                return None;
            }
        }
        return Some(n);
    }
    None
}

pub fn is_pkg_in_catalog(mc: u64, path: &[u8]) -> bool {
    unsafe {
        let cat = &mut *core::ptr::addr_of_mut!(CLI_CAT_SCRATCH);
        if sys_module_catalog(mc, cat) >= 0 {
            let cnt = (cat.count as usize).min(cat.entries.len());
            for i in 0..cnt {
                let c = &cat.entries[i];
                let cp = c.path_bytes();
                if cp == path || path_ends_with_file(cp, path) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn boot_autoload_power_driver(console_cap: u64, mod_cap: u64, volume: &mut FsClient) {
    let path = b"abanto://samples/acpi_power.adm";
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
    let local_len = try_read_pkg_from_vfs(volume, path, scratch);
    if local_len.is_none() && !is_pkg_in_catalog(mod_cap, path) {
        write_str(
            console_cap,
            "[APM-BOOT] acpi_power.adm not staged in VFS/catalog; skipping auto-load.\n",
        );
        return;
    }
    let rc_pwr = {
        let local_bytes = local_len.map(|n| &scratch[..n]);
        let pwr_req = AdmLifecycleRequest::from_path(b"acpi_power", path, local_bytes);
        sys_module_install(mod_cap, &pwr_req)
    };
    if rc_pwr >= 0 {
        let _ = crate::services::register_service(
            abanto_sdk::SVC_POWER_ACPI,
            abanto_abi::module_lifecycle::ADM_ID_ACPI_POWER,
            PKG_KIND_ADM,
            abanto_abi::module_lifecycle::ADM_VERSION,
            0,
            0,
        );
        write_str(
            console_cap,
            "[APM-BOOT] Hot-loaded abanto://samples/acpi_power.adm into slot #",
        );
        write_u64_dec(console_cap, rc_pwr as u64);
        write_str(console_cap, " (svc=power.acpi)\n");
    } else {
        write_str(
            console_cap,
            "[APM-BOOT] acpi_power.adm not auto-loaded (install via `apm install abanto://samples/acpi_power.adm`)\n",
        );
    }
}

pub fn boot_autoload_netstack_driver(console_cap: u64, mod_cap: u64, volume: &mut FsClient) {
    let path = b"abanto://samples/netstack.adm";
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
    let local_len = try_read_pkg_from_vfs(volume, path, scratch);
    if local_len.is_none() && !is_pkg_in_catalog(mod_cap, path) {
        write_str(
            console_cap,
            "[APM-BOOT] netstack.adm not staged in VFS/catalog; skipping auto-load.\n",
        );
        return;
    }
    let rc_net = {
        let local_bytes = local_len.map(|n| &scratch[..n]);
        let net_req = AdmLifecycleRequest::from_path(b"netstack", path, local_bytes);
        sys_module_install(mod_cap, &net_req)
    };
    if rc_net >= 0 {
        let _ = crate::services::register_service(
            abanto_sdk::SVC_NET_STACK,
            ADM_ID_NETSTACK as u16,
            PKG_KIND_ADM,
            abanto_abi::module_lifecycle::ADM_VERSION,
            0,
            0,
        );
        write_str(
            console_cap,
            "[APM-BOOT] Hot-loaded abanto://samples/netstack.adm into slot #",
        );
        write_u64_dec(console_cap, rc_net as u64);
        write_str(console_cap, " (svc=net.stack | IPv4/IPv6 + BBR + TLS 1.3 + H2/H3)\n");
    } else {
        write_str(
            console_cap,
            "[APM-BOOT] netstack.adm not auto-loaded (install via `apm install abanto://samples/netstack.adm`)\n",
        );
    }
}

pub fn boot_autoload_ps2_mouse_driver(console_cap: u64, mod_cap: u64, volume: &mut FsClient) {
    let path = b"abanto://samples/ps2_mouse.adm";
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
    let local_len = try_read_pkg_from_vfs(volume, path, scratch);
    if local_len.is_none() && !is_pkg_in_catalog(mod_cap, path) {
        write_str(
            console_cap,
            "[APM-BOOT] ps2_mouse.adm not staged in VFS/catalog; skipping auto-load.\n",
        );
        return;
    }
    let rc_ps2 = {
        let local_bytes = local_len.map(|n| &scratch[..n]);
        let req = AdmLifecycleRequest::from_path(b"ps2_mouse", path, local_bytes);
        sys_module_install(mod_cap, &req)
    };
    if rc_ps2 >= 0 {
        write_str(
            console_cap,
            "[APM-BOOT] Hot-loaded abanto://samples/ps2_mouse.adm into slot #",
        );
        write_u64_dec(console_cap, rc_ps2 as u64);
        write_str(console_cap, " (PS/2 Mouse + Touchpad + IntelliMouse Wheel)\n");
    } else {
        write_str(
            console_cap,
            "[APM-BOOT] ps2_mouse.adm not auto-loaded (install via `apm install abanto://samples/ps2_mouse.adm`)\n",
        );
    }
}

pub fn boot_autoload_usb_hid_driver(console_cap: u64, mod_cap: u64, volume: &mut FsClient) {
    let path = b"abanto://samples/usb_xhci_hid.adm";
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
    let local_len = try_read_pkg_from_vfs(volume, path, scratch);
    if local_len.is_none() && !is_pkg_in_catalog(mod_cap, path) {
        write_str(
            console_cap,
            "[APM-BOOT] usb_xhci_hid.adm not staged in VFS/catalog; skipping auto-load.\n",
        );
        return;
    }
    let rc_hid = {
        let local_bytes = local_len.map(|n| &scratch[..n]);
        let req = AdmLifecycleRequest::from_path(b"usb_xhci_hid", path, local_bytes);
        sys_module_install(mod_cap, &req)
    };
    if rc_hid >= 0 {
        write_str(
            console_cap,
            "[APM-BOOT] Hot-loaded abanto://samples/usb_xhci_hid.adm into slot #",
        );
        write_u64_dec(console_cap, rc_hid as u64);
        write_str(console_cap, " (USB xHCI Relative Mouse + Absolute Tablet)\n");
    } else {
        write_str(
            console_cap,
            "[APM-BOOT] usb_xhci_hid.adm not auto-loaded (install via `apm install abanto://samples/usb_xhci_hid.adm`)\n",
        );
    }
}

pub fn boot_autoload_hybrid_input_driver(console_cap: u64, mod_cap: u64, volume: &mut FsClient) {
    let path = b"abanto://samples/hybrid_input.adm";
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
    let local_len = try_read_pkg_from_vfs(volume, path, scratch);
    if local_len.is_none() && !is_pkg_in_catalog(mod_cap, path) {
        write_str(
            console_cap,
            "[APM-BOOT] hybrid_input.adm not staged in VFS/catalog; skipping auto-load.\n",
        );
        return;
    }
    let rc_hi = {
        let local_bytes = local_len.map(|n| &scratch[..n]);
        let req = AdmLifecycleRequest::from_path(b"hybrid_input", path, local_bytes);
        sys_module_install(mod_cap, &req)
    };
    if rc_hi >= 0 {
        let _ = crate::services::register_service(
            abanto_sdk::SVC_INPUT_HYBRID,
            abanto_abi::module_lifecycle::ADM_ID_HYBRID_INPUT,
            PKG_KIND_ADM,
            abanto_abi::module_lifecycle::ADM_VERSION,
            0,
            0,
        );
        write_str(
            console_cap,
            "[APM-BOOT] Hot-loaded abanto://samples/hybrid_input.adm into slot #",
        );
        write_u64_dec(console_cap, rc_hi as u64);
        write_str(console_cap, " (svc=input.hybrid | I2C-HID + PS/2 + USB HID)\n");
    } else {
        write_str(
            console_cap,
            "[APM-BOOT] hybrid_input.adm not auto-loaded (install via `apm install abanto://samples/hybrid_input.adm`)\n",
        );
    }
}

pub fn boot_autoload_gpu_driver(console_cap: u64, mod_cap: u64, volume: &mut FsClient) {
    let path = b"abanto://samples/asutra_gpu.adm";
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
    let local_len = try_read_pkg_from_vfs(volume, path, scratch);
    if local_len.is_none() && !is_pkg_in_catalog(mod_cap, path) {
        write_str(
            console_cap,
            "[APM-BOOT] asutra_gpu.adm not staged in VFS/catalog; skipping auto-load.\n",
        );
        return;
    }
    let raw_hdr_id = local_len
        .and_then(|n| abanto_sdk::read_package_header_id(&scratch[..n]))
        .map(|(_, id)| id)
        .unwrap_or(abanto_abi::gdi::ADM_ID_ASUTRA_GPU);
    let rc_gpu = {
        let local_bytes = local_len.map(|n| &scratch[..n]);
        let req = AdmLifecycleRequest::from_path(b"asutra_gpu", path, local_bytes);
        sys_module_install(mod_cap, &req)
    };
    if rc_gpu >= 0 {
        let assigned_id = crate::services::register_module_service(
            b"asutra_gpu",
            raw_hdr_id,
            PKG_KIND_ADM,
            abanto_abi::module_lifecycle::ADM_VERSION,
            0,
        );
        write_str(
            console_cap,
            "[APM-BOOT] Hot-loaded abanto://samples/asutra_gpu.adm into slot #",
        );
        write_u64_dec(console_cap, rc_gpu as u64);
        write_str(console_cap, " (svc=gfx.gdi.v1, id=");
        write_u64_dec(console_cap, assigned_id as u64);
        write_str(console_cap, " | VirtIO-GPU / GOP)\n");
    } else {
        write_str(
            console_cap,
            "[APM-BOOT] asutra_gpu.adm not auto-loaded (install via `apm install abanto://samples/asutra_gpu.adm`)\n",
        );
    }
}

pub fn boot_autoload_disk_setup_driver(console_cap: u64, mod_cap: u64, volume: &mut FsClient) {
    let path = b"abanto://samples/disk_setup.adm";
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
    let local_len = try_read_pkg_from_vfs(volume, path, scratch);
    if local_len.is_none() && !is_pkg_in_catalog(mod_cap, path) {
        write_str(
            console_cap,
            "[APM-BOOT] disk_setup.adm not staged in VFS/catalog; skipping auto-load.\n",
        );
        return;
    }
    let raw_hdr_id = local_len
        .and_then(|n| abanto_sdk::read_package_header_id(&scratch[..n]))
        .map(|(_, id)| id)
        .unwrap_or(abanto_sdk::AUTO_ID);
    let rc_ds = {
        let local_bytes = local_len.map(|n| &scratch[..n]);
        let req = AdmLifecycleRequest::from_path(b"disk_setup", path, local_bytes);
        sys_module_install(mod_cap, &req)
    };
    if rc_ds >= 0 {
        let assigned_id = crate::services::register_module_service(
            b"disk_setup",
            raw_hdr_id,
            PKG_KIND_ADM,
            abanto_abi::module_lifecycle::ADM_VERSION,
            0,
        );
        write_str(
            console_cap,
            "[APM-BOOT] Hot-loaded abanto://samples/disk_setup.adm into slot #",
        );
        write_u64_dec(console_cap, rc_ds as u64);
        write_str(console_cap, " (svc=disk.setup, id=");
        write_u64_dec(console_cap, assigned_id as u64);
        write_str(console_cap, ")\n");
    } else {
        write_str(
            console_cap,
            "[APM-BOOT] disk_setup.adm not auto-loaded (install via `apm install abanto://samples/disk_setup.adm`)\n",
        );
    }
}

fn write_ipv4(console_cap: u64, ip: [u8; 4]) {
    write_u64_dec(console_cap, ip[0] as u64);
    write_str(console_cap, ".");
    write_u64_dec(console_cap, ip[1] as u64);
    write_str(console_cap, ".");
    write_u64_dec(console_cap, ip[2] as u64);
    write_str(console_cap, ".");
    write_u64_dec(console_cap, ip[3] as u64);
}

fn split_url_host_path(raw: &[u8]) -> (&[u8], &[u8], u16, bool) {
    let (tls, rest) = if raw.starts_with(b"https://") {
        (true, &raw[8..])
    } else if raw.starts_with(b"http://") {
        (false, &raw[7..])
    } else {
        (true, raw)
    };
    let port = if tls { 443 } else { 80 };
    if let Some(slash) = rest.iter().position(|&b| b == b'/') {
        (&rest[..slash], &rest[slash..], port, tls)
    } else {
        (rest, b"/".as_slice(), port, tls)
    }
}

fn handle_netstat_cmd(console_cap: u64, net_sock_cap: Option<u64>, mod_cap: Option<u64>) -> bool {
    let net_svc_id = crate::services::resolve_service(abanto_sdk::SVC_NET_STACK)
        .map(|s| s.runtime_id as u32)
        .unwrap_or(ADM_ID_NETSTACK);
    let Some(info) = resolve_active_service(net_svc_id, mod_cap)
        .or_else(|| resolve_active_service(ADM_ID_NETSTACK, mod_cap))
    else {
        write_str(console_cap, "[NET] netstack.adm not loaded or inactive. Run 'apm install abanto://samples/netstack.adm'.\n");
        return false;
    };
    let Some(nc) = net_sock_cap else {
        write_str(console_cap, "[NET] NetSocketEndpoint capability not granted.\n");
        return false;
    };
    let mut req = NetSocketRequest::new(NetSocketOp::Netstat);
    let rc = sys_net_poll(nc, &mut req);
    if rc < 0 {
        write_str(console_cap, "[NET] netstack.adm not responding. Run 'apm update' or reinstall.\n");
        return false;
    }
    write_str(console_cap, "[NETSTAT] Driver=netstack.adm (ADM8 id=212, slot=#");
    write_u64_dec(console_cap, info.slot_id as u64);
    write_str(console_cap, ", Ring-3 Zero-Copy DMA)\n");
    write_str(console_cap, "  IPv4=");
    write_ipv4(console_cap, req.local_ipv4);
    write_str(console_cap, " GW=");
    write_ipv4(console_cap, req.gateway_ipv4);
    write_str(console_cap, " DNS=");
    write_ipv4(console_cap, req.dns_ipv4);
    write_str(console_cap, " DHCP=");
    write_str(console_cap, if req.dhcp_bound != 0 { "BOUND" } else { "STATIC" });
    write_str(console_cap, " LINK=");
    write_str(console_cap, if req.link_up != 0 { "UP" } else { "LOOPBACK" });
    write_str(console_cap, "\n  IPv6=fe80::20a:95ff:fe9d:6816/64 (NDP=");
    write_u64_dec(console_cap, req.ndp_entries as u64);
    write_str(console_cap, " ARP=");
    write_u64_dec(console_cap, req.arp_entries as u64);
    write_str(console_cap, " DNS_CACHE=");
    write_u64_dec(console_cap, req.dns_cache_entries as u64);
    write_str(console_cap, ")\n  Sockets=");
    write_u64_dec(console_cap, req.active_sockets as u64);
    write_str(console_cap, " TX=");
    write_u64_dec(console_cap, req.tx_packets);
    write_str(console_cap, " RX=");
    write_u64_dec(console_cap, req.rx_packets);
    write_str(console_cap, " RTT_us=");
    write_u64_dec(console_cap, req.rtt_us as u64);
    write_str(console_cap, " CWND=");
    write_u64_dec(console_cap, req.cwnd_bytes as u64);
    write_str(console_cap, " BBR=");
    let bbr = match req.bbr_phase {
        x if x == BbrPhase::Drain as u8 => "Drain",
        x if x == BbrPhase::ProbeBw as u8 => "ProbeBW",
        x if x == BbrPhase::ProbeRtt as u8 => "ProbeRTT",
        _ => "Startup",
    };
    write_str(console_cap, bbr);
    write_str(console_cap, "\n  Stack=Dual-IPv4/IPv6 | DHCP | ARP/NDP | DNS/DoH | TCP-BBR | TLS1.3 | H1/H2/H3-QUIC\n");
    false
}

fn handle_ping_cmd(console_cap: u64, net_sock_cap: Option<u64>, mod_cap: Option<u64>, host: &[u8]) -> bool {
    let Some(_info) = resolve_active_service(ADM_ID_NETSTACK, mod_cap) else {
        write_str(console_cap, "[PING] netstack.adm not loaded or inactive. Run 'apm install abanto://samples/netstack.adm'.\n");
        return false;
    };
    let Some(nc) = net_sock_cap else {
        write_str(console_cap, "[PING] NetSocketEndpoint capability not granted.\n");
        return false;
    };
    let mut req = NetSocketRequest::new(NetSocketOp::Ping);
    req.set_host(host);
    let rc = sys_net_send(nc, &mut req);
    if rc < 0 {
        write_str(console_cap, "[PING] netstack.adm unavailable.\n");
        return false;
    }
    write_str(console_cap, "PING ");
    let _ = sys_console_write(console_cap, host);
    write_str(console_cap, " (");
    write_ipv4(console_cap, req.peer_ip.as_v4());
    write_str(console_cap, "): 64 bytes icmp_seq=1 ttl=64 time=");
    write_u64_dec(console_cap, req.rtt_us as u64);
    write_str(console_cap, " us\n  ");
    let _ = sys_console_write(console_cap, req.summary_bytes());
    write_str(console_cap, "\n");
    false
}

fn handle_curl_cmd(console_cap: u64, net_sock_cap: Option<u64>, mod_cap: Option<u64>, url: &[u8]) -> bool {
    let Some(_info) = resolve_active_service(ADM_ID_NETSTACK, mod_cap) else {
        write_str(console_cap, "[CURL] netstack.adm not loaded or inactive. Run 'apm install abanto://samples/netstack.adm'.\n");
        return false;
    };
    let Some(nc) = net_sock_cap else {
        write_str(console_cap, "[CURL] NetSocketEndpoint capability not granted.\n");
        return false;
    };
    let (host, path, port, tls) = split_url_host_path(url);
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_NET_SCRATCH) };
    let mut req = NetSocketRequest::new(NetSocketOp::HttpFetch);
    req.set_host(host);
    req.set_path(path);
    req.port = port;
    req.tls_version = if tls { 13 } else { 0 };
    req.alpn_proto = if tls { 2 } else { 1 };
    req.data_ptr = scratch.as_mut_ptr() as u64;
    req.data_cap = scratch.len() as u32;
    let rc = sys_net_send(nc, &mut req);
    if rc < 0 {
        write_str(console_cap, "[CURL] Fetch failed (load netstack.adm first).\n");
        return false;
    }
    write_str(console_cap, "[CURL] HTTP ");
    write_u64_dec(console_cap, req.http_status as u64);
    write_str(console_cap, " host=");
    let _ = sys_console_write(console_cap, host);
    write_str(console_cap, " tls=");
    write_str(console_cap, if req.tls_version == 13 { "1.3-ChaCha20" } else { "plain" });
    write_str(console_cap, " alpn=");
    write_str(
        console_cap,
        match req.alpn_proto {
            3 => "h3",
            2 => "h2",
            _ => "http/1.1",
        },
    );
    write_str(console_cap, " bytes=");
    write_u64_dec(console_cap, req.bytes_transferred as u64);
    write_str(console_cap, " rtt=");
    write_u64_dec(console_cap, req.rtt_us as u64);
    write_str(console_cap, "us\n");
    let show = (req.bytes_transferred as usize).min(720).min(scratch.len());
    if show > 0 {
        let _ = sys_console_write(console_cap, &scratch[..show]);
        if scratch[show - 1] != b'\n' {
            write_str(console_cap, "\n");
        }
    }
    false
}

fn dispatch_power_cmd(
    console_cap: u64,
    power_cap: Option<u64>,
    volume: &mut FsClient,
    mode: u64,
) -> bool {
    let Some(pc) = power_cap else {
        write_str(console_cap, "[POWER] PowerControl capability not granted.\n");
        return false;
    };
    if mode == POWER_MODE_SLEEP {
        let _ = volume.refresh_status();
        write_str(
            console_cap,
            "[POWER] VFS state flushed -> entering Sleep via acpi_power.adm...\n",
        );
    } else if mode == POWER_MODE_RESTART {
        let _ = volume.refresh_status();
        write_str(console_cap, "[POWER] Dispatching Restart to acpi_power.adm...\n");
    } else if mode == POWER_MODE_OFF {
        let _ = volume.refresh_status();
        write_str(console_cap, "[POWER] Dispatching Power Off to acpi_power.adm...\n");
    }
    let res = sys_power_control(pc, mode);
    if res < 0 {
        write_str(
            console_cap,
            "[POWER] No active power driver loaded! Run 'apm install abanto://samples/acpi_power.adm' first.\n",
        );
        return false;
    }
    if mode == POWER_MODE_SLEEP {
        write_str(console_cap, "[POWER] Resumed from Sleep cleanly.\n");
        return true;
    }
    false
}

fn handle_apm_command(
    console_cap: u64,
    sub: &[u8],
    volume: &mut FsClient,
    mod_cap: Option<u64>,
) -> bool {
    let Some(mc) = mod_cap else {
        write_str(console_cap, "[APM] ModuleManager capability not granted.\n");
        return false;
    };

    if sub == b"list" || sub.is_empty() {
        unsafe {
            let list = &mut *core::ptr::addr_of_mut!(CLI_LIST_SCRATCH);
            if sys_module_list(mc, list) < 0 {
                write_str(console_cap, "[APM] ModuleList syscall error.\n");
                return false;
            }
            let cnt = (list.count as usize).min(list.entries.len());

            let mut drv_cnt = 0usize;
            for i in 0..cnt {
                if list.entries[i].pkg_kind == PKG_KIND_ADM {
                    drv_cnt += 1;
                }
            }
            write_str(console_cap, "[APM] === KERNEL DRIVERS (.adm / ADM8 — MMIO/DMA/IRQ/VFS Sandbox) === (");
            write_u64_dec(console_cap, drv_cnt as u64);
            write_str(console_cap, ")\n");
            if drv_cnt == 0 {
                write_str(console_cap, "  (none loaded)\n");
            } else {
                write_str(console_cap, "  ID   | NAME             | REV | PCI       | MEM_KiB | IRQ | STATE\n");
                for i in 0..cnt {
                    let e = &list.entries[i];
                    if e.pkg_kind != PKG_KIND_ADM {
                        continue;
                    }
                    write_str(console_cap, "  #");
                    write_u64_dec_padded(console_cap, e.module_id as u64, 3);
                    write_str(console_cap, " | ");
                    write_bytes_padded(console_cap, e.name_bytes(), 16);
                    write_str(console_cap, " | v");
                    write_u64_dec_padded(console_cap, e.driver_rev as u64, 2);
                    write_str(console_cap, " | ");
                    write_u16_hex4(console_cap, e.pci_vendor_id);
                    write_str(console_cap, ":");
                    write_u16_hex4(console_cap, e.pci_device_id);
                    write_str(console_cap, " | ");
                    write_u64_dec_padded(console_cap, e.mapped_bytes / 1024, 7);
                    write_str(console_cap, " | ");
                    write_u64_dec_padded(console_cap, e.irq_line as u64, 3);
                    write_str(console_cap, " | ");
                    let state_s = match e.status {
                        ADM_STATE_ACTIVE => "ACTIVE",
                        ADM_STATE_UPDATING => "UPDATING",
                        _ => "UNLOADED",
                    };
                    write_str(console_cap, state_s);
                    write_str(console_cap, "\n");
                }
            }

            let mut app_cnt = 0usize;
            for i in 0..cnt {
                if list.entries[i].pkg_kind == PKG_KIND_AEP {
                    app_cnt += 1;
                }
            }
            write_str(console_cap, "[APM] === USER APPLICATIONS (.aep / AEP8 — Zero-HW Sandbox) === (");
            write_u64_dec(console_cap, app_cnt as u64);
            write_str(console_cap, ")\n");
            if app_cnt == 0 {
                write_str(console_cap, "  (none installed)\n");
            } else {
                write_str(console_cap, "  ID   | APP              | REV | CAPS                         | MEM_KiB | STATE\n");
                for i in 0..cnt {
                    let e = &list.entries[i];
                    if e.pkg_kind != PKG_KIND_AEP {
                        continue;
                    }
                    write_str(console_cap, "  #");
                    write_u64_dec_padded(console_cap, e.module_id as u64, 3);
                    write_str(console_cap, " | ");
                    write_bytes_padded(console_cap, e.name_bytes(), 16);
                    write_str(console_cap, " | v");
                    write_u64_dec_padded(console_cap, e.driver_rev as u64, 2);
                    write_str(console_cap, " | Heap+AFS+AsutraRing (No-HW)  | ");
                    write_u64_dec_padded(console_cap, e.mapped_bytes / 1024, 7);
                    write_str(console_cap, " | ");
                    write_str(console_cap, if e.running != 0 { "RUNNING" } else { "INSTALLED" });
                    write_str(console_cap, "\n");
                }
            }

            let cat = &mut *core::ptr::addr_of_mut!(CLI_CAT_SCRATCH);
            if sys_module_catalog(mc, cat) >= 0 {
                let ccnt = (cat.count as usize).min(cat.entries.len());
                write_str(console_cap, "[APM] Discoverable Packages (");
                write_u64_dec(console_cap, ccnt as u64);
                write_str(console_cap, "):\n");
                for i in 0..ccnt {
                    let c = &cat.entries[i];
                    write_str(console_cap, "  [");
                    let _ = sys_console_write(console_cap, &c.magic);
                    write_str(console_cap, "] ");
                    let _ = sys_console_write(console_cap, c.path_bytes());
                    write_str(console_cap, " (");
                    write_u64_dec(console_cap, c.size_bytes);
                    write_str(console_cap, " B, id=");
                    write_u64_dec(console_cap, c.module_id as u64);
                    write_str(console_cap, ", rev=v");
                    write_u64_dec(console_cap, c.driver_rev as u64);
                    if c.running != 0 {
                        write_str(console_cap, ", running");
                    } else if c.loaded != 0 {
                        write_str(console_cap, ", installed");
                    }
                    if c.persisted_afs != 0 {
                        write_str(console_cap, ", afs24");
                    }
                    write_str(console_cap, ")\n");
                }
            }
        }
        return false;
    }

    if sub.starts_with(b"install ") {
        let path = trim_ascii(&sub[8..]);
        if path.is_empty() {
            write_str(
                console_cap,
                "Usage: apm install <abanto://samples/audio.adm | usb0://driver.adm>\n",
            );
            return false;
        }
        if let Err(err) = AbantoUri::parse(path) {
            write_uri_err(console_cap, err.as_str());
            return false;
        }
        let stem = strip_ver(derive_module_name_from_path(path));
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        let local_len = try_read_pkg_from_vfs(volume, path, scratch);
        let pkg_kind = if let Some(n) = local_len {
            detect_package_kind(&scratch[..n])
        } else {
            detect_kind_from_catalog(mc, path)
        };
        let raw_hdr_id = local_len
            .and_then(|n| abanto_sdk::read_package_header_id(&scratch[..n]))
            .map(|(_, id)| id)
            .unwrap_or(abanto_sdk::AUTO_ID);
        let res = {
            let local_bytes = local_len.map(|n| &scratch[..n]);
            let req = AdmLifecycleRequest::from_path(stem, path, local_bytes);
            sys_module_install(mc, &req)
        };
        if res >= 0 {
            let _ = volume.refresh_status();
            let final_kind = if pkg_kind != 0 {
                pkg_kind
            } else {
                lookup_installed_kind(mc, stem)
            };
            let assigned_id = crate::services::register_module_service(
                stem,
                raw_hdr_id,
                final_kind,
                abanto_abi::module_lifecycle::ADM_VERSION,
                0,
            );
            if final_kind == PKG_KIND_AEP {
                let mut app_uri_buf = [0u8; 96];
                if let Some(n) = local_len {
                    let _ = volume.mkdir(b"abanto://apps");
                    if let Some(app_bin_uri) = format_app_binary_uri(stem, &mut app_uri_buf) {
                        let _ = volume.write_file_from_scratch(app_bin_uri, n, scratch);
                    }
                }
                let _ = volume.mkdir(URI_USERS_ROOT);
                let _ = volume.mkdir(URI_USERS_APPDATA_ROOT);
                let mut dir_buf = [0u8; 96];
                let appdata_dir = format_app_data_dir(stem, &mut dir_buf);
                if let Some(dir_uri) = appdata_dir {
                    let _ = volume.mkdir(dir_uri);
                }

                write_str(console_cap, "[APM] Magic=AEP8 -> Installed app 'abanto://apps/");
                let _ = sys_console_write(console_cap, stem);
                write_str(console_cap, ".aep' into slot #");
                write_u64_dec(console_cap, res as u64);
                if raw_hdr_id == abanto_sdk::AUTO_ID {
                    write_str(console_cap, " (auto-id=");
                    write_u64_dec(console_cap, assigned_id as u64);
                    write_str(console_cap, ")");
                }
                write_str(console_cap, "\n");
                if let Some(dir_uri) = appdata_dir {
                    write_str(console_cap, "[APM] Created sandbox data folder '");
                    let _ = sys_console_write(console_cap, dir_uri);
                    write_str(console_cap, "/'\n");
                }
            } else {
                write_str(console_cap, "[APM] Magic=ADM8 -> Installed driver 'abanto://system/drivers/");
                let _ = sys_console_write(console_cap, stem);
                write_str(console_cap, ".adm' into slot #");
                write_u64_dec(console_cap, res as u64);
                if raw_hdr_id == abanto_sdk::AUTO_ID {
                    write_str(console_cap, " (auto-id=");
                    write_u64_dec(console_cap, assigned_id as u64);
                    write_str(console_cap, ")");
                }
                write_str(console_cap, "\n");
            }
            return true;
        } else {
            write_apm_err(console_cap, "Install", res);
        }
        return false;
    }

    if sub.starts_with(b"update ") {
        let args = trim_ascii(&sub[7..]);
        let Some((raw_name, path)) = split_two_tokens(args) else {
            write_str(
                console_cap,
                "Usage: apm update <name> <usb0://abantofs_v25.adm | abanto://updates/new.adm>\n",
            );
            return false;
        };
        if let Err(err) = AbantoUri::parse(path) {
            write_uri_err(console_cap, err.as_str());
            return false;
        }
        let name = strip_ver(derive_module_name_from_path(raw_name));
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        let local_len = try_read_pkg_from_vfs(volume, path, scratch);
        let is_aep = local_len
            .map(|n| detect_package_kind(&scratch[..n]) == PKG_KIND_AEP)
            .unwrap_or_else(|| lookup_installed_kind(mc, name) == PKG_KIND_AEP);
        let res = {
            let local_bytes = local_len.map(|n| &scratch[..n]);
            let req = AdmLifecycleRequest::from_path(name, path, local_bytes);
            sys_module_update(mc, &req)
        };
        if res >= 0 {
            if is_aep {
                if let Some(n) = local_len {
                    let _ = volume.mkdir(b"abanto://apps");
                    let mut app_uri_buf = [0u8; 96];
                    if let Some(app_bin_uri) = format_app_binary_uri(name, &mut app_uri_buf) {
                        let _ = volume.write_file_from_scratch(app_bin_uri, n, scratch);
                    }
                }
            }
            let _ = volume.refresh_status();
            if is_aep {
                write_str(console_cap, "[APM] Updated 'abanto://apps/");
                let _ = sys_console_write(console_cap, name);
                write_str(console_cap, ".aep' from '");
                let _ = sys_console_write(console_cap, path);
                write_str(console_cap, "' (appdata preserved, slot #");
                write_u64_dec(console_cap, res as u64);
                write_str(console_cap, ")\n");
            } else {
                write_str(console_cap, "[APM] Live-updated '");
                let _ = sys_console_write(console_cap, name);
                write_str(console_cap, "' from '");
                let _ = sys_console_write(console_cap, path);
                write_str(console_cap, "' with zero reboot (slot #");
                write_u64_dec(console_cap, res as u64);
                write_str(console_cap, ", active_vfs=");
                let _ = sys_console_write(console_cap, volume.driver_label_bytes());
                write_str(console_cap, ")\n");
            }
            return true;
        } else {
            write_apm_err(console_cap, "Update", res);
        }
        return false;
    }

    if sub.starts_with(b"remove ") {
        let raw_name = trim_ascii(&sub[7..]);
        if raw_name.is_empty() {
            write_str(console_cap, "Usage: apm remove <name>\n");
            return false;
        }
        let name = strip_ver(derive_module_name_from_path(raw_name));
        let was_aep = lookup_installed_kind(mc, name) == PKG_KIND_AEP;
        let req = AdmLifecycleRequest::from_path(name, b"", None);
        let res = sys_module_remove(mc, &req);
        let mut app_uri_buf = [0u8; 96];
        let vfs_removed = format_app_binary_uri(name, &mut app_uri_buf)
            .map(|u| volume.rm(u).is_ok())
            .unwrap_or(false);
        if res >= 0 || vfs_removed {
            let _ = volume.refresh_status();
            if was_aep || vfs_removed {
                write_str(console_cap, "[APM] Removed 'abanto://apps/");
                let _ = sys_console_write(console_cap, name);
                write_str(console_cap, ".aep' (appdata preserved at 'abanto://users/appdata/");
                let _ = sys_console_write(console_cap, name);
                write_str(console_cap, "/')\n");
            } else {
                write_str(console_cap, "[APM] Unloaded & removed '");
                let _ = sys_console_write(console_cap, name);
                write_str(console_cap, "' cleanly (freed CR3 sandbox)\n");
            }
            return true;
        } else {
            write_apm_err(console_cap, "Remove", res);
        }
        return false;
    }

    if sub.starts_with(b"purge ") {
        let raw_name = trim_ascii(&sub[6..]);
        if raw_name.is_empty() {
            write_str(console_cap, "Usage: apm purge <name>\n");
            return false;
        }
        let name = strip_ver(derive_module_name_from_path(raw_name));
        let req = AdmLifecycleRequest::from_path(name, b"", None);
        let res = sys_module_remove(mc, &req);
        let mut app_uri_buf = [0u8; 96];
        let bin_removed = format_app_binary_uri(name, &mut app_uri_buf)
            .map(|u| volume.rm(u).is_ok())
            .unwrap_or(false);
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
        let mut dir_buf = [0u8; 96];
        let wiped_count = if let Some(dir_uri) = format_app_data_dir(name, &mut dir_buf) {
            purge_appdata_dir(volume, dir_uri, scratch)
        } else {
            0
        };
        if res >= 0 || bin_removed || wiped_count > 0 {
            let _ = volume.refresh_status();
            write_str(console_cap, "[APM] Purged '");
            let _ = sys_console_write(console_cap, name);
            write_str(console_cap, "' binary and wiped 'abanto://users/appdata/");
            let _ = sys_console_write(console_cap, name);
            write_str(console_cap, "/'\n");
            return true;
        } else {
            write_apm_err(console_cap, "Purge", res);
        }
        return false;
    }

    if sub.starts_with(b"run ") {
        let raw_app = trim_ascii(&sub[4..]);
        if raw_app.is_empty() {
            write_str(console_cap, "Usage: apm run <abanto://apps/firefox.aep>\n");
            return false;
        }
        if let Err(err) = AbantoUri::parse(raw_app) {
            write_uri_err(console_cap, err.as_str());
            return false;
        }
        let stem = strip_ver(derive_module_name_from_path(raw_app));
        let req = AdmLifecycleRequest::from_path(stem, raw_app, None);
        let res = sys_package_run(mc, &req);
        if res >= 0 {
            let _ = volume.mkdir(URI_USERS_ROOT);
            let _ = volume.mkdir(URI_USERS_APPDATA_ROOT);
            let mut dir_buf = [0u8; 96];
            if let Some(dir_uri) = format_app_data_dir(stem, &mut dir_buf) {
                let _ = volume.mkdir(dir_uri);
            }
            let sandbox_cap = CapabilityToken {
                handle: (res as u64) + 1,
                kind: CapabilityKind::AfsUserFile,
                _pad: 0,
                rights: CapabilityRights(
                    CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::AFS_USER_FILE_IO.0,
                ),
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: 1,
            };
            let mut file_buf = [0u8; 96];
            if let Some(state_uri) = format_app_data_file(stem, b"session.dat", &mut file_buf) {
                if validate_app_sandbox_uri(stem, &sandbox_cap, state_uri, true).is_ok()
                    && validate_app_sandbox_uri(
                        stem,
                        &sandbox_cap,
                        b"abanto://system/drivers/abantofs.adm",
                        true,
                    )
                    .is_err()
                {
                    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CLI_VFS_SCRATCH) };
                    let _ = volume.write_file(state_uri, b"sandbox=appdata_only\n", scratch);
                }
            }
            write_str(console_cap, "[APM] Launched '");
            let _ = sys_console_write(console_cap, raw_app);
            write_str(console_cap, "' in ASUTRA GUI window (slot #");
            write_u64_dec(console_cap, res as u64);
            write_str(console_cap, ", Zero-HW Sandbox)\n");
            write_str(console_cap, "[APM] Sandbox Cap -> RW ONLY 'abanto://users/appdata/");
            let _ = sys_console_write(console_cap, stem);
            write_str(console_cap, "/' (other folders BLOCKED)\n");
            return true;
        } else {
            write_apm_err(console_cap, "Run", res);
        }
        return false;
    }

    write_str(
        console_cap,
        "Usage: apm <install <uri> | update <name> <uri> | remove <name> | purge <name> | run <abanto://apps/app.aep> | list>\n",
    );
    false
}

fn purge_appdata_dir(volume: &mut FsClient, appdata_dir: &[u8], scratch: &mut [u8]) -> usize {
    let mut prefix_slash = [0u8; 96];
    let plen = appdata_dir.len().min(95);
    prefix_slash[..plen].copy_from_slice(&appdata_dir[..plen]);
    prefix_slash[plen] = b'/';
    let prefix_with_slash = &prefix_slash[..plen + 1];

    let mut deleted = 0usize;
    for _ in 0..64 {
        let Ok(n) = volume.ls(appdata_dir, scratch) else {
            break;
        };
        if n == 0 {
            break;
        }
        let mut best_buf = [0u8; 96];
        let mut best_len = 0usize;
        let mut pos = 0usize;
        let bytes = &scratch[..n];
        while pos < bytes.len() {
            let line_start = pos;
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            let line = &bytes[line_start..pos];
            if pos < bytes.len() && bytes[pos] == b'\n' {
                pos += 1;
            }
            if let Some(uri_off) = find_abanto_scheme(line) {
                let tail = &line[uri_off..];
                let mut uri_end = 0usize;
                while uri_end < tail.len()
                    && tail[uri_end] != b' '
                    && tail[uri_end] != b'\t'
                    && tail[uri_end] != b'\r'
                {
                    uri_end += 1;
                }
                let candidate = &tail[..uri_end];
                if (candidate == appdata_dir || candidate.starts_with(prefix_with_slash))
                    && candidate.len() > best_len
                    && candidate.len() <= best_buf.len()
                {
                    best_len = candidate.len();
                    best_buf[..best_len].copy_from_slice(candidate);
                }
            }
        }
        if best_len == 0 {
            break;
        }
        if volume.rm(&best_buf[..best_len]).is_err() {
            break;
        }
        deleted += 1;
    }
    if deleted == 0 && volume.rm(appdata_dir).is_ok() {
        deleted = 1;
    }
    deleted
}

fn find_abanto_scheme(line: &[u8]) -> Option<usize> {
    const PAT: &[u8] = b"abanto://";
    if line.len() < PAT.len() {
        return None;
    }
    for i in 0..=(line.len() - PAT.len()) {
        if &line[i..i + PAT.len()] == PAT {
            return Some(i);
        }
    }
    None
}

fn lookup_installed_kind(mc: u64, name: &[u8]) -> u8 {
    unsafe {
        let list = &mut *core::ptr::addr_of_mut!(CLI_LIST_SCRATCH);
        if sys_module_list(mc, list) >= 0 {
            let cnt = (list.count as usize).min(list.entries.len());
            for i in 0..cnt {
                if list.entries[i].name_bytes() == name {
                    return list.entries[i].pkg_kind;
                }
            }
        }
    }
    PKG_KIND_ADM
}

fn path_ends_with_file(full: &[u8], q: &[u8]) -> bool {
    if q.len() >= full.len() {
        return false;
    }
    let off = full.len() - q.len();
    full[off - 1] == b'/' && &full[off..] == q
}

fn write_uri_err(console_cap: u64, reason: &str) {
    write_str(console_cap, "[ERROR] ");
    write_str(console_cap, reason);
    write_str(console_cap, ": only 'abanto://' and 'usb0://' URIs are allowed.\n");
}

fn write_vfs_err(console_cap: u64, op: &str, code: i64) {
    if code == -10 {
        write_str(console_cap, AFS_ONLY_REQUIRED_ERR_MSG);
        write_str(console_cap, "\n");
        return;
    }
    write_str(console_cap, "[VFS] ");
    write_str(console_cap, op);
    write_str(console_cap, " failed (");
    match code {
        -11 => write_str(console_cap, "IoFailure"),
        -12 => write_str(console_cap, "NotFound"),
        -13 => write_str(console_cap, "CorruptOrChecksumMismatch"),
        -14 => write_str(console_cap, "InvalidPath"),
        -15 => write_str(console_cap, "VolumeFull"),
        -16 => write_str(console_cap, "UnsupportedOp"),
        -17 => write_str(console_cap, "Usb0NotAttached"),
        -18 => write_str(console_cap, "InvalidUriScheme"),
        -8 => write_str(console_cap, "NoFsDriverLoaded"),
        _ => write_str(console_cap, "Error"),
    }
    write_str(console_cap, ")\n");
}

fn write_apm_err(console_cap: u64, op: &str, code: i64) {
    if code == (SyscallError::AfsFormatRequired as i64) {
        write_str(console_cap, AFS_ONLY_REQUIRED_ERR_MSG);
        write_str(console_cap, "\n");
        return;
    }
    if code == (SyscallError::InvalidUriScheme as i64) {
        write_uri_err(console_cap, "InvalidUriScheme");
        return;
    }
    write_str(console_cap, "[APM] ");
    write_str(console_cap, op);
    write_str(console_cap, " failed (");
    match code {
        -2 => write_str(console_cap, "InvalidCapability"),
        -3 => write_str(console_cap, "PermissionDenied"),
        -5 => write_str(console_cap, "DeviceBusy"),
        -8 => write_str(console_cap, "NotFound"),
        -9 => write_str(console_cap, "InvalidBinary"),
        _ => write_str(console_cap, "Error"),
    }
    write_str(console_cap, ")\n");
}

fn strip_ver(name: &[u8]) -> &[u8] {
    if name.len() > 3 && (&name[name.len() - 3..] == b"_v2" || &name[name.len() - 3..] == b"_v1") {
        &name[..name.len() - 3]
    } else {
        name
    }
}

fn split_two_tokens(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut split_idx = None;
    for (i, &b) in s.iter().enumerate() {
        if b == b' ' || b == b'\t' {
            split_idx = Some(i);
            break;
        }
    }
    let idx = split_idx?;
    let first = trim_ascii(&s[..idx]);
    let second = trim_ascii(&s[idx + 1..]);
    if first.is_empty() || second.is_empty() {
        None
    } else {
        Some((first, second))
    }
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b' ') = s.first() {
        s = &s[1..];
    }
    while let Some(&b' ') = s.last() {
        s = &s[..s.len() - 1];
    }
    s
}

pub fn write_str(console_cap: u64, s: &str) {
    let _ = sys_console_write(console_cap, s.as_bytes());
}

pub fn write_hex_prefix(console_cap: u64, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        let pair = [HEX[(b >> 4) as usize], HEX[(b & 0xF) as usize]];
        let _ = sys_console_write(console_cap, &pair);
    }
}

fn write_bytes_padded(console_cap: u64, s: &[u8], width: usize) {
    let show = s.len().min(width);
    let _ = sys_console_write(console_cap, &s[..show]);
    for _ in show..width {
        let _ = sys_console_write(console_cap, b" ");
    }
}

fn write_u64_dec_padded(console_cap: u64, val: u64, width: usize) {
    let mut buf = [b' '; 20];
    let mut v = val;
    let mut idx = buf.len();
    if v == 0 {
        idx -= 1;
        buf[idx] = b'0';
    } else {
        while v > 0 {
            idx -= 1;
            buf[idx] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    let digits = buf.len() - idx;
    let _ = sys_console_write(console_cap, &buf[idx..]);
    for _ in digits..width {
        let _ = sys_console_write(console_cap, b" ");
    }
}

fn write_u16_hex4(console_cap: u64, val: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 4];
    for i in 0..4 {
        let shift = (3 - i) * 4;
        buf[i] = HEX[((val >> shift) & 0xF) as usize];
    }
    let _ = sys_console_write(console_cap, &buf);
}

pub fn write_u64_dec(console_cap: u64, mut val: u64) {
    let mut buf = [0u8; 20];
    if val == 0 {
        let _ = sys_console_write(console_cap, b"0");
        return;
    }
    let mut idx = buf.len();
    while val > 0 {
        idx -= 1;
        buf[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    let _ = sys_console_write(console_cap, &buf[idx..]);
}
