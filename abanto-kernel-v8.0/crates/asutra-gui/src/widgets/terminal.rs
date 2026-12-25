//! Asutra Terminal Widget (`#![no_std]`)
//!
//! Real-time keyboard CLI over `abanto://` & `usb0://` VFS, `apm`, `afs`, `netstat`, `ping`, `curl`, and `PowerControl`.

use abanto_abi::capability::{CapabilityKind, CapabilityRights, CapabilityToken};
use abanto_abi::handoff::HardwareInventoryHeader;
use abanto_abi::module_lifecycle::{
    derive_module_name_from_path, detect_package_kind, format_app_binary_uri, format_app_data_file,
    validate_app_sandbox_uri, AbantoUri, AdmLifecycleRequest, PKG_KIND_AEP, POWER_MODE_OFF,
    POWER_MODE_RESTART, POWER_MODE_SLEEP, URI_ABANTO_ROOT,
};
use abanto_abi::net_socket::{BbrPhase, NetSocketOp, NetSocketRequest};
use abanto_abi::syscall::{
    sys_module_install, sys_module_remove, sys_module_update, sys_net_poll, sys_net_send,
    sys_package_run,
};

use crate::core::{split_two_tokens, strip_ver_suffix, trim_ascii, GuiVfsClient, LineFmt};
use crate::input::KeyAction;
use crate::widgets::{
    active_list_ref, dispatch_power_action, ensure_app_sandbox_dirs, launch_chrome_window,
    refresh_adm_state, split_url_host_path, CHROME_NET_SCRATCH, VFS_SCRATCH,
};
use crate::window::{term_mut, win_ref, TermState, WindowKind, WindowManager};

#[allow(clippy::too_many_arguments)]
pub fn handle_terminal_key(
    win_slot: usize,
    action: KeyAction,
    wm: &mut WindowManager,
    volume: &mut GuiVfsClient,
    hw: &HardwareInventoryHeader,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let ti = win_ref(win_slot).term_idx;
    if ti < 0 {
        return;
    }
    let term_idx = ti as usize;
    let term = term_mut(term_idx);

    match action {
        KeyAction::Char(b) => {
            if term.input_len < term.input.len() {
                term.input[term.input_len] = b;
                term.input_len += 1;
            }
        }
        KeyAction::Backspace => {
            if term.input_len > 0 {
                term.input_len -= 1;
            }
        }
        KeyAction::Up => {
            if term.last_cmd_len > 0 {
                let n = term.last_cmd_len;
                term.input[..n].copy_from_slice(&term.last_cmd[..n]);
                term.input_len = n;
            }
        }
        KeyAction::PageUp => {
            let max_scroll = term.count.saturating_sub(14);
            term.scroll_up = (term.scroll_up + 3).min(max_scroll);
        }
        KeyAction::PageDown => {
            term.scroll_up = term.scroll_up.saturating_sub(3);
        }
        KeyAction::Enter => {
            let mut cmd_copy = [0u8; 128];
            let cmd_len = term.input_len;
            cmd_copy[..cmd_len].copy_from_slice(&term.input[..cmd_len]);

            let mut echo = LineFmt::new();
            echo.push_str("abanto://> ");
            echo.push_bytes(&cmd_copy[..cmd_len]);
            term.push_line(echo.as_bytes());

            let trimmed = trim_ascii(&cmd_copy[..cmd_len]);
            if !trimmed.is_empty() {
                let tl = trimmed.len();
                term.last_cmd[..tl].copy_from_slice(trimmed);
                term.last_cmd_len = tl;
            }
            term.input_len = 0;

            execute_terminal_cmd(
                term_idx,
                trimmed,
                wm,
                volume,
                hw,
                mod_cap,
                power_cap,
                net_sock_cap,
            );
        }
        _ => {}
    }
}

pub fn handle_terminal_scroll(win_slot: usize, wheel: i8) {
    let ti = win_ref(win_slot).term_idx;
    if ti < 0 {
        return;
    }
    let term = term_mut(ti as usize);
    if wheel > 0 {
        let max_scroll = term.count.saturating_sub(14);
        term.scroll_up = (term.scroll_up + 2).min(max_scroll);
    } else if wheel < 0 {
        term.scroll_up = term.scroll_up.saturating_sub(2);
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_terminal_cmd(
    term_idx: usize,
    cmd: &[u8],
    wm: &mut WindowManager,
    volume: &mut GuiVfsClient,
    hw: &HardwareInventoryHeader,
    mod_cap: Option<u64>,
    power_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let term = term_mut(term_idx);
    if cmd.is_empty() {
        return;
    }

    if cmd == b"clear" || cmd == b"cls" {
        term.head = 0;
        term.count = 0;
        term.scroll_up = 0;
        return;
    }

    if cmd == b"help" {
        term.push_line(b"Commands:");
        term.push_line(b"  help | clear | status | netstat | ping <host> | curl <url>");
        term.push_line(b"  restart | off | sleep | afs status | afs format <disk>");
        term.push_line(b"  ls [abanto:// | usb0://] | cat <uri> | mkdir <uri>");
        term.push_line(b"  write <uri> <text> | rm <uri> | scrub | gc");
        term.push_line(b"  snapshot [name] | history | rollback <epoch|name>");
        term.push_line(b"  apm list | apm install <uri> | apm update <name> <uri>");
        term.push_line(b"  apm remove <name> | apm purge <name> | apm run <uri>");
        return;
    }

    if cmd == b"status" {
        let _ = volume.refresh_status();
        let mut f = LineFmt::new();
        f.push_str("SMP=");
        f.push_u64(hw.online_cpu_count as u64);
        f.push_str(" RAM=");
        f.push_u64(hw.total_usable_ram_bytes / (1024 * 1024));
        f.push_str("MiB VFS=");
        let lbl = volume.driver_label_bytes();
        if lbl.is_empty() {
            f.push_str("unmounted");
        } else {
            f.push_bytes(lbl);
        }
        f.push_str(" epoch=");
        f.push_u64(volume.active_epoch);
        term.push_line(f.as_bytes());

        let mut f2 = LineFmt::new();
        f2.push_str("inodes=");
        f2.push_u64(volume.inode_count as u64);
        f2.push_str(" snaps=");
        f2.push_u64(volume.snap_count as u64);
        f2.push_str(" healed=");
        f2.push_u64(volume.healed_count as u64);
        f2.push_str(" merkle=");
        f2.push_hex_bytes(&volume.merkle_root[..6]);
        term.push_line(f2.as_bytes());
        return;
    }

    if cmd == b"restart" || cmd == b"reboot" {
        dispatch_power_action(power_cap, volume, POWER_MODE_RESTART, wm);
        term.push_line(b"[POWER] Restart signal dispatched (acpi_power.adm).");
        return;
    }
    if cmd == b"off" || cmd == b"shutdown" {
        dispatch_power_action(power_cap, volume, POWER_MODE_OFF, wm);
        term.push_line(b"[POWER] Shutdown signal dispatched (acpi_power.adm).");
        return;
    }
    if cmd == b"sleep" {
        term.push_line(b"[POWER] Entering Sleep (move mouse or press key to wake)...");
        dispatch_power_action(power_cap, volume, POWER_MODE_SLEEP, wm);
        term.push_line(b"[POWER] Resumed from Sleep.");
        return;
    }

    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };

    if cmd == b"afs" || cmd == b"afs status" || cmd.starts_with(b"afs verify ") {
        let disk = if cmd.starts_with(b"afs verify ") {
            trim_ascii(&cmd[11..])
        } else {
            b"nvme0".as_slice()
        };
        match volume.verify_disk(disk, scratch) {
            Ok(n) => term.push_multiline(&scratch[..n]),
            Err(_) => term.push_line(b"[ERROR] AbantoFS v24 format required! Run 'afs format disk0'."),
        }
        return;
    }

    if cmd == b"afs format" || cmd.starts_with(b"afs format ") {
        let disk = if cmd.starts_with(b"afs format ") {
            trim_ascii(&cmd[11..])
        } else {
            b"disk0".as_slice()
        };
        match volume.format_disk(disk, scratch) {
            Ok(n) => term.push_multiline(&scratch[..n]),
            Err(e) => push_err_line(term, "afs format", e),
        }
        return;
    }

    if cmd == b"ls" || cmd.starts_with(b"ls ") {
        let uri = if cmd == b"ls" { URI_ABANTO_ROOT } else { trim_ascii(&cmd[3..]) };
        if let Err(err) = AbantoUri::parse(uri) {
            push_uri_err_line(term, err.as_str());
            return;
        }
        match volume.ls(uri, scratch) {
            Ok(0) => term.push_line(b"(empty)"),
            Ok(n) => term.push_multiline(&scratch[..n]),
            Err(e) => push_err_line(term, "ls", e),
        }
        return;
    }

    if cmd.starts_with(b"cat ") {
        let uri = trim_ascii(&cmd[4..]);
        if let Err(err) = AbantoUri::parse(uri) {
            push_uri_err_line(term, err.as_str());
            return;
        }
        match volume.cat(uri, scratch) {
            Ok(0) => term.push_line(b"(empty file)"),
            Ok(n) => term.push_multiline(&scratch[..n.min(1024)]),
            Err(e) => push_err_line(term, "cat", e),
        }
        return;
    }

    if cmd.starts_with(b"mkdir ") {
        let uri = trim_ascii(&cmd[6..]);
        if let Err(err) = AbantoUri::parse(uri) {
            push_uri_err_line(term, err.as_str());
            return;
        }
        match volume.mkdir(uri) {
            Ok(()) => {
                let mut f = LineFmt::new();
                f.push_str("[VFS] mkdir OK (epoch=");
                f.push_u64(volume.active_epoch);
                f.push_str(")");
                term.push_line(f.as_bytes());
            }
            Err(e) => push_err_line(term, "mkdir", e),
        }
        return;
    }

    if cmd.starts_with(b"write ") {
        let rest = trim_ascii(&cmd[6..]);
        let Some((uri, text)) = split_two_tokens(rest) else {
            term.push_line(b"Usage: write <abanto://path> <text>");
            return;
        };
        if let Err(err) = AbantoUri::parse(uri) {
            push_uri_err_line(term, err.as_str());
            return;
        }
        match volume.write_file(uri, text, scratch) {
            Ok(()) => {
                let mut f = LineFmt::new();
                f.push_str("[VFS] AEAD CoW write OK (epoch=");
                f.push_u64(volume.active_epoch);
                f.push_str(")");
                term.push_line(f.as_bytes());
            }
            Err(e) => push_err_line(term, "write", e),
        }
        return;
    }

    if cmd.starts_with(b"rm ") {
        let uri = trim_ascii(&cmd[3..]);
        if let Err(err) = AbantoUri::parse(uri) {
            push_uri_err_line(term, err.as_str());
            return;
        }
        match volume.rm(uri) {
            Ok(()) => {
                let mut f = LineFmt::new();
                f.push_str("[VFS] rm OK (epoch=");
                f.push_u64(volume.active_epoch);
                f.push_str(")");
                term.push_line(f.as_bytes());
            }
            Err(e) => push_err_line(term, "rm", e),
        }
        return;
    }

    if cmd == b"snap" || cmd == b"snapshot" || cmd.starts_with(b"snapshot ") {
        let name = if cmd.starts_with(b"snapshot ") {
            trim_ascii(&cmd[9..])
        } else {
            b"manual".as_slice()
        };
        match volume.snapshot(name) {
            Ok(()) => {
                let mut f = LineFmt::new();
                f.push_str("[VFS] Snapshot '");
                f.push_bytes(name);
                f.push_str("' epoch=");
                f.push_u64(volume.active_epoch);
                term.push_line(f.as_bytes());
            }
            Err(e) => push_err_line(term, "snapshot", e),
        }
        return;
    }

    if cmd == b"history" {
        match volume.list_snaps(scratch) {
            Ok(0) => term.push_line(b"[TIME-TRAVEL] No snapshots yet."),
            Ok(n) => term.push_multiline(&scratch[..n]),
            Err(e) => push_err_line(term, "history", e),
        }
        return;
    }

    if cmd.starts_with(b"rollback ") {
        let arg = trim_ascii(&cmd[9..]);
        match volume.rollback(arg) {
            Ok(()) => {
                let mut f = LineFmt::new();
                f.push_str("[TIME-TRAVEL] Rolled back to '");
                f.push_bytes(arg);
                f.push_str("' epoch=");
                f.push_u64(volume.active_epoch);
                term.push_line(f.as_bytes());
            }
            Err(e) => push_err_line(term, "rollback", e),
        }
        return;
    }

    if cmd == b"scrub" {
        match volume.scrub(scratch) {
            Ok(n) => term.push_multiline(&scratch[..n]),
            Err(e) => push_err_line(term, "scrub", e),
        }
        return;
    }

    if cmd == b"gc" {
        match volume.gc(scratch) {
            Ok(n) => term.push_multiline(&scratch[..n]),
            Err(e) => push_err_line(term, "gc", e),
        }
        return;
    }

    if cmd == b"netstat" {
        execute_terminal_netstat(term, net_sock_cap);
        return;
    }

    if cmd == b"ping" || cmd.starts_with(b"ping ") {
        let host = if cmd.starts_with(b"ping ") {
            trim_ascii(&cmd[5..])
        } else {
            b"abanto.local".as_slice()
        };
        execute_terminal_ping(term, net_sock_cap, host);
        return;
    }

    if cmd == b"curl" || cmd.starts_with(b"curl ") {
        let url = if cmd.starts_with(b"curl ") {
            trim_ascii(&cmd[5..])
        } else {
            b"https://abanto.local/".as_slice()
        };
        execute_terminal_curl(term, net_sock_cap, url);
        return;
    }

    if cmd == b"apm" || cmd.starts_with(b"apm ") {
        let sub = if cmd == b"apm" { b"list".as_slice() } else { trim_ascii(&cmd[4..]) };
        execute_terminal_apm(term, sub, wm, volume, mod_cap, net_sock_cap);
        return;
    }

    term.push_line(b"Unknown command. Type 'help'.");
}

fn push_ipv4(f: &mut LineFmt, ip: [u8; 4]) {
    f.push_u64(ip[0] as u64);
    f.push_str(".");
    f.push_u64(ip[1] as u64);
    f.push_str(".");
    f.push_u64(ip[2] as u64);
    f.push_str(".");
    f.push_u64(ip[3] as u64);
}

fn execute_terminal_netstat(term: &mut TermState, net_sock_cap: Option<u64>) {
    let Some(nc) = net_sock_cap else {
        term.push_line(b"[NET] NetSocketEndpoint capability not granted.");
        return;
    };
    let mut req = NetSocketRequest::new(NetSocketOp::Netstat);
    if sys_net_poll(nc, &mut req) < 0 {
        term.push_line(b"[NET] netstack.adm unavailable (apm install abanto://samples/netstack.adm)");
        return;
    }
    term.push_line(b"[NETSTAT] netstack.adm (ADM8 id=212, Ring-3 Zero-Copy DMA)");
    let mut f = LineFmt::new();
    f.push_str("  IPv4=");
    push_ipv4(&mut f, req.local_ipv4);
    f.push_str(" GW=");
    push_ipv4(&mut f, req.gateway_ipv4);
    f.push_str(" DNS=");
    push_ipv4(&mut f, req.dns_ipv4);
    term.push_line(f.as_bytes());
    let mut f2 = LineFmt::new();
    f2.push_str("  TX=");
    f2.push_u64(req.tx_packets);
    f2.push_str(" RX=");
    f2.push_u64(req.rx_packets);
    f2.push_str(" RTT=");
    f2.push_u64(req.rtt_us as u64);
    f2.push_str("us CWND=");
    f2.push_u64(req.cwnd_bytes as u64);
    f2.push_str(" BBR=");
    f2.push_str(match req.bbr_phase {
        x if x == BbrPhase::Drain as u8 => "Drain",
        x if x == BbrPhase::ProbeBw as u8 => "ProbeBW",
        x if x == BbrPhase::ProbeRtt as u8 => "ProbeRTT",
        _ => "Startup",
    });
    term.push_line(f2.as_bytes());
}

fn execute_terminal_ping(term: &mut TermState, net_sock_cap: Option<u64>, host: &[u8]) {
    let Some(nc) = net_sock_cap else {
        term.push_line(b"[PING] NetSocketEndpoint capability not granted.");
        return;
    };
    let mut req = NetSocketRequest::new(NetSocketOp::Ping);
    req.set_host(host);
    if sys_net_send(nc, &mut req) < 0 {
        term.push_line(b"[PING] netstack.adm unavailable.");
        return;
    }
    let mut f = LineFmt::new();
    f.push_str("PING ");
    f.push_bytes(host);
    f.push_str(" (");
    push_ipv4(&mut f, req.peer_ip.as_v4());
    f.push_str("): 64B ttl=64 time=");
    f.push_u64(req.rtt_us as u64);
    f.push_str("us");
    term.push_line(f.as_bytes());
}

fn execute_terminal_curl(term: &mut TermState, net_sock_cap: Option<u64>, url: &[u8]) {
    let Some(nc) = net_sock_cap else {
        term.push_line(b"[CURL] NetSocketEndpoint capability not granted.");
        return;
    };
    let (host, path, port, tls) = split_url_host_path(url);
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CHROME_NET_SCRATCH) };
    let mut req = NetSocketRequest::new(NetSocketOp::HttpFetch);
    req.set_host(host);
    req.set_path(path);
    req.port = port;
    req.tls_version = if tls { 13 } else { 0 };
    req.alpn_proto = if tls { 2 } else { 1 };
    req.data_ptr = scratch.as_mut_ptr() as u64;
    req.data_cap = scratch.len() as u32;
    if sys_net_send(nc, &mut req) < 0 {
        term.push_line(b"[CURL] Fetch failed (load netstack.adm first).");
        return;
    }
    let mut f = LineFmt::new();
    f.push_str("[CURL] HTTP ");
    f.push_u64(req.http_status as u64);
    f.push_str(" tls=");
    f.push_str(if req.tls_version == 13 { "1.3" } else { "plain" });
    f.push_str(" alpn=");
    f.push_str(match req.alpn_proto {
        3 => "h3",
        2 => "h2",
        _ => "h1",
    });
    f.push_str(" bytes=");
    f.push_u64(req.bytes_transferred as u64);
    term.push_line(f.as_bytes());
    let show = (req.bytes_transferred as usize).min(480).min(scratch.len());
    if show > 0 {
        term.push_multiline(&scratch[..show]);
    }
}

fn execute_terminal_apm(
    term: &mut TermState,
    sub: &[u8],
    wm: &mut WindowManager,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let Some(mc) = mod_cap else {
        term.push_line(b"[APM] ModuleManager capability missing.");
        return;
    };

    if sub.is_empty() || sub == b"list" {
        refresh_adm_state(Some(mc));
        let act = active_list_ref();
        let cnt = (act.count as usize).min(act.entries.len());
        let mut hdr = LineFmt::new();
        hdr.push_str("[APM] Active Packages (");
        hdr.push_u64(cnt as u64);
        hdr.push_str("):");
        term.push_line(hdr.as_bytes());
        for i in 0..cnt {
            let e = &act.entries[i];
            let mut line = LineFmt::new();
            line.push_str("  [");
            line.push_str(if e.pkg_kind == PKG_KIND_AEP { "AEP" } else { "ADM" });
            line.push_str("] #");
            line.push_u64(e.module_id as u64);
            line.push_str(" ");
            line.push_padded(e.name_bytes(), 14);
            line.push_str(" v");
            line.push_u64(e.driver_rev as u64);
            line.push_str(" ");
            line.push_u64(e.mapped_bytes / 1024);
            line.push_str("K ");
            if e.pkg_kind == PKG_KIND_AEP {
                line.push_str(if e.running != 0 { "RUN" } else { "APP" });
            } else {
                line.push_str("ACT");
            }
            term.push_line(line.as_bytes());
        }
        return;
    }

    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };

    if sub.starts_with(b"install ") {
        let path = trim_ascii(&sub[8..]);
        if let Err(err) = AbantoUri::parse(path) {
            push_uri_err_line(term, err.as_str());
            return;
        }
        let stem = strip_ver_suffix(derive_module_name_from_path(path));
        let local_len = volume.cat(path, scratch).ok().filter(|&n| n >= 32);
        let kind_guess = local_len
            .map(|n| detect_package_kind(&scratch[..n]))
            .unwrap_or(0);
        let res = {
            let req = AdmLifecycleRequest::from_path(stem, path, local_len.map(|n| &scratch[..n]));
            sys_module_install(mc, &req)
        };
        if res >= 0 {
            if kind_guess == PKG_KIND_AEP || path.ends_with(b".aep") {
                ensure_app_sandbox_dirs(stem, local_len, scratch, volume);
            }
            refresh_adm_state(Some(mc));
            let mut f = LineFmt::new();
            f.push_str("[APM] Installed ");
            f.push_bytes(stem);
            f.push_str(" into slot #");
            f.push_u64(res as u64);
            term.push_line(f.as_bytes());
        } else {
            push_err_line(term, "apm install", res);
        }
        return;
    }

    if sub.starts_with(b"update ") {
        let Some((raw_name, path)) = split_two_tokens(&sub[7..]) else {
            term.push_line(b"Usage: apm update <name> <uri>");
            return;
        };
        if let Err(err) = AbantoUri::parse(path) {
            push_uri_err_line(term, err.as_str());
            return;
        }
        let name = strip_ver_suffix(derive_module_name_from_path(raw_name));
        let local_len = volume.cat(path, scratch).ok().filter(|&n| n >= 32);
        let req = AdmLifecycleRequest::from_path(name, path, local_len.map(|n| &scratch[..n]));
        let res = sys_module_update(mc, &req);
        if res >= 0 {
            refresh_adm_state(Some(mc));
            let mut f = LineFmt::new();
            f.push_str("[APM] Live-updated ");
            f.push_bytes(name);
            f.push_str(" (slot #");
            f.push_u64(res as u64);
            f.push_str(")");
            term.push_line(f.as_bytes());
        } else {
            push_err_line(term, "apm update", res);
        }
        return;
    }

    if sub.starts_with(b"remove ") || sub.starts_with(b"purge ") {
        let is_purge = sub.starts_with(b"purge ");
        let raw_name = trim_ascii(if is_purge { &sub[6..] } else { &sub[7..] });
        let name = strip_ver_suffix(derive_module_name_from_path(raw_name));
        let req = AdmLifecycleRequest::from_path(name, b"", None);
        let res = sys_module_remove(mc, &req);
        let mut app_uri_buf = [0u8; 96];
        let vfs_rm = format_app_binary_uri(name, &mut app_uri_buf)
            .map(|u| volume.rm(u).is_ok())
            .unwrap_or(false);
        if res >= 0 || vfs_rm {
            refresh_adm_state(Some(mc));
            let mut f = LineFmt::new();
            f.push_str(if is_purge { "[APM] Purged " } else { "[APM] Removed " });
            f.push_bytes(name);
            term.push_line(f.as_bytes());
        } else {
            push_err_line(term, "apm remove", res);
        }
        return;
    }

    if sub.starts_with(b"run ") {
        let uri = trim_ascii(&sub[4..]);
        if let Err(err) = AbantoUri::parse(uri) {
            push_uri_err_line(term, err.as_str());
            return;
        }
        let stem = strip_ver_suffix(derive_module_name_from_path(uri));
        let req = AdmLifecycleRequest::from_path(stem, uri, None);
        let res = sys_package_run(mc, &req);
        if res >= 0 {
            ensure_app_sandbox_dirs(stem, None, scratch, volume);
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
                if validate_app_sandbox_uri(stem, &sandbox_cap, state_uri, true).is_ok() {
                    let _ = volume.write_file(state_uri, b"sandbox=appdata_only\n", scratch);
                }
            }
            refresh_adm_state(Some(mc));
            if stem == b"chrome" {
                launch_chrome_window(wm, b"https://abanto.local/", volume, Some(mc), net_sock_cap);
            } else {
                let _ = wm.spawn_window(
                    if stem == b"firefox" {
                        WindowKind::Firefox
                    } else if stem == b"videoplayer" {
                        WindowKind::VideoPlayer
                    } else {
                        WindowKind::ExternalAep
                    },
                    Some(uri),
                    Some(stem),
                );
            }
            let mut f = LineFmt::new();
            f.push_str("[APM] Launched ");
            f.push_bytes(stem);
            f.push_str(".aep window (slot #");
            f.push_u64(res as u64);
            f.push_str(")");
            term.push_line(f.as_bytes());
        } else {
            push_err_line(term, "apm run", res);
        }
        return;
    }

    term.push_line(b"Usage: apm <list | install <uri> | update <name> <uri> | remove <name> | run <uri>>");
}

fn push_uri_err_line(term: &mut TermState, msg: &str) {
    let mut f = LineFmt::new();
    f.push_str("[ERROR] ");
    f.push_str(msg);
    f.push_str(" (use abanto:// or usb0://)");
    term.push_line(f.as_bytes());
}

fn push_err_line(term: &mut TermState, op: &str, code: i64) {
    let mut f = LineFmt::new();
    f.push_str("[ERR] ");
    f.push_str(op);
    f.push_str(" code=");
    f.push_u64((-code) as u64);
    term.push_line(f.as_bytes());
}
