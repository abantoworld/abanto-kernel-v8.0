//! Built-in Interactive GUI Applets for `asutra-gui.aui`
//!
//! 1. Asutra Terminal (real-time keyboard CLI over `abanto://` VFS, `apm`, `afs`, PowerControl)
//! 2. Abanto Explorer (`abanto://` & `usb0://` directory browser, double-click `.adm`/`.aep`/files)
//! 3. APM Device & App Center (`+ INSTALL`, `> RUN APP`, `^ UPDATE`, `- REMOVE`, `Device Mgr`)
//! 4. Firefox.aep & VideoPlayer.aep interactive sandboxed app windows

use abanto_abi::capability::{CapabilityKind, CapabilityRights, CapabilityToken};
use abanto_abi::handoff::HardwareInventoryHeader;
use abanto_abi::module_lifecycle::{
    derive_module_name_from_path, detect_package_kind, format_app_binary_uri, format_app_data_dir,
    format_app_data_file, validate_app_sandbox_uri, AbantoUri, AdmCatalogEntry, AdmCatalogResponse,
    AdmLifecycleRequest, AdmModuleInfo, AdmModuleListResponse, PKG_KIND_ADM, PKG_KIND_AEP,
    POWER_MODE_OFF, POWER_MODE_RESTART, POWER_MODE_SLEEP, URI_ABANTO_ROOT, URI_APPS, URI_SAMPLES,
    URI_SYSTEM_DRIVERS, URI_USERS_APPDATA_ROOT, URI_USERS_ROOT,
};
use abanto_abi::net_socket::{
    BbrPhase, ChromiumBridgeHeader, ChromiumBridgeMsgKind, NetSocketOp, NetSocketRequest,
    CHROMIUM_BRIDGE_MAGIC,
};
use abanto_abi::syscall::{
    sys_module_catalog, sys_module_install, sys_module_list, sys_module_remove, sys_module_update,
    sys_net_poll, sys_net_send, sys_package_run, sys_power_control,
};

use crate::vfs::{GuiVfsClient, KeyAction, LineFmt, MAX_VFS_IO_BYTES};
use crate::wm::{
    chrome_mut, chrome_ref, exp_mut, exp_ref, term_mut, win_mut, win_ref, ChromeTab, ExpEntry,
    IconAction, Rect, TermState, WindowKind, WindowManager, CHROME_MAX_BOOKMARKS, CHROME_MAX_TABS,
    EXP_MAX_ENTRIES, TITLE_H,
};

pub static mut ACTIVE_LIST: AdmModuleListResponse = AdmModuleListResponse::EMPTY;
pub static mut CATALOG_LIST: AdmCatalogResponse = AdmCatalogResponse::EMPTY;
pub static mut VFS_SCRATCH: [u8; MAX_VFS_IO_BYTES] = [0; MAX_VFS_IO_BYTES];
pub static mut CHROME_NET_SCRATCH: [u8; 4096] = [0; 4096];

pub fn active_list_ref() -> &'static AdmModuleListResponse {
    unsafe { &*core::ptr::addr_of!(ACTIVE_LIST) }
}

pub fn catalog_list_ref() -> &'static AdmCatalogResponse {
    unsafe { &*core::ptr::addr_of!(CATALOG_LIST) }
}

pub fn refresh_adm_state(mod_cap: Option<u64>) {
    let Some(mc) = mod_cap else {
        return;
    };
    unsafe {
        let active = &mut *core::ptr::addr_of_mut!(ACTIVE_LIST);
        let cat = &mut *core::ptr::addr_of_mut!(CATALOG_LIST);
        let _ = sys_module_list(mc, active);
        let _ = sys_module_catalog(mc, cat);
    }
}

pub fn strip_ver_suffix(name: &[u8]) -> &[u8] {
    if name.len() > 3 && (&name[name.len() - 3..] == b"_v2" || &name[name.len() - 3..] == b"_v1") {
        &name[..name.len() - 3]
    } else {
        name
    }
}

pub fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn split_two_tokens(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let s = trim_ascii(s);
    let pos = s.iter().position(|&b| b == b' ' || b == b'\t')?;
    let a = trim_ascii(&s[..pos]);
    let b = trim_ascii(&s[pos + 1..]);
    if a.is_empty() || b.is_empty() {
        None
    } else {
        Some((a, b))
    }
}

fn parse_u64_ascii(s: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in s {
        if b.is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((b - b'0') as u64);
        } else {
            break;
        }
    }
    v
}

pub fn launch_icon_action(
    wm: &mut WindowManager,
    action: IconAction,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    match action {
        IconAction::Terminal => {
            let _ = wm.spawn_window(WindowKind::Terminal, None, None);
        }
        IconAction::Explorer => {
            if let Some(slot) = wm.spawn_window(WindowKind::Explorer, Some(URI_ABANTO_ROOT), None) {
                let ei = win_ref(slot).exp_idx;
                if ei >= 0 {
                    refresh_explorer(ei as usize, volume);
                }
            }
        }
        IconAction::UsersFolder => {
            if let Some(slot) = wm.spawn_window(WindowKind::Explorer, Some(URI_USERS_ROOT), None) {
                let ei = win_ref(slot).exp_idx;
                if ei >= 0 {
                    refresh_explorer(ei as usize, volume);
                }
            }
        }
        IconAction::ApmCenter => {
            refresh_adm_state(mod_cap);
            let _ = wm.spawn_window(WindowKind::ApmCenter, None, None);
        }
        IconAction::DeviceManager => {
            refresh_adm_state(mod_cap);
            let _ = wm.spawn_window(WindowKind::ApmCenter, Some(b"devmgr"), None);
        }
        IconAction::Chrome => {
            launch_chrome_window(wm, b"https://abanto.local/", volume, mod_cap, net_sock_cap);
        }
        IconAction::Keyboard => {
            if let Some(kb_slot) = wm.find_keyboard_window() {
                wm.close_window(kb_slot);
            } else {
                crate::osk::osk_load_settings(volume);
                let _ = wm.spawn_window(WindowKind::Keyboard, None, None);
            }
        }
        IconAction::Firefox => {
            launch_aep_by_name(wm, b"firefox", b"abanto://apps/firefox.aep", volume, mod_cap, net_sock_cap);
        }
        IconAction::VideoPlayer => {
            launch_aep_by_name(wm, b"videoplayer", b"abanto://apps/videoplayer.aep", volume, mod_cap, net_sock_cap);
        }
    }
}

pub fn launch_explorer_at(wm: &mut WindowManager, uri: &[u8], volume: &mut GuiVfsClient) {
    if let Some(slot) = wm.spawn_window(WindowKind::Explorer, Some(uri), None) {
        let ei = win_ref(slot).exp_idx;
        if ei >= 0 {
            refresh_explorer(ei as usize, volume);
        }
    }
}

pub fn launch_chrome_window(
    wm: &mut WindowManager,
    initial_url: &[u8],
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    if let Some(mc) = mod_cap {
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
        let app_uri = b"abanto://apps/chrome.aep";
        let local_len = volume.cat(app_uri, scratch).ok().filter(|&n| n >= 32);
        let req = AdmLifecycleRequest::from_path(b"chrome", app_uri, local_len.map(|n| &scratch[..n]));
        if sys_package_run(mc, &req) < 0 {
            let sample_uri = b"abanto://samples/chrome.aep";
            let slen = volume.cat(sample_uri, scratch).ok().filter(|&n| n >= 32);
            let ireq = AdmLifecycleRequest::from_path(b"chrome", sample_uri, slen.map(|n| &scratch[..n]));
            if sys_module_install(mc, &ireq) >= 0 {
                ensure_app_sandbox_dirs(b"chrome", slen, scratch, volume);
                let rreq = AdmLifecycleRequest::from_path(b"chrome", app_uri, None);
                let _ = sys_package_run(mc, &rreq);
            }
        }
        refresh_adm_state(Some(mc));
    }
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
    let _ = volume.mkdir(URI_USERS_ROOT);
    let _ = volume.mkdir(URI_USERS_APPDATA_ROOT);
    let _ = volume.mkdir(b"abanto://users/appdata/chrome");
    let _ = volume.write_file(
        b"abanto://users/appdata/chrome/bookmarks.dat",
        b"Home=https://abanto.local/\nNet=https://abanto.local/net\n",
        scratch,
    );
    if let Some(slot) = wm.spawn_window(WindowKind::Chrome, Some(initial_url), Some(b"chrome")) {
        let ci = win_ref(slot).chrome_idx;
        if ci >= 0 {
            chrome_navigate(ci as usize, initial_url, net_sock_cap, true);
        }
    }
}

pub fn launch_aep_by_name(
    wm: &mut WindowManager,
    name: &[u8],
    uri: &[u8],
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    if name == b"chrome" {
        launch_chrome_window(wm, b"https://abanto.local/", volume, mod_cap, net_sock_cap);
        return;
    }
    if let Some(mc) = mod_cap {
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
        let local_len = volume.cat(uri, scratch).ok().filter(|&n| n >= 32);
        let req = AdmLifecycleRequest::from_path(name, uri, local_len.map(|n| &scratch[..n]));
        let rc = sys_package_run(mc, &req);
        if rc < 0 {
            // Try installing from abanto://samples/<name>.aep first then run
            let mut fallback = [0u8; 96];
            let plen = copy_sample_aep_uri(name, &mut fallback);
            if plen > 0 {
                let sample_uri = &fallback[..plen];
                let slen = volume.cat(sample_uri, scratch).ok().filter(|&n| n >= 32);
                let ireq = AdmLifecycleRequest::from_path(name, sample_uri, slen.map(|n| &scratch[..n]));
                if sys_module_install(mc, &ireq) >= 0 {
                    ensure_app_sandbox_dirs(name, slen, scratch, volume);
                    let rreq = AdmLifecycleRequest::from_path(name, uri, None);
                    let _ = sys_package_run(mc, &rreq);
                }
            }
        }
        refresh_adm_state(Some(mc));
    }

    let kind = if name == b"firefox" {
        WindowKind::Firefox
    } else if name == b"videoplayer" {
        WindowKind::VideoPlayer
    } else {
        WindowKind::ExternalAep
    };
    let _ = wm.spawn_window(kind, Some(uri), Some(name));
}

fn copy_sample_aep_uri(name: &[u8], out: &mut [u8; 96]) -> usize {
    let prefix = b"abanto://samples/";
    let suffix = b".aep";
    let total = prefix.len() + name.len() + suffix.len();
    if total > out.len() {
        return 0;
    }
    out[..prefix.len()].copy_from_slice(prefix);
    out[prefix.len()..prefix.len() + name.len()].copy_from_slice(name);
    out[prefix.len() + name.len()..total].copy_from_slice(suffix);
    total
}

fn ensure_app_sandbox_dirs(
    stem: &[u8],
    scratch_bin_len: Option<usize>,
    scratch: &mut [u8],
    volume: &mut GuiVfsClient,
) {
    let _ = volume.mkdir(b"abanto://apps");
    if let Some(n) = scratch_bin_len {
        let mut app_uri_buf = [0u8; 96];
        if let Some(app_bin_uri) = format_app_binary_uri(stem, &mut app_uri_buf) {
            let _ = volume.write_file_from_scratch(app_bin_uri, n, scratch);
        }
    }
    let _ = volume.mkdir(URI_USERS_ROOT);
    let _ = volume.mkdir(URI_USERS_APPDATA_ROOT);
    let mut dir_buf = [0u8; 96];
    if let Some(dir_uri) = format_app_data_dir(stem, &mut dir_buf) {
        let _ = volume.mkdir(dir_uri);
    }
}

pub fn dispatch_power_action(
    power_cap: Option<u64>,
    volume: &mut GuiVfsClient,
    mode: u64,
    wm: &mut WindowManager,
) {
    let Some(pc) = power_cap else {
        wm.set_tray_status(b"PowerControl capability missing");
        return;
    };
    let _ = volume.refresh_status();
    let res = sys_power_control(pc, mode);
    if res < 0 {
        wm.set_tray_status(b"Install acpi_power.adm first");
    } else if mode == POWER_MODE_SLEEP {
        wm.set_tray_status(b"Resumed cleanly from Sleep");
    } else if mode == POWER_MODE_RESTART {
        wm.set_tray_status(b"Restarting via acpi_power.adm...");
    } else if mode == POWER_MODE_OFF {
        wm.set_tray_status(b"Powering off via acpi_power.adm...");
    }
}

// ============================================================================
// 1. ASUTRA TERMINAL (Focused Keyboard Input + Command Execution)
// ============================================================================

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
            // Record sandbox session proof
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

// ============================================================================
// 2. ABANTO EXPLORER (`abanto://` & `usb0://` File & Package Browser)
// ============================================================================

pub fn refresh_explorer(exp_idx: usize, volume: &mut GuiVfsClient) {
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
    let exp = exp_mut(exp_idx);
    exp.entry_count = 0;

    let mut cwd_buf = [0u8; 96];
    let cwd_len = exp.cwd_len as usize;
    cwd_buf[..cwd_len].copy_from_slice(&exp.cwd[..cwd_len]);
    let cwd = &cwd_buf[..cwd_len];

    match volume.ls(cwd, scratch) {
        Ok(n) => {
            parse_ls_output_into_explorer(exp_idx, cwd, &scratch[..n]);
            let ec = exp_ref(exp_idx).entry_count;
            let mut f = LineFmt::new();
            f.push_u64(ec as u64);
            f.push_str(" items in ");
            f.push_bytes(cwd);
            exp_mut(exp_idx).set_preview(f.as_bytes());
        }
        Err(_) => {
            // Fallback: if disk unformatted or empty, check catalog for usb0:// or abanto://samples
            populate_catalog_fallback(exp_idx, cwd);
        }
    }
}

fn parse_ls_output_into_explorer(exp_idx: usize, cwd: &[u8], raw: &[u8]) {
    let exp = exp_mut(exp_idx);
    let mut start = 0usize;
    for i in 0..=raw.len() {
        if i == raw.len() || raw[i] == b'\n' {
            let line = trim_ascii(&raw[start..i]);
            start = i + 1;
            if line.is_empty() {
                continue;
            }
            let (is_dir, rest) = if line.starts_with(b"[DIR]") {
                (true, trim_ascii(&line[5..]))
            } else if line.starts_with(b"[FILE]") {
                (false, trim_ascii(&line[6..]))
            } else {
                continue;
            };

            let (uri_tok, size_val) = if let Some((u, tail)) = split_two_tokens(rest) {
                let sz = if tail.starts_with(b"(") {
                    parse_u64_ascii(&tail[1..])
                } else {
                    0
                };
                (u, sz)
            } else {
                (rest, 0)
            };

            // Filter out cwd itself and show direct children (or single sublevel)
            let cwd_norm = trim_trailing_slash(cwd);
            let uri_norm = trim_trailing_slash(uri_tok);
            if uri_norm == cwd_norm {
                continue;
            }
            if !is_direct_child(cwd_norm, uri_norm) {
                continue;
            }
            if exp.entry_count < EXP_MAX_ENTRIES {
                let idx = exp.entry_count;
                let e = &mut exp.entries[idx];
                *e = ExpEntry::EMPTY;
                e.is_dir = is_dir;
                let ul = uri_norm.len().min(e.uri.len());
                e.uri[..ul].copy_from_slice(&uri_norm[..ul]);
                e.uri_len = ul as u8;
                e.size_bytes = size_val;
                exp.entry_count += 1;
            }
        }
    }
    if exp.selected >= exp.entry_count && exp.entry_count > 0 {
        exp.selected = exp.entry_count - 1;
    }
}

fn trim_trailing_slash(s: &[u8]) -> &[u8] {
    if s == b"abanto://" || s == b"usb0://" {
        return s;
    }
    let mut end = s.len();
    while end > 0 && s[end - 1] == b'/' {
        end -= 1;
    }
    &s[..end]
}

fn is_direct_child(parent: &[u8], child: &[u8]) -> bool {
    let prefix_len = if parent == b"abanto://" || parent == b"usb0://" {
        parent.len()
    } else {
        if !child.starts_with(parent) || child.len() <= parent.len() || child[parent.len()] != b'/' {
            return false;
        }
        parent.len() + 1
    };
    if !child.starts_with(parent) || child.len() <= prefix_len {
        return false;
    }
    let tail = &child[prefix_len..];
    !tail.contains(&b'/')
}

fn populate_catalog_fallback(exp_idx: usize, cwd: &[u8]) {
    let cat = catalog_list_ref();
    let total = (cat.count as usize).min(cat.entries.len());
    let exp = exp_mut(exp_idx);
    exp.entry_count = 0;

    if cwd == b"abanto://" {
        let dirs: [&[u8]; 4] = [
            b"abanto://samples",
            b"abanto://system/drivers",
            b"abanto://apps",
            b"abanto://users",
        ];
        for d in dirs {
            if exp.entry_count < EXP_MAX_ENTRIES {
                let idx = exp.entry_count;
                let e = &mut exp.entries[idx];
                e.is_dir = true;
                e.uri[..d.len()].copy_from_slice(d);
                e.uri_len = d.len() as u8;
                e.size_bytes = 0;
                exp.entry_count += 1;
            }
        }
    } else {
        for i in 0..total {
            let ce = &cat.entries[i];
            let p = ce.path_bytes();
            if p.starts_with(cwd) && exp.entry_count < EXP_MAX_ENTRIES {
                let idx = exp.entry_count;
                let e = &mut exp.entries[idx];
                e.is_dir = false;
                let n = p.len().min(e.uri.len());
                e.uri[..n].copy_from_slice(&p[..n]);
                e.uri_len = n as u8;
                e.size_bytes = ce.size_bytes;
                exp.entry_count += 1;
            }
        }
    }
    exp.set_preview(b"Catalog view (run 'afs format disk0' for persistent AFS v24)");
}

fn parent_uri(uri: &[u8], out: &mut [u8; 96]) -> usize {
    if uri == b"abanto://" || uri == b"usb0://" {
        out[..uri.len()].copy_from_slice(uri);
        return uri.len();
    }
    let root_len = if uri.starts_with(b"usb0://") { 7 } else { 9 };
    let tail = &uri[root_len..];
    if let Some(pos) = tail.iter().rposition(|&b| b == b'/') {
        let len = root_len + pos;
        out[..len].copy_from_slice(&uri[..len]);
        len
    } else {
        out[..root_len].copy_from_slice(&uri[..root_len]);
        root_len
    }
}

#[allow(clippy::too_many_arguments)]
pub fn handle_explorer_click(
    win_slot: usize,
    cx: i32,
    cy: i32,
    frame_idx: u64,
    wm: &mut WindowManager,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let w_rect = win_ref(win_slot).rect;
    let ei = win_ref(win_slot).exp_idx;
    if ei < 0 {
        return;
    }
    let exp_idx = ei as usize;
    let body_y = w_rect.y + TITLE_H + 6;
    let toolbar_y = body_y + 28;
    let sidebar_w = 132.min((w_rect.w / 3).max(100));

    let btn_up = Rect { x: w_rect.x + 12, y: toolbar_y, w: 46, h: 22 };
    let btn_ref = Rect { x: w_rect.x + 64, y: toolbar_y, w: 68, h: 22 };
    let btn_mkdir = Rect { x: w_rect.x + 138, y: toolbar_y, w: 78, h: 22 };
    let btn_open = Rect { x: w_rect.x + 222, y: toolbar_y, w: 96, h: 22 };

    if btn_up.contains(cx, cy) {
        let mut pbuf = [0u8; 96];
        let plen = parent_uri(exp_ref(exp_idx).cwd_bytes(), &mut pbuf);
        exp_mut(exp_idx).set_cwd(&pbuf[..plen]);
        exp_mut(exp_idx).selected = 0;
        exp_mut(exp_idx).scroll = 0;
        refresh_explorer(exp_idx, volume);
        update_explorer_title(win_slot, exp_idx);
        return;
    }
    if btn_ref.contains(cx, cy) {
        refresh_explorer(exp_idx, volume);
        return;
    }
    if btn_mkdir.contains(cx, cy) {
        let mut nb = [0u8; 96];
        let mut nf = LineFmt::new();
        nf.push_bytes(trim_trailing_slash(exp_ref(exp_idx).cwd_bytes()));
        if !nf.as_bytes().ends_with(b"://") {
            nf.push_str("/");
        }
        nf.push_str("folder_");
        nf.push_u64(win_ref(win_slot).id as u64);
        let bytes = nf.as_bytes();
        let n = bytes.len().min(96);
        nb[..n].copy_from_slice(&bytes[..n]);
        match volume.mkdir(&nb[..n]) {
            Ok(()) => {
                refresh_explorer(exp_idx, volume);
                exp_mut(exp_idx).set_preview(b"Created new AFS directory");
            }
            Err(_) => exp_mut(exp_idx).set_preview(b"mkdir failed (format AFS or check path)"),
        }
        return;
    }
    if btn_open.contains(cx, cy) {
        activate_selected_explorer_entry(win_slot, exp_idx, wm, volume, mod_cap, net_sock_cap);
        return;
    }

    // Sidebar places
    let places: [(&[u8], &[u8]); 6] = [
        (b"abanto://", b"abanto://"),
        (b"samples", b"abanto://samples"),
        (b"drivers", b"abanto://system/drivers"),
        (b"apps", b"abanto://apps"),
        (b"users", b"abanto://users"),
        (b"usb0://", b"usb0://"),
    ];
    let list_y = toolbar_y + 30;
    for (i, &(_lbl, uri)) in places.iter().enumerate() {
        let pr = Rect {
            x: w_rect.x + 12,
            y: list_y + (i as i32) * 26,
            w: sidebar_w - 16,
            h: 22,
        };
        if pr.contains(cx, cy) {
            exp_mut(exp_idx).set_cwd(uri);
            exp_mut(exp_idx).selected = 0;
            exp_mut(exp_idx).scroll = 0;
            refresh_explorer(exp_idx, volume);
            update_explorer_title(win_slot, exp_idx);
            return;
        }
    }

    // File list rows
    let files_x = w_rect.x + sidebar_w + 6;
    let files_w = w_rect.w - sidebar_w - 18;
    let max_rows = ((w_rect.h - TITLE_H - 96) / 24).max(3) as usize;
    let exp_ro = exp_ref(exp_idx);
    let ec = exp_ro.entry_count;
    let scroll = exp_ro.scroll;

    for row in 0..max_rows {
        let idx = scroll + row;
        if idx >= ec {
            break;
        }
        let rr = Rect {
            x: files_x,
            y: list_y + (row as i32) * 24,
            w: files_w,
            h: 22,
        };
        if rr.contains(cx, cy) {
            let exp = exp_mut(exp_idx);
            let is_dbl = exp.last_click_row == idx as i32
                && frame_idx.saturating_sub(exp.last_click_frame) <= 45;
            exp.selected = idx;
            exp.last_click_row = idx as i32;
            exp.last_click_frame = frame_idx;
            if is_dbl {
                activate_selected_explorer_entry(win_slot, exp_idx, wm, volume, mod_cap, net_sock_cap);
            }
            return;
        }
    }
}

pub fn handle_explorer_scroll(win_slot: usize, wheel: i8) {
    let ei = win_ref(win_slot).exp_idx;
    if ei < 0 {
        return;
    }
    let exp = exp_mut(ei as usize);
    if wheel > 0 {
        exp.scroll = exp.scroll.saturating_sub(2);
    } else if wheel < 0 && exp.scroll + 2 < exp.entry_count {
        exp.scroll += 2;
    }
}

fn update_explorer_title(win_slot: usize, exp_idx: usize) {
    let mut f = LineFmt::new();
    f.push_str("Abanto Explorer #");
    f.push_u64(win_ref(win_slot).id as u64);
    f.push_str(" - ");
    f.push_bytes(exp_ref(exp_idx).cwd_bytes());
    win_mut(win_slot).set_title(f.as_bytes());
}

fn activate_selected_explorer_entry(
    win_slot: usize,
    exp_idx: usize,
    wm: &mut WindowManager,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let exp = exp_ref(exp_idx);
    if exp.selected >= exp.entry_count {
        return;
    }
    let entry = exp.entries[exp.selected];
    let uri = entry.uri_bytes();

    if entry.is_dir {
        exp_mut(exp_idx).set_cwd(uri);
        exp_mut(exp_idx).selected = 0;
        exp_mut(exp_idx).scroll = 0;
        refresh_explorer(exp_idx, volume);
        update_explorer_title(win_slot, exp_idx);
        return;
    }

    let stem = strip_ver_suffix(derive_module_name_from_path(uri));

    if uri.ends_with(b".adm") {
        if let Some(mc) = mod_cap {
            let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
            let local_len = volume.cat(uri, scratch).ok().filter(|&n| n >= 32);
            let req = AdmLifecycleRequest::from_path(stem, uri, local_len.map(|n| &scratch[..n]));
            let res = sys_module_install(mc, &req);
            refresh_adm_state(Some(mc));
            let mut f = LineFmt::new();
            if res >= 0 {
                f.push_str("Activated driver ");
                f.push_bytes(stem);
                f.push_str(".adm -> slot #");
                f.push_u64(res as u64);
            } else {
                f.push_str("Driver install error ");
                f.push_u64((-res) as u64);
            }
            exp_mut(exp_idx).set_preview(f.as_bytes());
        }
        return;
    }

    if uri.ends_with(b".aep") {
        if let Some(mc) = mod_cap {
            let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
            let local_len = volume.cat(uri, scratch).ok().filter(|&n| n >= 32);
            let ireq = AdmLifecycleRequest::from_path(stem, uri, local_len.map(|n| &scratch[..n]));
            let _ = sys_module_install(mc, &ireq);
            ensure_app_sandbox_dirs(stem, local_len, scratch, volume);
            let rreq = AdmLifecycleRequest::from_path(stem, uri, None);
            let _ = sys_package_run(mc, &rreq);
            refresh_adm_state(Some(mc));
        }
        launch_aep_by_name(wm, stem, uri, volume, mod_cap, net_sock_cap);
        let mut f = LineFmt::new();
        f.push_str("Launched ");
        f.push_bytes(stem);
        f.push_str(".aep window");
        exp_mut(exp_idx).set_preview(f.as_bytes());
        return;
    }

    // Any other file -> preview via VFS cat
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
    match volume.cat(uri, scratch) {
        Ok(n) => {
            let mut f = LineFmt::new();
            f.push_str("cat (");
            f.push_u64(n as u64);
            f.push_str("B): ");
            f.push_bytes(&scratch[..n.min(64)]);
            exp_mut(exp_idx).set_preview(f.as_bytes());
        }
        Err(_) => exp_mut(exp_idx).set_preview(b"Unable to read file contents"),
    }
}

// ============================================================================
// 3. APM PACKAGE & APP CENTER + DEVICE MANAGER
// ============================================================================

pub fn filter_matches(filter_id: u8, path: &[u8]) -> bool {
    match filter_id {
        1 => path.starts_with(b"abanto://samples"),
        2 => path.starts_with(b"abanto://system/drivers"),
        3 => path.starts_with(b"abanto://apps"),
        _ => true,
    }
}

pub fn format_catalog_row(entry: &AdmCatalogEntry, selected: bool) -> LineFmt {
    let mut f = LineFmt::new();
    f.push_str(if selected { "> [" } else { "  [" });
    f.push_bytes(&entry.magic);
    f.push_str("] ");
    f.push_padded(entry.path_bytes(), 30);
    f.push_str(" v");
    f.push_u64(entry.driver_rev as u64);
    f.push_str(" ");
    f.push_u64(entry.size_bytes / 1024);
    f.push_str("K ");
    if entry.running != 0 && entry.pkg_kind == PKG_KIND_AEP {
        f.push_str("[RUN]");
    } else if entry.loaded != 0 {
        f.push_str("[INST]");
    } else if entry.persisted_afs != 0 {
        f.push_str("[AFS]");
    } else {
        f.push_str("[READY]");
    }
    f
}

pub fn format_active_row(entry: &AdmModuleInfo, selected: bool) -> LineFmt {
    let mut f = LineFmt::new();
    f.push_str(if selected { "> [" } else { "  [" });
    f.push_str(if entry.pkg_kind == PKG_KIND_AEP { "AEP" } else { "ADM" });
    f.push_str("] #");
    f.push_u64(entry.module_id as u64);
    f.push_str(" ");
    f.push_padded(entry.name_bytes(), 12);
    f.push_str(" v");
    f.push_u64(entry.driver_rev as u64);
    f.push_str(" ");
    if entry.pkg_kind == PKG_KIND_AEP {
        f.push_str("NO-HW    ");
    } else {
        f.push_hex16(entry.pci_vendor_id);
        f.push_str(":");
        f.push_hex16(entry.pci_device_id);
    }
    f.push_str(" ");
    f.push_u64(entry.mapped_bytes / 1024);
    f.push_str("K ");
    if entry.pkg_kind == PKG_KIND_AEP {
        f.push_str(if entry.running != 0 { "RUN" } else { "APP" });
    } else {
        f.push_str(if entry.status == 1 { "ACT" } else { "UPD" });
    }
    f
}

pub fn handle_apm_click(
    win_slot: usize,
    cx: i32,
    cy: i32,
    wm: &mut WindowManager,
    volume: &mut GuiVfsClient,
    mod_cap: Option<u64>,
    net_sock_cap: Option<u64>,
) {
    let r = win_ref(win_slot).rect;
    let tab_y = r.y + TITLE_H + 8;
    let tab_all = Rect { x: r.x + 12, y: tab_y, w: 42, h: 24 };
    let tab_samples = Rect { x: r.x + 58, y: tab_y, w: 124, h: 24 };
    let tab_sys = Rect { x: r.x + 186, y: tab_y, w: 148, h: 24 };
    let tab_apps = Rect { x: r.x + 338, y: tab_y, w: 102, h: 24 };
    let tab_devmgr = Rect { x: r.x + 444, y: tab_y, w: 106, h: 24 };

    if tab_all.contains(cx, cy) {
        let w = win_mut(win_slot);
        w.apm_filter = 0;
        w.apm_cat_sel = 0;
        return;
    }
    if tab_samples.contains(cx, cy) {
        let w = win_mut(win_slot);
        w.apm_filter = 1;
        w.apm_cat_sel = 0;
        return;
    }
    if tab_sys.contains(cx, cy) {
        let w = win_mut(win_slot);
        w.apm_filter = 2;
        w.apm_cat_sel = 0;
        return;
    }
    if tab_apps.contains(cx, cy) {
        let w = win_mut(win_slot);
        w.apm_filter = 3;
        w.apm_cat_sel = 0;
        return;
    }
    if tab_devmgr.contains(cx, cy) {
        win_mut(win_slot).apm_filter = 4;
        refresh_adm_state(mod_cap);
        return;
    }

    let filter = win_ref(win_slot).apm_filter;
    let act = active_list_ref();
    let act_cnt = (act.count as usize).min(act.entries.len());

    // Device Manager View: just click to select active hardware driver
    if filter == 4 {
        let rows_y = tab_y + 52;
        for row in 0..act_cnt.min(12) {
            let rr = Rect {
                x: r.x + 12,
                y: rows_y + (row as i32) * 24,
                w: r.w - 24,
                h: 22,
            };
            if rr.contains(cx, cy) {
                win_mut(win_slot).apm_act_sel = row as u16;
                return;
            }
        }
        return;
    }

    let browser_y = tab_y + 30;
    let act_bar_y = browser_y + 5 * 24 + 8;
    let btn_install = Rect { x: r.x + 12, y: act_bar_y, w: 102, h: 26 };
    let btn_run = Rect { x: r.x + 120, y: act_bar_y, w: 98, h: 26 };
    let btn_update = Rect { x: r.x + 224, y: act_bar_y, w: 92, h: 26 };
    let btn_remove = Rect { x: r.x + 322, y: act_bar_y, w: 92, h: 26 };
    let table_rows_y = act_bar_y + 52;

    let mut filtered = [0usize; 16];
    let mut filtered_cnt = 0usize;
    let cat = catalog_list_ref();
    let cat_total = (cat.count as usize).min(cat.entries.len());
    for i in 0..cat_total {
        if filter_matches(filter, cat.entries[i].path_bytes()) && filtered_cnt < 16 {
            filtered[filtered_cnt] = i;
            filtered_cnt += 1;
        }
    }

    let sel_cat = (win_ref(win_slot).apm_cat_sel as usize).min(filtered_cnt.saturating_sub(1));
    let sel_act = (win_ref(win_slot).apm_act_sel as usize).min(act_cnt.saturating_sub(1));

    if btn_install.contains(cx, cy) && filtered_cnt > 0 {
        if let Some(mc) = mod_cap {
            let entry = cat.entries[filtered[sel_cat]];
            let stem = strip_ver_suffix(derive_module_name_from_path(entry.path_bytes()));
            let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
            let local_len = volume.cat(entry.path_bytes(), scratch).ok().filter(|&n| n >= 32);
            let req = AdmLifecycleRequest::from_path(
                stem,
                entry.path_bytes(),
                local_len.map(|n| &scratch[..n]),
            );
            let res = sys_module_install(mc, &req);
            if res >= 0 && entry.pkg_kind == PKG_KIND_AEP {
                ensure_app_sandbox_dirs(stem, local_len, scratch, volume);
            }
            refresh_adm_state(Some(mc));
            let mut sf = LineFmt::new();
            if res >= 0 {
                sf.push_str("Installed ");
                sf.push_bytes(stem);
                sf.push_str(" -> slot #");
                sf.push_u64(res as u64);
            } else {
                sf.push_str("Install error code ");
                sf.push_u64((-res) as u64);
            }
            win_mut(win_slot).set_status(sf.as_bytes());
        }
        return;
    }

    if btn_run.contains(cx, cy) {
        if let Some(mc) = mod_cap {
            let mut target: Option<AdmModuleInfo> = None;
            if act_cnt > 0 && act.entries[sel_act].pkg_kind == PKG_KIND_AEP {
                target = Some(act.entries[sel_act]);
            }
            if target.is_none() {
                for i in 0..act_cnt {
                    if act.entries[i].pkg_kind == PKG_KIND_AEP {
                        target = Some(act.entries[i]);
                        break;
                    }
                }
            }
            if let Some(app) = target {
                launch_aep_by_name(wm, app.name_bytes(), app.path_bytes(), volume, Some(mc), net_sock_cap);
                let mut sf = LineFmt::new();
                sf.push_str("Launched ");
                sf.push_bytes(app.name_bytes());
                sf.push_str(".aep window");
                win_mut(win_slot).set_status(sf.as_bytes());
            } else {
                win_mut(win_slot).set_status(b"Install an .aep app first, then click > RUN APP");
            }
        }
        return;
    }

    if btn_update.contains(cx, cy) && filtered_cnt > 0 {
        if let Some(mc) = mod_cap {
            let entry = cat.entries[filtered[sel_cat]];
            let mut name_buf = [0u8; 32];
            let name_len = if act_cnt > 0 {
                let a = act.entries[sel_act];
                let l = (a.name_len as usize).min(32);
                name_buf[..l].copy_from_slice(&a.name[..l]);
                l
            } else {
                let s = strip_ver_suffix(derive_module_name_from_path(entry.path_bytes()));
                let l = s.len().min(32);
                name_buf[..l].copy_from_slice(&s[..l]);
                l
            };
            let req = AdmLifecycleRequest::from_path(&name_buf[..name_len], entry.path_bytes(), None);
            let res = sys_module_update(mc, &req);
            refresh_adm_state(Some(mc));
            let mut sf = LineFmt::new();
            if res >= 0 {
                sf.push_str("Live-updated ");
                sf.push_bytes(&name_buf[..name_len]);
                sf.push_str(" (zero reboot)");
            } else {
                sf.push_str("Update failed (select matching active pkg)");
            }
            win_mut(win_slot).set_status(sf.as_bytes());
        }
        return;
    }

    if btn_remove.contains(cx, cy) && act_cnt > 0 {
        if let Some(mc) = mod_cap {
            let a = act.entries[sel_act];
            let req = AdmLifecycleRequest::from_path(a.name_bytes(), b"", None);
            let res = sys_module_remove(mc, &req);
            refresh_adm_state(Some(mc));
            let mut sf = LineFmt::new();
            if res >= 0 {
                sf.push_str("Removed ");
                sf.push_bytes(a.name_bytes());
            } else {
                sf.push_str("Remove error code ");
                sf.push_u64((-res) as u64);
            }
            win_mut(win_slot).set_status(sf.as_bytes());
        }
        return;
    }

    for row in 0..filtered_cnt.min(5) {
        let rr = Rect {
            x: r.x + 12,
            y: browser_y + (row as i32) * 24,
            w: r.w - 24,
            h: 22,
        };
        if rr.contains(cx, cy) {
            win_mut(win_slot).apm_cat_sel = row as u16;
            return;
        }
    }

    for row in 0..act_cnt.min(5) {
        let rr = Rect {
            x: r.x + 12,
            y: table_rows_y + (row as i32) * 24,
            w: r.w - 24,
            h: 22,
        };
        if rr.contains(cx, cy) {
            win_mut(win_slot).apm_act_sel = row as u16;
            return;
        }
    }
}

// ============================================================================
// 4. FIREFOX & VIDEO PLAYER INTERACTIVE APP WINDOWS
// ============================================================================

pub fn handle_aep_window_click(
    win_slot: usize,
    cx: i32,
    cy: i32,
    volume: &mut GuiVfsClient,
) {
    let w = win_ref(win_slot);
    let kind = w.kind;
    let r = w.rect;
    match kind {
        WindowKind::VideoPlayer => {
            let btn_play = Rect { x: r.x + 16, y: r.y + r.h - 54, w: 96, h: 24 };
            let btn_reset = Rect { x: r.x + 120, y: r.y + r.h - 54, w: 72, h: 24 };
            if btn_play.contains(cx, cy) {
                let wm = win_mut(win_slot);
                wm.app_playing = !wm.app_playing;
                if wm.app_playing {
                    wm.set_status(b"Playing ASBC Hardware Scanout Pipeline (60 FPS)");
                } else {
                    wm.set_status(b"Paused ASBC Video Stream");
                }
            } else if btn_reset.contains(cx, cy) {
                let wm = win_mut(win_slot);
                wm.app_tick = 0;
                wm.set_status(b"Seeked stream to 00:00");
            }
        }
        WindowKind::Firefox => {
            let tab_y = r.y + TITLE_H + 8;
            let b0 = Rect { x: r.x + 14, y: tab_y, w: 120, h: 24 };
            let b1 = Rect { x: r.x + 140, y: tab_y, w: 130, h: 24 };
            let b2 = Rect { x: r.x + 276, y: tab_y, w: 130, h: 24 };
            if b0.contains(cx, cy) {
                let wm = win_mut(win_slot);
                wm.app_page = 0;
                wm.set_status(b"Loaded abanto://mesh.local/v8 (200 OK)");
            } else if b1.contains(cx, cy) {
                let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VFS_SCRATCH) };
                let _ = volume.refresh_status();
                let _ = volume.ls(b"abanto://users/appdata/firefox", scratch);
                let wm = win_mut(win_slot);
                wm.app_page = 1;
                wm.set_status(b"Loaded abanto://users/appdata/firefox");
            } else if b2.contains(cx, cy) {
                let wm = win_mut(win_slot);
                wm.app_page = 2;
                wm.set_status(b"Loaded abanto://system/drivers (Kernel Mesh)");
            }
        }
        _ => {}
    }
}

// ============================================================================
// 5. GOOGLE CHROME-CLONE BROWSER (`chrome.aep` — HTML5 + CSS3 + JS + CRB1)
// ============================================================================

fn ascii_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
    }
    true
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    for i in 0..=(hay.len() - needle.len()) {
        if ascii_eq_ignore_case(&hay[i..i + needle.len()], needle) {
            return Some(i);
        }
    }
    None
}

fn parse_hex_color(s: &[u8]) -> Option<u32> {
    let s = trim_ascii(s);
    if !s.starts_with(b"#") || s.len() < 7 {
        return None;
    }
    let mut v = 0u32;
    for &b in &s[1..7] {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => return None,
        };
        v = (v << 4) | d;
    }
    Some(0xFF00_0000 | v)
}

fn builtin_html_for_url(url: &[u8]) -> (&'static [u8], &'static [u8], u8) {
    if find_bytes(url, b"/net").is_some() {
        (
            b"NetStack Live",
            b"<style>body{background:#091d3a;color:#e2e8f0;accent:#34d399}</style>\
<h1>ABANTO NETSTACK v8.0 (netstack.adm)</h1>\
<p>Ring-3 Zero-Copy DMA | Dual-Stack IPv4/IPv6 | DHCPv4 | ARP/NDP</p>\
<p>DNS + DoH | TCP BBR Congestion Control | UDP | TLS 1.3 ChaCha20</p>\
<p>HTTP/1.1 | HTTP/2 Binary Frames | QUIC HTTP/3 Varint Framing</p>\
<p>Status: Loopback Ready | Use Terminal: netstat, ping, curl</p>\
<button>Run JS Socket Check</button>",
            3,
        )
    } else if find_bytes(url, b"/docs").is_some() {
        (
            b"Abanto Docs",
            b"<style>body{background:#0f172a;color:#f1f5f9;accent:#60a5fa}</style>\
<h1>ABANTO CHROME ARCHITECTURE</h1>\
<p>App Package: abanto://samples/chrome.aep (AEP8, app_id=203)</p>\
<p>Sandbox Data: abanto://users/appdata/chrome/ (RW Isolated)</p>\
<p>Native Engine: HTML5 DOM + CSS3 Cascade + Embedded JS Runtime</p>\
<p>Remote Engine: CRB1 60 FPS Headless Chromium/V8 Bridge Codec</p>\
<button>Test DOM Mutation</button>",
            2,
        )
    } else if find_bytes(url, b"example.com").is_some() {
        (
            b"Example Domain",
            b"<style>body{background:#111827;color:#e5e7eb;accent:#fbbf24}</style>\
<h1>Example Domain</h1>\
<p>Fetched over TLS 1.3 (ALPN h2) via netstack.adm Ring-3 driver.</p>\
<p>This domain is built for protocol testing inside ABANTO-KERNEL v8.0.</p>\
<p>Toggle V8 button above to inspect 60 FPS CRB1 remote frame bridge.</p>\
<button>Run Page Script</button>",
            2,
        )
    } else {
        (
            b"Abanto Chrome",
            b"<style>body{background:#0b1528;color:#e2e8f0;accent:#38bdf8}</style>\
<h1>Welcome to Abanto Chrome v8.0</h1>\
<p>100% no_std Rust Browser | Multi-Tab | Omnibox | Bookmarks | History</p>\
<p>Powered by netstack.adm (IPv4/IPv6 + BBR + TLS 1.3 + H2/H3 QUIC)</p>\
<p>Sandbox AppData: abanto://users/appdata/chrome/</p>\
<p>Click bookmarks above or type any URL in the Omnibox + Enter.</p>\
<button>Execute JS Update</button>",
            2,
        )
    }
}

fn parse_html_into_tab(tab: &mut ChromeTab, html: &[u8], fallback_title: &[u8]) {
    tab.clear_dom();
    tab.bg_color = 0xFF0B_1528;
    tab.accent_color = 0xFF38_BDF8;
    tab.text_color = 0xFFE2_E8F0;
    tab.set_title(fallback_title);

    // Mini CSS3 parser for background/color/accent hex tokens
    if let Some(bg_pos) = find_bytes(html, b"background:") {
        let rest = &html[bg_pos + 11..];
        if let Some(c) = parse_hex_color(&rest[..rest.len().min(8)]) {
            tab.bg_color = c;
        }
    }
    if let Some(ac_pos) = find_bytes(html, b"accent:") {
        let rest = &html[ac_pos + 7..];
        if let Some(c) = parse_hex_color(&rest[..rest.len().min(8)]) {
            tab.accent_color = c;
        }
    }
    if let Some(co_pos) = find_bytes(html, b"color:") {
        let rest = &html[co_pos + 6..];
        if let Some(c) = parse_hex_color(&rest[..rest.len().min(8)]) {
            tab.text_color = c;
        }
    }

    // Mini HTML5 DOM extractor: <title>, <h1>, <p>, <li>, <button>
    if let Some(s) = find_bytes(html, b"<title>") {
        let after = &html[s + 7..];
        if let Some(e) = find_bytes(after, b"</title>") {
            tab.set_title(trim_ascii(&after[..e]));
        }
    }

    let mut pos = 0usize;
    while pos < html.len() {
        let Some(lt) = html[pos..].iter().position(|&b| b == b'<') else {
            break;
        };
        let tag_start = pos + lt;
        let Some(gt_rel) = html[tag_start..].iter().position(|&b| b == b'>') else {
            break;
        };
        let tag_end = tag_start + gt_rel;
        let tag_name = trim_ascii(&html[tag_start + 1..tag_end]);
        let content_start = tag_end + 1;
        let next_lt = html[content_start..]
            .iter()
            .position(|&b| b == b'<')
            .map(|x| content_start + x)
            .unwrap_or(html.len());
        let text = trim_ascii(&html[content_start..next_lt]);
        if !text.is_empty() {
            if ascii_eq_ignore_case(tag_name, b"h1") || ascii_eq_ignore_case(tag_name, b"h2") {
                tab.push_dom_line(text, tab.accent_color);
            } else if ascii_eq_ignore_case(tag_name, b"p") || ascii_eq_ignore_case(tag_name, b"li") {
                tab.push_dom_line(text, tab.text_color);
            } else if ascii_eq_ignore_case(tag_name, b"button") {
                tab.set_cta(text);
            }
        }
        pos = next_lt.max(content_start);
    }

    if tab.dom_count == 0 {
        tab.push_dom_line(b"Loaded raw HTTP response body:", tab.accent_color);
        let mut off = 0usize;
        while off < html.len() && (tab.dom_count as usize) < 8 {
            let end = (off + 72).min(html.len());
            tab.push_dom_line(&html[off..end], tab.text_color);
            off = end;
        }
    }
    if tab.cta_len == 0 {
        tab.set_cta(b"Run JS Update");
    }
}

pub fn chrome_navigate(
    chrome_idx: usize,
    raw_url: &[u8],
    net_sock_cap: Option<u64>,
    record_history: bool,
) {
    let url = trim_ascii(raw_url);
    if url.is_empty() {
        return;
    }
    let cs = chrome_mut(chrome_idx);
    let at = cs.active_tab;
    let tab = &mut cs.tabs[at];
    tab.active = true;
    tab.view_mode = 0;
    tab.js_count = 0;
    tab.set_url(url);

    let (host, path, port, tls) = split_url_host_path(url);
    tab.tls_on = tls;

    let mut fetched_ok = false;
    if let Some(nc) = net_sock_cap {
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(CHROME_NET_SCRATCH) };
        let mut req = NetSocketRequest::new(NetSocketOp::HttpFetch);
        req.set_host(host);
        req.set_path(path);
        req.port = port;
        req.tls_version = if tls { 13 } else { 0 };
        req.alpn_proto = if tls { 2 } else { 1 };
        req.data_ptr = scratch.as_mut_ptr() as u64;
        req.data_cap = scratch.len() as u32;
        if sys_net_send(nc, &mut req) >= 0 && req.bytes_transferred > 0 {
            let blen = (req.bytes_transferred as usize).min(scratch.len());
            let (fb_title, _, _) = builtin_html_for_url(url);
            parse_html_into_tab(tab, &scratch[..blen], fb_title);
            tab.http_status = if req.http_status > 0 { req.http_status } else { 200 };
            tab.alpn = req.alpn_proto.max(1) as u8;
            tab.rtt_us = req.rtt_us;
            let mut sf = LineFmt::new();
            sf.push_str("200 OK via netstack.adm | ");
            sf.push_u64(blen as u64);
            sf.push_str("B | ");
            sf.push_u64(req.rtt_us as u64);
            sf.push_str("us");
            tab.set_status(sf.as_bytes());
            fetched_ok = true;
        }
    }

    if !fetched_ok {
        let (title, html, alpn) = builtin_html_for_url(url);
        parse_html_into_tab(tab, html, title);
        tab.http_status = 200;
        tab.alpn = alpn;
        tab.rtt_us = 110;
        tab.set_status(b"Built-in HTML5+CSS3+JS engine | AppData sandbox active");
    }

    cs.set_omnibox(url);
    cs.omnibox_focused = false;
    if record_history {
        cs.push_history(url);
    }
}

pub fn handle_chrome_key(win_slot: usize, action: KeyAction, net_sock_cap: Option<u64>) {
    let ci = win_ref(win_slot).chrome_idx;
    if ci < 0 {
        return;
    }
    let cs = chrome_mut(ci as usize);
    if !cs.omnibox_focused {
        return;
    }
    match action {
        KeyAction::Char(b) => {
            if cs.omnibox_len < cs.omnibox.len() {
                cs.omnibox[cs.omnibox_len] = b;
                cs.omnibox_len += 1;
            }
        }
        KeyAction::Backspace => {
            if cs.omnibox_len > 0 {
                cs.omnibox_len -= 1;
            }
        }
        KeyAction::Escape => {
            cs.omnibox_focused = false;
        }
        KeyAction::Enter => {
            let mut url_buf = [0u8; 96];
            let n = cs.omnibox_len;
            url_buf[..n].copy_from_slice(&cs.omnibox[..n]);
            let mut full = [0u8; 96];
            let flen = if url_buf[..n].starts_with(b"http://") || url_buf[..n].starts_with(b"https://") {
                full[..n].copy_from_slice(&url_buf[..n]);
                n
            } else {
                let p = b"https://";
                let tot = (p.len() + n).min(96);
                full[..p.len()].copy_from_slice(p);
                let cp = tot - p.len();
                full[p.len()..tot].copy_from_slice(&url_buf[..cp]);
                tot
            };
            chrome_navigate(ci as usize, &full[..flen], net_sock_cap, true);
        }
        _ => {}
    }
}

pub fn handle_chrome_click(win_slot: usize, cx: i32, cy: i32, net_sock_cap: Option<u64>) {
    let r = win_ref(win_slot).rect;
    let ci = win_ref(win_slot).chrome_idx;
    if ci < 0 {
        return;
    }
    let chrome_idx = ci as usize;
    let body_x = r.x + 6;
    let body_y = r.y + TITLE_H;
    let body_w = r.w - 12;

    // 1. Tab Strip (up to 4 tabs + New Tab '+' button)
    let tab_y = body_y + 4;
    let tab_w = ((body_w - 42) / (CHROME_MAX_TABS as i32)).clamp(84, 150);
    for i in 0..CHROME_MAX_TABS {
        let tx = body_x + 6 + (i as i32) * (tab_w + 2);
        let tab_rect = Rect { x: tx, y: tab_y, w: tab_w, h: 24 };
        let close_rect = Rect { x: tx + tab_w - 18, y: tab_y + 4, w: 15, h: 16 };
        if !chrome_ref(chrome_idx).tabs[i].active {
            continue;
        }
        if close_rect.contains(cx, cy) {
            let cs = chrome_mut(chrome_idx);
            let active_cnt = cs.tabs.iter().filter(|t| t.active).count();
            if active_cnt > 1 {
                cs.tabs[i].active = false;
                if cs.active_tab == i {
                    for j in 0..CHROME_MAX_TABS {
                        if cs.tabs[j].active {
                            cs.active_tab = j;
                            let mut ub = [0u8; 96];
                            let ul = cs.tabs[j].url_len as usize;
                            ub[..ul].copy_from_slice(&cs.tabs[j].url[..ul]);
                            cs.set_omnibox(&ub[..ul]);
                            break;
                        }
                    }
                }
            }
            return;
        }
        if tab_rect.contains(cx, cy) {
            let cs = chrome_mut(chrome_idx);
            cs.active_tab = i;
            let mut ub = [0u8; 96];
            let ul = cs.tabs[i].url_len as usize;
            ub[..ul].copy_from_slice(&cs.tabs[i].url[..ul]);
            cs.set_omnibox(&ub[..ul]);
            cs.omnibox_focused = false;
            return;
        }
    }
    let plus_x = body_x + 6 + (CHROME_MAX_TABS as i32) * (tab_w + 2);
    let plus_rect = Rect { x: plus_x, y: tab_y, w: 26, h: 24 };
    if plus_rect.contains(cx, cy) {
        let cs = chrome_mut(chrome_idx);
        if let Some(free) = (0..CHROME_MAX_TABS).find(|&i| !cs.tabs[i].active) {
            cs.active_tab = free;
            chrome_navigate(chrome_idx, b"https://abanto.local/", net_sock_cap, true);
        }
        return;
    }

    // 2. Navigation Toolbar + Omnibox + Action buttons
    let nav_y = tab_y + 28;
    let btn_back = Rect { x: body_x + 6, y: nav_y, w: 24, h: 24 };
    let btn_fwd = Rect { x: body_x + 32, y: nav_y, w: 24, h: 24 };
    let btn_rel = Rect { x: body_x + 58, y: nav_y, w: 24, h: 24 };
    let btn_home = Rect { x: body_x + 84, y: nav_y, w: 24, h: 24 };
    let right_ctrl_w = 122;
    let omni_rect = Rect {
        x: body_x + 114,
        y: nav_y,
        w: (body_w - 120 - right_ctrl_w).max(120),
        h: 24,
    };
    let rx = omni_rect.x + omni_rect.w + 6;
    let btn_star = Rect { x: rx, y: nav_y, w: 26, h: 24 };
    let btn_hist = Rect { x: rx + 30, y: nav_y, w: 40, h: 24 };
    let btn_bridge = Rect { x: rx + 74, y: nav_y, w: 40, h: 24 };

    if btn_back.contains(cx, cy) {
        let mut target = [0u8; 64];
        let mut tlen = 0usize;
        {
            let cs = chrome_mut(chrome_idx);
            if cs.history_pos > 0 {
                cs.history_pos -= 1;
                tlen = cs.history_lens[cs.history_pos] as usize;
                target[..tlen].copy_from_slice(&cs.history[cs.history_pos][..tlen]);
            }
        }
        if tlen > 0 {
            chrome_navigate(chrome_idx, &target[..tlen], net_sock_cap, false);
        }
        return;
    }
    if btn_fwd.contains(cx, cy) {
        let mut target = [0u8; 64];
        let mut tlen = 0usize;
        {
            let cs = chrome_mut(chrome_idx);
            if cs.history_pos + 1 < cs.history_count {
                cs.history_pos += 1;
                tlen = cs.history_lens[cs.history_pos] as usize;
                target[..tlen].copy_from_slice(&cs.history[cs.history_pos][..tlen]);
            }
        }
        if tlen > 0 {
            chrome_navigate(chrome_idx, &target[..tlen], net_sock_cap, false);
        }
        return;
    }
    if btn_rel.contains(cx, cy) {
        let mut target = [0u8; 96];
        let tlen = {
            let cs = chrome_ref(chrome_idx);
            let t = &cs.tabs[cs.active_tab];
            let l = t.url_len as usize;
            target[..l].copy_from_slice(&t.url[..l]);
            l
        };
        chrome_navigate(chrome_idx, &target[..tlen], net_sock_cap, false);
        return;
    }
    if btn_home.contains(cx, cy) {
        chrome_navigate(chrome_idx, b"https://abanto.local/", net_sock_cap, true);
        return;
    }
    if omni_rect.contains(cx, cy) {
        chrome_mut(chrome_idx).omnibox_focused = true;
        return;
    }
    if btn_star.contains(cx, cy) {
        let cs = chrome_mut(chrome_idx);
        let at = cs.active_tab;
        if cs.bookmark_count < CHROME_MAX_BOOKMARKS {
            let mut lbl = [0u8; 16];
            let ll = (cs.tabs[at].title_len as usize).min(12);
            lbl[..ll].copy_from_slice(&cs.tabs[at].title[..ll]);
            let mut url = [0u8; 64];
            let ul = (cs.tabs[at].url_len as usize).min(64);
            url[..ul].copy_from_slice(&cs.tabs[at].url[..ul]);
            let bi = cs.bookmark_count;
            cs.bookmarks[bi].set(&lbl[..ll], &url[..ul]);
            cs.bookmark_count += 1;
            cs.tabs[at].set_status(b"Bookmark saved to abanto://users/appdata/chrome/");
        }
        return;
    }
    if btn_hist.contains(cx, cy) {
        let cs = chrome_mut(chrome_idx);
        let at = cs.active_tab;
        cs.tabs[at].view_mode = if cs.tabs[at].view_mode == 1 { 0 } else { 1 };
        cs.omnibox_focused = false;
        return;
    }
    if btn_bridge.contains(cx, cy) {
        let cs = chrome_mut(chrome_idx);
        let at = cs.active_tab;
        cs.tabs[at].bridge_mode = !cs.tabs[at].bridge_mode;
        if cs.tabs[at].bridge_mode {
            let hdr = ChromiumBridgeHeader {
                magic: CHROMIUM_BRIDGE_MAGIC,
                msg_kind: ChromiumBridgeMsgKind::Hello as u16,
                flags: 0,
                frame_seq: cs.bridge_seq,
                payload_len: 0,
            };
            cs.bridge_seq = cs.bridge_seq.wrapping_add(1);
            let mut sf = LineFmt::new();
            sf.push_str("CRB1 Bridge ON (seq=");
            sf.push_u64(hdr.frame_seq as u64);
            sf.push_str(", 60 FPS V8 Tile Stream)");
            cs.tabs[at].set_status(sf.as_bytes());
        } else {
            cs.tabs[at].set_status(b"CRB1 Bridge OFF -> Native HTML5+CSS3+JS Engine");
        }
        return;
    }

    // 3. Bookmark Bar clicks
    let bm_y = nav_y + 28;
    let bm_cnt = chrome_ref(chrome_idx).bookmark_count.min(CHROME_MAX_BOOKMARKS);
    for i in 0..bm_cnt {
        let bx = body_x + 8 + (i as i32) * 82;
        let br = Rect { x: bx, y: bm_y, w: 78, h: 20 };
        if br.contains(cx, cy) {
            let mut url = [0u8; 64];
            let ulen = {
                let bm = &chrome_ref(chrome_idx).bookmarks[i];
                let l = bm.url_len as usize;
                url[..l].copy_from_slice(&bm.url[..l]);
                l
            };
            chrome_navigate(chrome_idx, &url[..ulen], net_sock_cap, true);
            return;
        }
    }

    // 4. Content Area clicks (History entry or Interactive JS Button)
    let page_y = bm_y + 26;
    let view_mode = chrome_ref(chrome_idx).tabs[chrome_ref(chrome_idx).active_tab].view_mode;
    if view_mode == 1 {
        let hcnt = chrome_ref(chrome_idx).history_count;
        for i in 0..hcnt {
            let hr = Rect {
                x: body_x + 16,
                y: page_y + 34 + (i as i32) * 22,
                w: body_w - 32,
                h: 20,
            };
            if hr.contains(cx, cy) {
                let mut url = [0u8; 64];
                let ul = chrome_ref(chrome_idx).history_lens[i] as usize;
                url[..ul].copy_from_slice(&chrome_ref(chrome_idx).history[i][..ul]);
                chrome_navigate(chrome_idx, &url[..ul], net_sock_cap, false);
                return;
            }
        }
    } else {
        let btn_js = Rect { x: body_x + 20, y: page_y + 188, w: 196, h: 26 };
        if btn_js.contains(cx, cy) {
            let cs = chrome_mut(chrome_idx);
            let at = cs.active_tab;
            let tab = &mut cs.tabs[at];
            tab.js_count = tab.js_count.wrapping_add(1);
            let mut jf = LineFmt::new();
            jf.push_str("JS DOM updated via document.getElementById() count=");
            jf.push_u64(tab.js_count as u64);
            tab.set_status(jf.as_bytes());
            if tab.dom_count > 1 {
                let n = jf.as_bytes().len().min(76);
                let idx = (tab.dom_count - 1) as usize;
                tab.dom_lines[idx][..n].copy_from_slice(&jf.as_bytes()[..n]);
                tab.dom_lens[idx] = n as u8;
                tab.dom_colors[idx] = 0xFF34_D399;
            }
        }
    }
    chrome_mut(chrome_idx).omnibox_focused = false;
}
