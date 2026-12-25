//! Built-in Interactive GUI Applets & Shared Launch Helpers (`#![no_std]`)

pub mod apm;
pub mod chrome;
pub mod explorer;
pub mod osk;
pub mod terminal;

pub use apm::*;
pub use chrome::*;
pub use explorer::*;
pub use osk::*;
pub use terminal::*;

use abanto_abi::module_lifecycle::{
    format_app_binary_uri, format_app_data_dir, AdmCatalogResponse, AdmLifecycleRequest,
    AdmModuleListResponse, POWER_MODE_OFF, POWER_MODE_RESTART, POWER_MODE_SLEEP, URI_ABANTO_ROOT,
    URI_USERS_APPDATA_ROOT, URI_USERS_ROOT,
};
use abanto_abi::syscall::{
    sys_module_catalog, sys_module_install, sys_module_list, sys_package_run, sys_power_control,
};

use crate::core::{GuiVfsClient, MAX_VFS_IO_BYTES};
use crate::window::{win_ref, IconAction, WindowKind, WindowManager};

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

fn is_pkg_in_catalog_cache(path: &[u8]) -> bool {
    let cat = catalog_list_ref();
    let cnt = (cat.count as usize).min(cat.entries.len());
    for i in 0..cnt {
        let cp = cat.entries[i].path_bytes();
        if cp == path || (cp.len() >= path.len() && &cp[cp.len() - path.len()..] == path) {
            return true;
        }
        if let Some(pos) = path.iter().rposition(|&b| b == b'/') {
            let fname = &path[pos + 1..];
            if !fname.is_empty() && cp.len() >= fname.len() && &cp[cp.len() - fname.len()..] == fname {
                return true;
            }
        }
    }
    false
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
                osk_load_settings(volume);
                let _ = wm.spawn_window(WindowKind::Keyboard, None, None);
            }
        }
        IconAction::Firefox => {
            launch_aep_by_name(
                wm,
                b"firefox",
                b"abanto://apps/firefox.aep",
                volume,
                mod_cap,
                net_sock_cap,
            );
        }
        IconAction::VideoPlayer => {
            launch_aep_by_name(
                wm,
                b"videoplayer",
                b"abanto://apps/videoplayer.aep",
                volume,
                mod_cap,
                net_sock_cap,
            );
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
            if slen.is_some() || is_pkg_in_catalog_cache(sample_uri) {
                let ireq = AdmLifecycleRequest::from_path(b"chrome", sample_uri, slen.map(|n| &scratch[..n]));
                if sys_module_install(mc, &ireq) >= 0 {
                    ensure_app_sandbox_dirs(b"chrome", slen, scratch, volume);
                    let rreq = AdmLifecycleRequest::from_path(b"chrome", app_uri, None);
                    let _ = sys_package_run(mc, &rreq);
                }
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
            let mut fallback = [0u8; 96];
            let plen = copy_sample_aep_uri(name, &mut fallback);
            if plen > 0 {
                let sample_uri = &fallback[..plen];
                let slen = volume.cat(sample_uri, scratch).ok().filter(|&n| n >= 32);
                if slen.is_some() || is_pkg_in_catalog_cache(sample_uri) {
                    let ireq = AdmLifecycleRequest::from_path(name, sample_uri, slen.map(|n| &scratch[..n]));
                    if sys_module_install(mc, &ireq) >= 0 {
                        ensure_app_sandbox_dirs(name, slen, scratch, volume);
                        let rreq = AdmLifecycleRequest::from_path(name, uri, None);
                        let _ = sys_package_run(mc, &rreq);
                    }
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

pub fn ensure_app_sandbox_dirs(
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

pub fn split_url_host_path(raw: &[u8]) -> (&[u8], &[u8], u16, bool) {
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
