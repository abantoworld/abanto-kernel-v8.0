//! APM Package & App Center + Device Manager + AEP Window Click Handlers (`#![no_std]`)

use abanto_abi::module_lifecycle::{
    derive_module_name_from_path, AdmCatalogEntry, AdmLifecycleRequest, AdmModuleInfo,
    PKG_KIND_AEP,
};
use abanto_abi::syscall::{sys_module_install, sys_module_remove, sys_module_update};

use crate::core::{strip_ver_suffix, GuiVfsClient, LineFmt};
use crate::layout::{Rect, TITLE_H};
use crate::widgets::{
    active_list_ref, catalog_list_ref, ensure_app_sandbox_dirs, launch_aep_by_name,
    refresh_adm_state, VFS_SCRATCH,
};
use crate::window::{win_mut, win_ref, WindowKind, WindowManager};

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

#[allow(clippy::too_many_arguments)]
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
