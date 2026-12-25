//! Abanto Explorer Widget (`abanto://` & `usb0://` File & Package Browser, `#![no_std]`)

use abanto_abi::module_lifecycle::{derive_module_name_from_path, AdmLifecycleRequest};
use abanto_abi::syscall::{sys_module_install, sys_package_run};

use crate::core::{
    parse_u64_ascii, split_two_tokens, strip_ver_suffix, trim_ascii, GuiVfsClient, LineFmt,
};
use crate::layout::{Rect, TITLE_H};
use crate::widgets::{
    catalog_list_ref, ensure_app_sandbox_dirs, launch_aep_by_name, refresh_adm_state, VFS_SCRATCH,
};
use crate::window::{exp_mut, exp_ref, win_mut, win_ref, ExpEntry, WindowManager, EXP_MAX_ENTRIES};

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
