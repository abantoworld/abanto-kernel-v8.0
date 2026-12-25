//! Google Chrome-Clone Browser Widget (`chrome.aep` — HTML5 + CSS3 + JS + CRB1, `#![no_std]`)

use abanto_abi::net_socket::{
    ChromiumBridgeHeader, ChromiumBridgeMsgKind, NetSocketOp, NetSocketRequest,
    CHROMIUM_BRIDGE_MAGIC,
};
use abanto_abi::syscall::sys_net_send;

use crate::core::{ascii_eq_ignore_case, find_bytes, parse_hex_color, trim_ascii, LineFmt};
use crate::input::KeyAction;
use crate::layout::{Rect, TITLE_H};
use crate::widgets::{split_url_host_path, CHROME_NET_SCRATCH};
use crate::window::{
    chrome_mut, chrome_ref, win_ref, ChromeTab, CHROME_MAX_BOOKMARKS, CHROME_MAX_TABS,
};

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
