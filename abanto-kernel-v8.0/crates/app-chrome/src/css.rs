//! Pure `#![no_std]` CSS3 Stylesheet Parser & Cascade Engine (`chrome.aep`)

use crate::dom::{DomTree, TagKind};

pub fn parse_css_color(raw: &[u8]) -> Option<u32> {
    let s = trim_css(raw);
    if s.starts_with(b"#") {
        let hex = &s[1..];
        if hex.len() == 6 {
            let r = hex_byte(hex[0], hex[1])?;
            let g = hex_byte(hex[2], hex[3])?;
            let b = hex_byte(hex[4], hex[5])?;
            return Some(0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32));
        }
        if hex.len() == 3 {
            let r = hex_nibble(hex[0])? * 17;
            let g = hex_nibble(hex[1])? * 17;
            let b = hex_nibble(hex[2])? * 17;
            return Some(0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32));
        }
    }
    match s {
        b"white" => Some(0xFFFF_FFFF),
        b"black" => Some(0xFF00_0000),
        b"red" => Some(0xFFDC_2626),
        b"blue" => Some(0xFF1A_73E8),
        b"green" => Some(0xFF16_A34A),
        b"gray" | b"grey" => Some(0xFF64_748B),
        _ => None,
    }
}

/// Applies CSS3 rules (`selector { prop: val; ... }`) directly onto `DomTree`.
pub fn apply_stylesheet(dom: &mut DomTree) {
    let css_buf = dom.style_buf;
    let css = &css_buf[..dom.style_len];
    let mut i = 0usize;
    while i < css.len() {
        let open = match css[i..].iter().position(|&b| b == b'{') {
            Some(off) => i + off,
            None => break,
        };
        let close = match css[open + 1..].iter().position(|&b| b == b'}') {
            Some(off) => open + 1 + off,
            None => break,
        };
        let selector = trim_css(&css[i..open]);
        let decls = &css[open + 1..close];
        i = close + 1;

        let mut fg: Option<u32> = None;
        let mut bg: Option<u32> = None;
        let mut j = 0usize;
        while j < decls.len() {
            let end = decls[j..].iter().position(|&b| b == b';').unwrap_or(decls.len() - j);
            let pair = trim_css(&decls[j..j + end]);
            j += end + 1;
            if let Some(colon) = pair.iter().position(|&b| b == b':') {
                let prop = trim_css(&pair[..colon]);
                let val = trim_css(&pair[colon + 1..]);
                if prop == b"color" {
                    fg = parse_css_color(val);
                } else if prop == b"background" || prop == b"background-color" {
                    bg = parse_css_color(val);
                }
            }
        }

        if selector == b"body" {
            if let Some(c) = bg {
                dom.bg_argb = c;
            }
        }
        for k in 0..dom.count {
            let node = &mut dom.nodes[k];
            if !node.active {
                continue;
            }
            let matched = if selector.starts_with(b"#") {
                node.id_bytes() == &selector[1..]
            } else if selector.starts_with(b".") {
                node.class_bytes() == &selector[1..]
            } else {
                node.tag.name() == selector || (selector == b"h1" && node.tag == TagKind::H1)
            };
            if matched {
                if let Some(c) = fg {
                    node.fg_argb = c;
                }
                if let Some(c) = bg {
                    node.bg_argb = c;
                }
            }
        }
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((hex_nibble(hi)? << 4) | hex_nibble(lo)?)
}

fn trim_css(mut s: &[u8]) -> &[u8] {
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
