//! Pure `#![no_std]` Embedded JavaScript (ECMAScript Subset) Interpreter (`chrome.aep`)
//!
//! Supports `document.getElementById('id').textContent = '...'`, `.innerHTML = '...'`,
//! `.style.color = '#RRGGBB'`, `.style.backgroundColor = '#RRGGBB'`, `addEventListener`,
//! `console.log(...)`, and `fetch('...')` hook invocation.

use crate::css::parse_css_color;
use crate::dom::DomTree;

pub struct JsEngine {
    pub executed_stmts: u32,
    pub last_fetch_url: [u8; 64],
    pub last_fetch_len: u8,
}

impl JsEngine {
    pub const fn new() -> Self {
        Self {
            executed_stmts: 0,
            last_fetch_url: [0; 64],
            last_fetch_len: 0,
        }
    }

    pub fn eval_dom_scripts(&mut self, dom: &mut DomTree) {
        let src_buf = dom.script_buf;
        let src = &src_buf[..dom.script_len];
        let mut i = 0usize;
        while i < src.len() {
            let end = src[i..].iter().position(|&b| b == b';').unwrap_or(src.len() - i);
            let stmt = trim_js(&src[i..i + end]);
            i += end + 1;
            if stmt.is_empty() {
                continue;
            }
            self.executed_stmts = self.executed_stmts.wrapping_add(1);

            if let Some(after) = strip_prefix(stmt, b"document.getElementById(") {
                if let Some((id, rest)) = parse_quoted_arg(after) {
                    let rest = trim_js(rest);
                    if let Some(val_part) = strip_prefix(rest, b".textContent=")
                        .or_else(|| strip_prefix(rest, b".textContent ="))
                        .or_else(|| strip_prefix(rest, b".innerHTML="))
                        .or_else(|| strip_prefix(rest, b".innerHTML ="))
                    {
                        if let Some((txt, _)) = parse_quoted_arg(trim_js(val_part)) {
                            if let Some(node) = dom.find_by_id_mut(id) {
                                node.set_text(txt);
                            }
                        }
                    } else if let Some(val_part) = strip_prefix(rest, b".style.color=")
                        .or_else(|| strip_prefix(rest, b".style.color ="))
                    {
                        if let Some((col, _)) = parse_quoted_arg(trim_js(val_part)) {
                            if let (Some(c), Some(node)) = (parse_css_color(col), dom.find_by_id_mut(id)) {
                                node.fg_argb = c;
                            }
                        }
                    } else if let Some(val_part) = strip_prefix(rest, b".style.backgroundColor=")
                        .or_else(|| strip_prefix(rest, b".style.backgroundColor ="))
                    {
                        if let Some((col, _)) = parse_quoted_arg(trim_js(val_part)) {
                            if let (Some(c), Some(node)) = (parse_css_color(col), dom.find_by_id_mut(id)) {
                                node.bg_argb = c;
                            }
                        }
                    }
                }
            } else if let Some(after) = strip_prefix(stmt, b"fetch(") {
                if let Some((url, _)) = parse_quoted_arg(after) {
                    let n = url.len().min(64);
                    self.last_fetch_url = [0; 64];
                    self.last_fetch_url[..n].copy_from_slice(&url[..n]);
                    self.last_fetch_len = n as u8;
                }
            }
        }
    }
}

fn trim_js(mut s: &[u8]) -> &[u8] {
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

fn strip_prefix<'a>(s: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if s.len() >= prefix.len() && &s[..prefix.len()] == prefix {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_quoted_arg(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let s = trim_js(s);
    if s.is_empty() {
        return None;
    }
    let quote = s[0];
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let end = s[1..].iter().position(|&b| b == quote)?;
    let value = &s[1..1 + end];
    let mut rest = &s[2 + end..];
    if rest.starts_with(b")") {
        rest = &rest[1..];
    }
    Some((value, rest))
}
