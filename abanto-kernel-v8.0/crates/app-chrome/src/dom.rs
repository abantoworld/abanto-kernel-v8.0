//! Pure `#![no_std]` HTML5 Tokenizer & DOM Tree Engine (`chrome.aep`)

pub const MAX_DOM_NODES: usize = 64;

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum TagKind {
    Unknown = 0,
    Html,
    Head,
    Title,
    Style,
    Script,
    Body,
    Div,
    Header,
    Nav,
    Section,
    H1,
    H2,
    P,
    A,
    Button,
    Input,
    Form,
    Span,
    Ul,
    Li,
    Br,
    Hr,
    Pre,
}

impl TagKind {
    pub fn from_bytes(raw: &[u8]) -> Self {
        match raw {
            b"html" | b"HTML" => Self::Html,
            b"head" | b"HEAD" => Self::Head,
            b"title" | b"TITLE" => Self::Title,
            b"style" | b"STYLE" => Self::Style,
            b"script" | b"SCRIPT" => Self::Script,
            b"body" | b"BODY" => Self::Body,
            b"div" | b"DIV" => Self::Div,
            b"header" | b"HEADER" => Self::Header,
            b"nav" | b"NAV" => Self::Nav,
            b"section" | b"SECTION" => Self::Section,
            b"h1" | b"H1" => Self::H1,
            b"h2" | b"H2" => Self::H2,
            b"p" | b"P" => Self::P,
            b"a" | b"A" => Self::A,
            b"button" | b"BUTTON" => Self::Button,
            b"input" | b"INPUT" => Self::Input,
            b"form" | b"FORM" => Self::Form,
            b"span" | b"SPAN" => Self::Span,
            b"ul" | b"UL" => Self::Ul,
            b"li" | b"LI" => Self::Li,
            b"br" | b"BR" => Self::Br,
            b"hr" | b"HR" => Self::Hr,
            b"pre" | b"PRE" => Self::Pre,
            _ => Self::Unknown,
        }
    }

    pub fn name(self) -> &'static [u8] {
        match self {
            Self::Body => b"body",
            Self::Div => b"div",
            Self::H1 => b"h1",
            Self::H2 => b"h2",
            Self::P => b"p",
            Self::A => b"a",
            Self::Button => b"button",
            Self::Input => b"input",
            Self::Span => b"span",
            Self::Li => b"li",
            Self::Pre => b"pre",
            _ => b"div",
        }
    }
}

#[derive(Copy, Clone)]
pub struct DomNode {
    pub active: bool,
    pub tag: TagKind,
    pub id_len: u8,
    pub class_len: u8,
    pub href_len: u8,
    pub text_len: u8,
    pub onclick_len: u8,
    pub fg_argb: u32,
    pub bg_argb: u32,
    pub font_scale: u8,
    pub padding_px: u8,
    pub id: [u8; 20],
    pub class_name: [u8; 20],
    pub href: [u8; 48],
    pub text: [u8; 96],
    pub onclick: [u8; 24],
}

impl DomNode {
    pub const EMPTY: Self = Self {
        active: false,
        tag: TagKind::Unknown,
        id_len: 0,
        class_len: 0,
        href_len: 0,
        text_len: 0,
        onclick_len: 0,
        fg_argb: 0xFF0F_172A,
        bg_argb: 0x0000_0000,
        font_scale: 1,
        padding_px: 4,
        id: [0; 20],
        class_name: [0; 20],
        href: [0; 48],
        text: [0; 96],
        onclick: [0; 24],
    };

    pub fn set_text(&mut self, s: &[u8]) {
        let n = s.len().min(96);
        self.text = [0; 96];
        self.text[..n].copy_from_slice(&s[..n]);
        self.text_len = n as u8;
    }

    pub fn text_bytes(&self) -> &[u8] {
        &self.text[..self.text_len as usize]
    }

    pub fn id_bytes(&self) -> &[u8] {
        &self.id[..self.id_len as usize]
    }

    pub fn class_bytes(&self) -> &[u8] {
        &self.class_name[..self.class_len as usize]
    }
}

pub struct DomTree {
    pub nodes: [DomNode; MAX_DOM_NODES],
    pub count: usize,
    pub title: [u8; 48],
    pub title_len: u8,
    pub style_buf: [u8; 384],
    pub style_len: usize,
    pub script_buf: [u8; 384],
    pub script_len: usize,
    pub bg_argb: u32,
}

impl DomTree {
    pub const EMPTY: Self = Self {
        nodes: [DomNode::EMPTY; MAX_DOM_NODES],
        count: 0,
        title: [0; 48],
        title_len: 0,
        style_buf: [0; 384],
        style_len: 0,
        script_buf: [0; 384],
        script_len: 0,
        bg_argb: 0xFFFF_FFFF,
    };

    pub fn clear(&mut self) {
        self.count = 0;
        self.title_len = 0;
        self.style_len = 0;
        self.script_len = 0;
        self.bg_argb = 0xFFFF_FFFF;
    }

    pub fn find_by_id_mut(&mut self, id: &[u8]) -> Option<&mut DomNode> {
        for i in 0..self.count {
            if self.nodes[i].active && self.nodes[i].id_bytes() == id {
                return Some(&mut self.nodes[i]);
            }
        }
        None
    }

    /// Parses an HTML5 document into DOM nodes, collecting `<title>`, `<style>`, and `<script>`.
    pub fn parse_html(&mut self, html: &[u8]) {
        self.clear();
        let mut i = 0usize;
        let mut cur_node: Option<usize> = None;
        let mut in_title = false;
        let mut in_style = false;
        let mut in_script = false;

        while i < html.len() {
            if html[i] == b'<' {
                let close = match html[i + 1..].iter().position(|&b| b == b'>') {
                    Some(off) => i + 1 + off,
                    None => break,
                };
                let inner = trim(&html[i + 1..close]);
                i = close + 1;
                if inner.is_empty() || inner[0] == b'!' {
                    continue;
                }
                if inner[0] == b'/' {
                    let tname = trim(&inner[1..]);
                    let tk = TagKind::from_bytes(tname);
                    if tk == TagKind::Title {
                        in_title = false;
                    } else if tk == TagKind::Style {
                        in_style = false;
                    } else if tk == TagKind::Script {
                        in_script = false;
                    } else {
                        cur_node = None;
                    }
                    continue;
                }
                let mut name_end = 0usize;
                while name_end < inner.len()
                    && inner[name_end] != b' '
                    && inner[name_end] != b'\t'
                    && inner[name_end] != b'/'
                {
                    name_end += 1;
                }
                let tk = TagKind::from_bytes(&inner[..name_end]);
                let attrs = &inner[name_end..];
                if tk == TagKind::Title {
                    in_title = true;
                    continue;
                }
                if tk == TagKind::Style {
                    in_style = true;
                    continue;
                }
                if tk == TagKind::Script {
                    in_script = true;
                    continue;
                }
                if matches!(
                    tk,
                    TagKind::H1
                        | TagKind::H2
                        | TagKind::P
                        | TagKind::A
                        | TagKind::Button
                        | TagKind::Input
                        | TagKind::Span
                        | TagKind::Li
                        | TagKind::Pre
                        | TagKind::Div
                ) && self.count < MAX_DOM_NODES
                {
                    let idx = self.count;
                    let mut node = DomNode::EMPTY;
                    node.active = true;
                    node.tag = tk;
                    if tk == TagKind::H1 {
                        node.font_scale = 2;
                        node.fg_argb = 0xFF1A_73E8;
                    } else if tk == TagKind::Button {
                        node.fg_argb = 0xFFFF_FFFF;
                        node.bg_argb = 0xFF1A_73E8;
                    } else if tk == TagKind::A {
                        node.fg_argb = 0xFF1D_4ED8;
                    }
                    parse_attr(attrs, b"id", &mut node.id, &mut node.id_len);
                    parse_attr(attrs, b"class", &mut node.class_name, &mut node.class_len);
                    parse_attr(attrs, b"href", &mut node.href, &mut node.href_len);
                    parse_attr(attrs, b"onclick", &mut node.onclick, &mut node.onclick_len);
                    if tk == TagKind::Input {
                        parse_attr(attrs, b"value", &mut node.text, &mut node.text_len);
                        if node.text_len == 0 {
                            parse_attr(attrs, b"placeholder", &mut node.text, &mut node.text_len);
                        }
                    }
                    self.nodes[idx] = node;
                    self.count += 1;
                    if tk != TagKind::Input {
                        cur_node = Some(idx);
                    }
                }
            } else {
                let next_lt = html[i..].iter().position(|&b| b == b'<').unwrap_or(html.len() - i);
                let chunk = &html[i..i + next_lt];
                i += next_lt;
                if in_title {
                    let t = trim(chunk);
                    let n = t.len().min(48);
                    self.title[..n].copy_from_slice(&t[..n]);
                    self.title_len = n as u8;
                } else if in_style {
                    let take = chunk.len().min(self.style_buf.len().saturating_sub(self.style_len));
                    self.style_buf[self.style_len..self.style_len + take].copy_from_slice(&chunk[..take]);
                    self.style_len += take;
                } else if in_script {
                    let take = chunk.len().min(self.script_buf.len().saturating_sub(self.script_len));
                    self.script_buf[self.script_len..self.script_len + take].copy_from_slice(&chunk[..take]);
                    self.script_len += take;
                } else if let Some(idx) = cur_node {
                    let t = trim(chunk);
                    if !t.is_empty() {
                        self.nodes[idx].set_text(t);
                    }
                }
            }
        }
    }
}

fn trim(mut s: &[u8]) -> &[u8] {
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

fn parse_attr(attrs: &[u8], key: &[u8], out: &mut [u8], out_len: &mut u8) {
    let mut i = 0usize;
    while i + key.len() + 1 < attrs.len() {
        if &attrs[i..i + key.len()] == key && attrs[i + key.len()] == b'=' {
            let mut j = i + key.len() + 1;
            let quote = attrs[j];
            if quote == b'\'' || quote == b'"' {
                j += 1;
                let start = j;
                while j < attrs.len() && attrs[j] != quote {
                    j += 1;
                }
                let val = &attrs[start..j];
                let n = val.len().min(out.len());
                out[..n].copy_from_slice(&val[..n]);
                *out_len = n as u8;
                return;
            }
        }
        i += 1;
    }
}
