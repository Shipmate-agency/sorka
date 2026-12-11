//! Inkscrub pre-read hidden-text sanitizer for untrusted agent inputs (Sorka v2).
//!
//! Tokenizes HTML directly (never running comment regexes before tokenizing), models
//! HTML5 raw-text elements and DOM scoping boundaries, evaluates inline + `<style>`
//! CSS hiding rules (with CSS escape & semicolon-optional HTML entity decoding),
//! emits only visible rendered text (stripping all markup/attributes), and
//! recursively unwraps embedded JSON / JSON-string / NDJSON payloads.

use regex::Regex;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::LazyLock;

#[derive(Debug, Default)]
pub struct InkscrubReport {
    pub cleaned: String,
    pub chars_stripped: usize,
    pub vectors: BTreeMap<String, usize>,
}

static HTML_LIKELY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[A-Za-z/!?]").unwrap());
static ESCAPED_LT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\\(?:[uU]003[cC]|[xX]3[cC])").unwrap());
static MD_HIDDEN_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*(?:(?:>[ \t]*|[-*+][ \t]+|[0-9]+[.)][ \t]+)*)\[(?:\\.|[^\]\\\r\n])*(?:\\?\r?\n(?:\\.|[^\]\\\r\n])*){0,8}\]:[ \t]*(?:\r?\n[ \t]*)?(?:<[^>\r\n]*>|[^ \t\r\n]+)(?:(?:[ \t]+|[ \t]*\r?\n[ \t]*)(?:"(?:\\.|[^"\\\r\n])*(?:\r?\n(?:\\.|[^"\\\r\n])+){0,8}(?:\r?\n)?"|'(?:\\.|[^'\\\r\n])*(?:\r?\n(?:\\.|[^'\\\r\n])+){0,8}(?:\r?\n)?'|\((?:\\.|[^)\\\r\n])*(?:\r?\n(?:\\.|[^)\\\r\n])+){0,8}(?:\r?\n)?\))|[^\r\n]*)"#).unwrap()
});
static MD_REF_LINE_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:(?:>[ \t]*|[-*+][ \t]+|[0-9]+[.)][ \t]+)*)\[").unwrap()
});
static MD_INLINE_LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!?\[[^\]\r\n]*\]\([^)\r\n]+\)").unwrap());
static MD_FENCE_INFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:(?:>[ \t]*|[-*+][ \t]+|[0-9]+[.)][ \t]+)*)(?:```|~~~)[ \t]*[^ \t\r\n][^\r\n]*").unwrap()
});
static BOM_ANY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\u{feff}|\\+u[fF][eE][fF][fF]").unwrap());
static ANSI_ESC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\([A-Za-z0-9]|[@-Z\\-_])|\x1b|\u{009b}(?:[0-9;?]*[ -/]*[@-~])?|\x08").unwrap()
});
static CSS_COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());
static CSS_RULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([^{};]+)\{([^{}]*)\}").unwrap());
static IMPORTANT_TAIL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i-u)[ \t\r\n]*![ \t\r\n]*important[ \t\r\n]*$").unwrap());
static FILTER_OPACITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"opacity\([ \t\r\n]*([+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)(%?)[ \t\r\n]*\)").unwrap()
});
static SCALE_ZERO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"scale[xy]?\([ \t\r\n]*0+(?:\.0+)?(?:[ \t\r\n]*,[ \t\r\n]*0+(?:\.0+)?)?[ \t\r\n]*\)")
        .unwrap()
});
static TRANSLATE_OFFSCREEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"translate[xy]?\([^)]*-[ \t\r\n]*[0-9]{3,}").unwrap()
});
static CALC_ZERO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:\b)0+(?:\.0+)?(?:px|pt|em|rem|vw|vh|%)?").unwrap()
});
static CLIP_RECT_ZERO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"rect\([ \t\r\n]*0(?:px)?[ \t\r\n,]+0(?:px)?[ \t\r\n,]+0(?:px)?[ \t\r\n,]+0(?:px)?[ \t\r\n]*\)")
        .unwrap()
});
static CLIP_INSET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"inset\([ \t\r\n]*([0-9]+(?:\.[0-9]+)?)(%|px)?").unwrap());
static FONT_ZERO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:0+(?:\.0+)?(?:px|pt|em|rem|%)?(?:/[^ \t\r\n]+)?)(?:[ \t\r\n]|$)").unwrap()
});
static PSEUDO_UNWRAP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r":(?i-u:where|is|has)\(([^()]*)\)").unwrap());
static PSEUDO_CLEAN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"::?[A-Za-z0-9_-]+(?:\([^)]*\))?").unwrap());
static ATTR_SEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[[ \t\r\n]*([A-Za-z0-9_:-]+)[^\]]*\]").unwrap());
static SEL_TOK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[.#]?[A-Za-z0-9_-]+|\*").unwrap());

fn is_void_tag(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_raw_text_tag(name: &str) -> bool {
    matches!(
        name,
        "script" | "style" | "textarea" | "title" | "xmp" | "iframe" | "noframes" | "noembed"
    )
}

fn is_always_hidden_tag(name: &str) -> bool {
    matches!(
        name,
        "script"
            | "style"
            | "template"
            | "noscript"
            | "head"
            | "title"
            | "noframes"
            | "noembed"
            | "datalist"
            | "canvas"
            | "video"
            | "audio"
            | "svg"
            | "math"
            | "defs"
            | "desc"
            | "metadata"
            | "annotation"
            | "annotation-xml"
            | "xmp"
            | "iframe"
            | "plaintext"
    )
}

fn is_scope_boundary(name: &str) -> bool {
    // Full HTML5 13.2.4.2 "special" element set so inline close tags like `</span>` never pop across them.
    matches!(
        name,
        "address"
            | "applet"
            | "area"
            | "article"
            | "aside"
            | "base"
            | "basefont"
            | "bgsound"
            | "blockquote"
            | "body"
            | "br"
            | "button"
            | "caption"
            | "center"
            | "col"
            | "colgroup"
            | "dd"
            | "details"
            | "dialog"
            | "dir"
            | "div"
            | "dl"
            | "dt"
            | "embed"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "frame"
            | "frameset"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "head"
            | "header"
            | "hgroup"
            | "hr"
            | "html"
            | "iframe"
            | "img"
            | "input"
            | "keygen"
            | "li"
            | "link"
            | "listing"
            | "main"
            | "marquee"
            | "math"
            | "menu"
            | "meta"
            | "nav"
            | "noembed"
            | "noframes"
            | "noscript"
            | "object"
            | "ol"
            | "p"
            | "param"
            | "plaintext"
            | "pre"
            | "script"
            | "search"
            | "section"
            | "select"
            | "source"
            | "style"
            | "summary"
            | "svg"
            | "table"
            | "tbody"
            | "td"
            | "template"
            | "textarea"
            | "tfoot"
            | "th"
            | "thead"
            | "title"
            | "tr"
            | "track"
            | "ul"
            | "wbr"
            | "xmp"
    )
}

/// HTML5 entity decoder supporting common named entities & numeric refs with optional trailing `;`.
fn decode_html_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.into();
    }
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'&' {
            if i + 2 < b.len() && b[i + 1] == b'#' {
                let is_hex = matches!(b[i + 2], b'x' | b'X');
                let num_start = if is_hex { i + 3 } else { i + 2 };
                let mut j = num_start;
                while j < b.len()
                    && (j - num_start) < 8
                    && if is_hex {
                        b[j].is_ascii_hexdigit()
                    } else {
                        b[j].is_ascii_digit()
                    }
                {
                    j += 1;
                }
                if j > num_start {
                    let parsed = if is_hex {
                        u32::from_str_radix(&s[num_start..j], 16).ok()
                    } else {
                        s[num_start..j].parse::<u32>().ok()
                    };
                    if let Some(ch) = parsed.and_then(char::from_u32) {
                        out.push(ch);
                        i = if b.get(j) == Some(&b';') { j + 1 } else { j };
                        continue;
                    }
                }
            } else {
                let mut j = i + 1;
                while j < b.len() && (j - i) <= 12 && b[j].is_ascii_alphabetic() {
                    j += 1;
                }
                if j > i + 1 {
                    let has_semi = b.get(j) == Some(&b';');
                    let name = &s[i + 1..j];
                    let decoded = match name.to_ascii_lowercase().as_str() {
                        "colon" => Some(':'),
                        "semi" => Some(';'),
                        "tab" => Some('\t'),
                        "newline" => Some('\n'),
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "nbsp" => Some(' '),
                        "lpar" => Some('('),
                        "rpar" => Some(')'),
                        "sol" => Some('/'),
                        "bsol" => Some('\\'),
                        "num" => Some('#'),
                        "percnt" => Some('%'),
                        "excl" => Some('!'),
                        _ => None,
                    };
                    if let Some(ch) = decoded {
                        out.push(ch);
                        i = if has_semi { j + 1 } else { j };
                        continue;
                    }
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_css_escapes(s: &str) -> String {
    if !s.contains('\\') {
        return s.into();
    }
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            let mut hex = String::new();
            let mut j = i + 1;
            while j < chars.len() && hex.len() < 6 && chars[j].is_ascii_hexdigit() {
                hex.push(chars[j]);
                j += 1;
            }
            if !hex.is_empty() {
                if j < chars.len() && matches!(chars[j], ' ' | '\t' | '\n' | '\r' | '\x0c') {
                    j += 1;
                }
                if let Some(ch) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    out.push(ch);
                    i = j;
                    continue;
                }
            } else {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn strip_important(val: &str) -> String {
    IMPORTANT_TAIL.replace(val.trim(), "").trim().to_ascii_lowercase()
}

fn parse_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    let c = strip_important(raw);
    match c.as_str() {
        "white" => return Some((255, 255, 255)),
        "snow" => return Some((255, 250, 250)),
        "ivory" => return Some((255, 255, 240)),
        "ghostwhite" => return Some((248, 248, 255)),
        "whitesmoke" => return Some((245, 245, 245)),
        "black" => return Some((0, 0, 0)),
        "red" => return Some((255, 0, 0)),
        "green" => return Some((0, 128, 0)),
        "blue" => return Some((0, 0, 255)),
        "gray" | "grey" => return Some((128, 128, 128)),
        "maroon" => return Some((128, 0, 0)),
        "navy" => return Some((0, 0, 128)),
        "yellow" => return Some((255, 255, 0)),
        "silver" => return Some((192, 192, 192)),
        _ => {}
    }
    if let Some(hex) = c.strip_prefix('#') {
        if hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            if matches!(hex.len(), 3 | 4) {
                let d = |idx: usize| u8::from_str_radix(&hex[idx..idx + 1], 16).ok().map(|v| v * 17);
                return Some((d(0)?, d(1)?, d(2)?));
            }
            if matches!(hex.len(), 6 | 8) {
                let d = |idx: usize| u8::from_str_radix(&hex[idx..idx + 2], 16).ok();
                return Some((d(0)?, d(2)?, d(4)?));
            }
        }
    }
    if (c.starts_with("rgb(") || c.starts_with("rgba(")) && c.ends_with(')') {
        let inner = c.split_once('(')?.1.strip_suffix(')')?;
        let head = inner.split('/').next().unwrap_or(inner);
        let nums: Vec<u8> = head
            .split(|ch: char| ch == ',' || ch.is_ascii_whitespace())
            .filter(|p| !p.is_empty())
            .take(3)
            .filter_map(|p| p.parse::<u16>().ok().map(|v| v.min(255) as u8))
            .collect();
        if nums.len() == 3 {
            return Some((nums[0], nums[1], nums[2]));
        }
    }
    None
}

fn parse_opacity(val: &str) -> Option<f64> {
    let v = val.trim();
    if let Some(pct) = v.strip_suffix('%') {
        pct.trim().parse::<f64>().ok().map(|n| n / 100.0)
    } else {
        v.parse::<f64>().ok()
    }
}

fn is_low_alpha_color(val: &str) -> bool {
    if val == "transparent" {
        return true;
    }
    if let Some(hex) = val.strip_prefix('#') {
        if hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            if hex.len() == 4 {
                return u8::from_str_radix(&hex[3..4], 16).is_ok_and(|a| a <= 1);
            }
            if hex.len() == 8 {
                return u8::from_str_radix(&hex[6..8], 16).is_ok_and(|a| a <= 12);
            }
        }
    }
    if (val.starts_with("rgba(") || val.starts_with("hsla(")) && val.ends_with(')') {
        if let Some((_, alpha)) = val[..val.len() - 1].rsplit_once(',') {
            return parse_opacity(alpha).is_some_and(|a| a < 0.05);
        }
    }
    if (val.starts_with("rgb(") || val.starts_with("hsl(")) && val.ends_with(')') {
        if let Some((_, alpha)) = val[..val.len() - 1].rsplit_once('/') {
            return parse_opacity(alpha).is_some_and(|a| a < 0.05);
        }
    }
    false
}

fn is_tiny_box_dim(val: &str) -> bool {
    let v = val.trim();
    let unit_start = v
        .find(|c: char| (c.is_ascii_alphabetic() && c != 'e' && c != 'E') || c == '%')
        .unwrap_or(v.len());
    let num = v[..unit_start].trim();
    let unit = v[unit_start..].trim().to_ascii_lowercase();
    num.parse::<f64>()
        .is_ok_and(|n| n <= 0.0 || (matches!(unit.as_str(), "px" | "pt" | "") && n <= 1.0))
}

fn hidden_css(style: &str) -> bool {
    let clean = decode_css_escapes(&CSS_COMMENT.replace_all(style, ""));
    let mut fg_rgb: Option<(u8, u8, u8)> = None;
    let mut fg_raw = String::new();
    let mut bg_rgb: Option<(u8, u8, u8)> = None;
    let mut bg_raw = String::new();
    let mut zero_box = false;
    let mut overflow_hidden = false;

    for declaration in clean.split(';') {
        let Some((k, v)) = declaration.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = strip_important(v);
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "display" if val == "none" || val.starts_with("var(") => return true,
            "visibility" if matches!(val.as_str(), "hidden" | "collapse") || val.starts_with("var(") => {
                return true
            }
            "content-visibility" if val == "hidden" => return true,
            "mso-hide" if val == "all" => return true,
            "opacity" | "fill-opacity" | "stroke-opacity"
                if val.contains('(') || parse_opacity(&val).is_some_and(|o| o < 0.05) =>
            {
                return true
            }
            "filter" => {
                if let Some(cap) = FILTER_OPACITY.captures(&val) {
                    let mut n = cap[1].parse::<f64>().unwrap_or(1.0);
                    if &cap[2] == "%" {
                        n /= 100.0;
                    }
                    if n < 0.05 {
                        return true;
                    }
                }
            }
            "font-size" => {
                if val.starts_with("var(")
                    || ((val.starts_with("calc(")
                        || val.starts_with("min(")
                        || val.starts_with("clamp("))
                        && CALC_ZERO.is_match(&val))
                {
                    return true;
                }
                let unit_start = val
                    .find(|c: char| (c.is_ascii_alphabetic() && c != 'e' && c != 'E') || c == '%')
                    .unwrap_or(val.len());
                if let Ok(fval) = val[..unit_start].trim().parse::<f64>() {
                    let unit = val[unit_start..].trim();
                    if fval <= 0.0
                        || (matches!(unit, "px" | "pt") && fval <= 1.0)
                        || (matches!(unit, "em" | "rem") && fval <= 0.1)
                        || (matches!(unit, "%" | "vw" | "vh") && fval <= 1.0)
                    {
                        return true;
                    }
                }
            }
            "font" if FONT_ZERO.is_match(&val) => return true,
            "color" | "-webkit-text-fill-color" => {
                if is_low_alpha_color(&val) {
                    return true;
                }
                fg_rgb = parse_rgb(&val);
                fg_raw = val;
            }
            "background" | "background-color" => {
                bg_rgb = parse_rgb(&val);
                bg_raw = val;
            }
            "text-indent" | "left" | "top" | "margin-left" | "margin-top" => {
                let unit_start = val
                    .find(|c: char| (c.is_ascii_alphabetic() && c != 'e' && c != 'E') || c == '%')
                    .unwrap_or(val.len());
                let unit = val[unit_start..].trim();
                if let Ok(n) = val[..unit_start].trim().parse::<f64>() {
                    if n <= -999.0 || (matches!(unit, "vw" | "vh" | "%") && n <= -100.0) {
                        return true;
                    }
                }
            }
            "right" | "bottom" => {
                let unit_start = val
                    .find(|c: char| (c.is_ascii_alphabetic() && c != 'e' && c != 'E') || c == '%')
                    .unwrap_or(val.len());
                let unit = val[unit_start..].trim();
                if let Ok(n) = val[..unit_start].trim().parse::<f64>() {
                    if n >= 999.0 || (matches!(unit, "vw" | "vh" | "%") && n >= 100.0) {
                        return true;
                    }
                }
            }
            "height" | "max-height" | "width" | "max-width" if is_tiny_box_dim(&val) => {
                zero_box = true;
            }
            "overflow" | "overflow-x" | "overflow-y" if matches!(val.as_str(), "hidden" | "clip") => {
                overflow_hidden = true;
            }
            "transform" if SCALE_ZERO.is_match(&val) || TRANSLATE_OFFSCREEN.is_match(&val) => {
                return true
            }
            "clip" if CLIP_RECT_ZERO.is_match(&val) => return true,
            "clip-path" => {
                if let Some(cap) = CLIP_INSET.captures(&val) {
                    if let Ok(cv) = cap[1].parse::<f64>() {
                        let unit = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                        if (unit == "%" && cv >= 50.0) || (unit == "px" && cv >= 100.0) {
                            return true;
                        }
                    }
                }
                if val.contains("circle(0") || val.contains("polygon(0") {
                    return true;
                }
            }
            _ => {}
        }
    }

    if zero_box && overflow_hidden {
        return true;
    }
    if let Some((fr, fg, fb)) = fg_rgb {
        if let Some((br, bg, bb)) = bg_rgb {
            if fr.abs_diff(br) <= 6 && fg.abs_diff(bg) <= 6 && fb.abs_diff(bb) <= 6 {
                return true;
            }
        } else if fr >= 250 && fg >= 250 && fb >= 250 {
            return true;
        }
    } else if !fg_raw.is_empty() && fg_raw == bg_raw {
        return true;
    }
    false
}

#[derive(Debug, Clone)]
struct SimpleSelector {
    tag: Option<String>,
    classes: BTreeSet<String>,
    el_id: Option<String>,
    attrs: BTreeSet<String>,
}

impl SimpleSelector {
    fn matches(
        &self,
        tag: &str,
        classes: &BTreeSet<String>,
        el_id: Option<&str>,
        attr_names: &BTreeSet<String>,
    ) -> bool {
        if let Some(t) = &self.tag {
            if t != "*" && t != tag {
                return false;
            }
        }
        if let Some(id) = &self.el_id {
            if el_id != Some(id.as_str()) {
                return false;
            }
        }
        if !self.classes.is_subset(classes) {
            return false;
        }
        if !self.attrs.is_subset(attr_names) {
            return false;
        }
        true
    }
}

fn parse_simple_selector(raw: &str) -> Option<SimpleSelector> {
    let unwrapped = PSEUDO_UNWRAP.replace_all(raw.trim(), "$1");
    let cleaned = PSEUDO_CLEAN.replace_all(&unwrapped, "");
    let s = cleaned.trim();
    if s.is_empty() {
        return None;
    }
    if s == "*" {
        return Some(SimpleSelector {
            tag: Some("*".into()),
            classes: BTreeSet::new(),
            el_id: None,
            attrs: BTreeSet::new(),
        });
    }
    let mut attrs = BTreeSet::new();
    for cap in ATTR_SEL.captures_iter(s) {
        attrs.insert(cap[1].trim().to_ascii_lowercase());
    }
    let rest = ATTR_SEL.replace_all(s, "");
    let mut tag = None;
    let mut classes = BTreeSet::new();
    let mut el_id = None;
    let mut any_tok = false;
    for m in SEL_TOK.find_iter(&rest) {
        any_tok = true;
        let tok = m.as_str();
        if tok == "*" {
            tag = Some("*".into());
        } else if let Some(c) = tok.strip_prefix('.') {
            classes.insert(c.to_ascii_lowercase());
        } else if let Some(id) = tok.strip_prefix('#') {
            el_id = Some(id.to_ascii_lowercase());
        } else {
            tag = Some(tok.to_ascii_lowercase());
        }
    }
    if !any_tok && attrs.is_empty() {
        return None;
    }
    Some(SimpleSelector {
        tag,
        classes,
        el_id,
        attrs,
    })
}

fn extract_hidden_selectors(css_chunks: &[&str]) -> Vec<Vec<SimpleSelector>> {
    let mut rules = Vec::new();
    for chunk in css_chunks {
        let no_comments = CSS_COMMENT.replace_all(chunk, "");
        let clean = decode_css_escapes(&no_comments)
            .replace("<!--", " ")
            .replace("-->", " ");
        for cap in CSS_RULE.captures_iter(&clean) {
            if !hidden_css(&cap[2]) {
                continue;
            }
            for sel in cap[1].split(',') {
                let chain: Vec<SimpleSelector> = sel
                    .split(|c: char| c.is_ascii_whitespace() || matches!(c, '>' | '+' | '~'))
                    .filter(|p| !p.is_empty())
                    .filter_map(parse_simple_selector)
                    .collect();
                if !chain.is_empty() {
                    rules.push(chain);
                }
            }
        }
    }
    rules
}

enum Tok<'a> {
    Text(&'a str),
    Start {
        tag: String,
        attrs: BTreeMap<String, String>,
        raw_chars: usize,
    },
    End {
        tag: String,
        raw_chars: usize,
    },
    Comment {
        vector: &'static str,
        raw_chars: usize,
    },
}

fn is_html_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
}

fn parse_attrs_html5(raw: &str) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let b = raw.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (is_html_ws(b[i]) || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let name_start = i;
        while i < b.len() && !is_html_ws(b[i]) && !matches!(b[i], b'=' | b'/' | b'>') {
            i += 1;
        }
        let name = raw[name_start..i].to_ascii_lowercase();
        if name.is_empty() {
            i += 1;
            continue;
        }
        while i < b.len() && is_html_ws(b[i]) {
            i += 1;
        }
        let mut val = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && is_html_ws(b[i]) {
                i += 1;
            }
            if i < b.len() && matches!(b[i], b'\'' | b'"') {
                let q = b[i];
                i += 1;
                let v_start = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                val = raw[v_start..i].into();
                if i < b.len() && b[i] == q {
                    i += 1;
                }
            } else {
                let v_start = i;
                while i < b.len() && !is_html_ws(b[i]) && b[i] != b'>' {
                    i += 1;
                }
                let slice = &raw[v_start..i];
                val = if i >= b.len() {
                    slice.strip_suffix('/').unwrap_or(slice).into()
                } else {
                    slice.into()
                };
            }
        }
        // HTML5 rule: first occurrence of duplicate attribute wins!
        attrs
            .entry(name)
            .or_insert_with(|| decode_html_entities(&val));
    }
    attrs
}

fn find_raw_end_tag(haystack: &str, tag: &str) -> Option<usize> {
    let bytes = haystack.as_bytes();
    let tbytes = tag.as_bytes();
    let mut i = 0;
    while i + 2 + tbytes.len() <= bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'/' {
            let candidate = &bytes[i + 2..i + 2 + tbytes.len()];
            if candidate.eq_ignore_ascii_case(tbytes) {
                let after = bytes.get(i + 2 + tbytes.len()).copied();
                if after.is_none_or(|c| is_html_ws(c) || matches!(c, b'/' | b'>')) {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len())
        .position(|w| w.eq_ignore_ascii_case(n))
}

fn tokenize_html(text: &str) -> Vec<Tok<'_>> {
    let mut tokens = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let Some(rel_lt) = text[i..].find('<') else {
            tokens.push(Tok::Text(&text[i..]));
            break;
        };
        let lt = i + rel_lt;
        if lt > i {
            tokens.push(Tok::Text(&text[i..lt]));
        }
        i = lt;

        if text[i..].starts_with("<!--") {
            let after_open = text[i + 4..].trim_start();
            if after_open
                .get(..3)
                .is_some_and(|s| s.eq_ignore_ascii_case("[if"))
            {
                // Find matching `<![endif]-->` case-insensitively without allocating per comment
                let end = if let Some(pos) = find_ascii_ci(&text[i..], "<![endif]") {
                    if let Some(rel_end) = text[i + pos + 9..].find("-->") {
                        i + pos + 9 + rel_end + 3
                    } else {
                        b.len()
                    }
                } else {
                    b.len()
                };
                tokens.push(Tok::Comment {
                    vector: "mso_conditional",
                    raw_chars: text[i..end].chars().count(),
                });
                i = end;
                continue;
            }
            let end = text[i + 4..]
                .find("-->")
                .map_or(b.len(), |off| i + 4 + off + 3);
            tokens.push(Tok::Comment {
                vector: "html_comment",
                raw_chars: text[i..end].chars().count(),
            });
            i = end;
            continue;
        }

        if text[i..].starts_with("<![CDATA[") {
            let end = text[i + 9..]
                .find("]]>")
                .map_or(b.len(), |off| i + 9 + off + 3);
            tokens.push(Tok::Comment {
                vector: "html_comment",
                raw_chars: text[i..end].chars().count(),
            });
            i = end;
            continue;
        }

        if b.get(i + 1).is_some_and(|c| matches!(c, b'!' | b'?')) {
            let end = text[i + 2..]
                .find('>')
                .map_or(b.len(), |off| i + 2 + off + 1);
            tokens.push(Tok::Comment {
                vector: "html_comment",
                raw_chars: text[i..end].chars().count(),
            });
            i = end;
            continue;
        }

        if b.get(i + 1) == Some(&b'/') {
            if b.get(i + 2).is_some_and(u8::is_ascii_alphabetic) {
                let mut j = i + 2;
                while j < b.len() && !is_html_ws(b[j]) && !matches!(b[j], b'/' | b'>') {
                    j += 1;
                }
                let tag = text[i + 2..j].to_ascii_lowercase();
                // HTML5 end-tag scanner respects quoted attribute values (`</p a="> FAKE ">`!)
                let mut k = j;
                let mut expect_val = false;
                let mut quote = 0u8;
                while k < b.len() {
                    let c = b[k];
                    if quote != 0 {
                        if c == quote {
                            quote = 0;
                        }
                    } else if c == b'>' {
                        break;
                    } else if c == b'=' {
                        expect_val = true;
                    } else if expect_val {
                        if is_html_ws(c) {
                            // stay in expect_val
                        } else if matches!(c, b'\'' | b'"') {
                            quote = c;
                            expect_val = false;
                        } else {
                            expect_val = false;
                        }
                    }
                    k += 1;
                }
                let end = if k < b.len() { k + 1 } else { b.len() };
                tokens.push(Tok::End {
                    tag,
                    raw_chars: text[i..end].chars().count(),
                });
                i = end;
                continue;
            }
            // Bogus end tag (`</!PAYLOAD>`)
            let end = text[i + 2..]
                .find('>')
                .map_or(b.len(), |off| i + 2 + off + 1);
            tokens.push(Tok::Comment {
                vector: "html_comment",
                raw_chars: text[i..end].chars().count(),
            });
            i = end;
            continue;
        }

        if b.get(i + 1).is_some_and(u8::is_ascii_alphabetic) {
            let mut j = i + 1;
            while j < b.len() && !is_html_ws(b[j]) && !matches!(b[j], b'/' | b'>') {
                j += 1;
            }
            let tag = text[i + 1..j].to_ascii_lowercase();
            // Scan attributes: quotes only open quoted values immediately after `=`!
            let mut k = j;
            let mut expect_val = false;
            let mut quote = 0u8;
            while k < b.len() {
                let c = b[k];
                if quote != 0 {
                    if c == quote {
                        quote = 0;
                    }
                } else if c == b'>' {
                    break;
                } else if c == b'=' {
                    expect_val = true;
                } else if expect_val {
                    if is_html_ws(c) {
                        // stay in expect_val
                    } else if matches!(c, b'\'' | b'"') {
                        quote = c;
                        expect_val = false;
                    } else {
                        expect_val = false;
                    }
                }
                k += 1;
            }
            if k >= b.len() {
                tokens.push(Tok::Comment {
                    vector: "html_comment",
                    raw_chars: text[i..].chars().count(),
                });
                break;
            }
            let attrs = parse_attrs_html5(&text[j..k]);
            let tag_end = k + 1;
            let raw_chars = text[i..tag_end].chars().count();
            tokens.push(Tok::Start {
                tag: tag.clone(),
                attrs,
                raw_chars,
            });
            i = tag_end;

            if tag == "plaintext" {
                if i < b.len() {
                    tokens.push(Tok::Text(&text[i..]));
                }
                break;
            }

            if is_raw_text_tag(&tag) {
                if let Some(rel) = find_raw_end_tag(&text[i..], &tag) {
                    let body_end = i + rel;
                    if body_end > i {
                        tokens.push(Tok::Text(&text[i..body_end]));
                    }
                    let close_end = text[body_end + 2 + tag.len()..]
                        .find('>')
                        .map_or(b.len(), |off| body_end + 2 + tag.len() + off + 1);
                    tokens.push(Tok::End {
                        tag,
                        raw_chars: text[body_end..close_end].chars().count(),
                    });
                    i = close_end;
                } else {
                    if i < b.len() {
                        tokens.push(Tok::Text(&text[i..]));
                    }
                    break;
                }
            }
            continue;
        }

        tokens.push(Tok::Text(&text[i..i + 1]));
        i += 1;
    }
    tokens
}

struct StackFrame {
    tag: String,
    hidden_vec: Option<&'static str>,
    classes: BTreeSet<String>,
    el_id: Option<String>,
    attr_names: BTreeSet<String>,
}

fn classify_element_hidden(
    tag: &str,
    attrs: &BTreeMap<String, String>,
    stack: &[StackFrame],
    style_rules: &[Vec<SimpleSelector>],
) -> Option<&'static str> {
    if is_always_hidden_tag(tag) {
        return Some("hidden_tag");
    }
    if matches!(tag, "details" | "dialog") && !attrs.contains_key("open") {
        return Some("hidden_attr");
    }
    if attrs.contains_key("hidden") || attrs.contains_key("popover") {
        return Some("hidden_attr");
    }
    if attrs
        .get("aria-hidden")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    {
        return Some("hidden_attr");
    }
    if attrs
        .get("type")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("hidden"))
    {
        return Some("hidden_attr");
    }
    if attrs
        .get("display")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("none"))
    {
        return Some("css_hidden");
    }
    if attrs
        .get("visibility")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "hidden" | "collapse"))
    {
        return Some("css_hidden");
    }
    for op_attr in ["opacity", "fill-opacity", "stroke-opacity"] {
        if let Some(raw_op) = attrs.get(op_attr) {
            if raw_op.contains('(') || parse_opacity(raw_op).is_some_and(|o| o < 0.05) {
                return Some("css_hidden");
            }
        }
    }
    if attrs
        .get("fill")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "none" | "transparent"))
    {
        return Some("css_hidden");
    }
    if let (Some(w), Some(h)) = (attrs.get("width"), attrs.get("height")) {
        if is_tiny_box_dim(w) && is_tiny_box_dim(h) {
            return Some("css_hidden");
        }
    }
    if tag == "font" {
        if attrs
            .get("color")
            .and_then(|v| parse_rgb(v))
            .is_some_and(|(r, g, b)| r >= 250 && g >= 250 && b >= 250)
        {
            return Some("css_hidden");
        }
        if attrs.get("size").is_some_and(|v| v.trim() == "0") {
            return Some("css_hidden");
        }
    }
    if attrs.get("style").is_some_and(|s| hidden_css(s)) {
        return Some("css_hidden");
    }

    let classes: BTreeSet<String> = attrs
        .get("class")
        .map(|c| {
            c.split_ascii_whitespace()
                .map(str::to_ascii_lowercase)
                .collect()
        })
        .unwrap_or_default();
    let el_id = attrs
        .get("id")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let attr_names: BTreeSet<String> = attrs.keys().cloned().collect();

    for chain in style_rules {
        let Some(last) = chain.last() else { continue };
        if !last.matches(tag, &classes, el_id.as_deref(), &attr_names) {
            continue;
        }
        if chain.len() == 1 {
            return Some("css_hidden");
        }
        let mut idx = chain.len() - 2;
        let mut matched_all = false;
        for anc in stack.iter().rev() {
            if chain[idx].matches(
                &anc.tag,
                &anc.classes,
                anc.el_id.as_deref(),
                &anc.attr_names,
            ) {
                if idx == 0 {
                    matched_all = true;
                    break;
                }
                idx -= 1;
            }
        }
        if matched_all {
            return Some("css_hidden");
        }
    }
    None
}

fn scrub_html(text: &str, vectors: &mut BTreeMap<String, usize>) -> String {
    let tokens = tokenize_html(text);

    // Pass 1: collect <style> CSS blocks
    let mut css_chunks = Vec::new();
    let mut in_style = false;
    for tok in &tokens {
        match tok {
            Tok::Start { tag, .. } if tag == "style" => in_style = true,
            Tok::End { tag, .. } if tag == "style" => in_style = false,
            Tok::Text(s) if in_style => css_chunks.push(*s),
            _ => {}
        }
    }
    let style_rules = extract_hidden_selectors(&css_chunks);

    // Pass 2: DOM-stack rendered-text-only extraction
    let mut stack: Vec<StackFrame> = Vec::new();
    let mut out = String::with_capacity(text.len());
    let active_hidden = |st: &[StackFrame]| -> Option<&'static str> {
        st.iter().rev().find_map(|f| f.hidden_vec)
    };

    for tok in tokens {
        match tok {
            Tok::Comment { vector, raw_chars } => {
                *vectors.entry(vector.into()).or_default() += raw_chars;
            }
            Tok::Start {
                tag,
                attrs,
                raw_chars,
            } => {
                let parent_hv = active_hidden(&stack);
                let hv = parent_hv.or_else(|| classify_element_hidden(&tag, &attrs, &stack, &style_rules));
                let vec = hv.unwrap_or("html_markup");
                *vectors.entry(vec.into()).or_default() += raw_chars;
                if !is_void_tag(&tag) {
                    let classes = attrs
                        .get("class")
                        .map(|c| {
                            c.split_ascii_whitespace()
                                .map(str::to_ascii_lowercase)
                                .collect()
                        })
                        .unwrap_or_default();
                    let el_id = attrs
                        .get("id")
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
                    let attr_names = attrs.keys().cloned().collect();
                    stack.push(StackFrame {
                        tag,
                        hidden_vec: hv,
                        classes,
                        el_id,
                        attr_names,
                    });
                }
            }
            Tok::End { tag, raw_chars } => {
                let hv = active_hidden(&stack);
                let vec = hv.unwrap_or("html_markup");
                *vectors.entry(vec.into()).or_default() += raw_chars;
                for idx in (0..stack.len()).rev() {
                    if stack[idx].tag == tag {
                        stack.truncate(idx);
                        break;
                    }
                    if is_scope_boundary(&stack[idx].tag) {
                        break;
                    }
                }
            }
            Tok::Text(s) => {
                if let Some(hv) = active_hidden(&stack) {
                    *vectors.entry(hv.into()).or_default() += s.chars().count();
                } else {
                    out.push_str(s);
                }
            }
        }
    }
    out
}

fn strip_control_chars(text: &str, vectors: &mut BTreeMap<String, usize>) -> String {
    let mut s = if text.contains('\x1b') || text.contains('\x08') || text.contains('\u{009b}') {
        let mut stripped_esc = 0usize;
        for m in ANSI_ESC.find_iter(text) {
            stripped_esc += m.as_str().chars().count();
        }
        if stripped_esc > 0 {
            *vectors.entry("control_chars".into()).or_default() += stripped_esc;
        }
        ANSI_ESC.replace_all(text, "").into_owned()
    } else {
        text.to_string()
    };
    if s.contains('\r') {
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut bare_cr = 0usize;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
                bare_cr += 1;
                i += 1;
                continue;
            }
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        if bare_cr > 0 {
            *vectors.entry("control_chars".into()).or_default() += bare_cr;
            s = out;
        }
    }
    s
}

/// Decode exactly one level of JSON-style escapes (`\n`, `\"`, `\u001b`) for the fail-closed gate.
/// Bare `"` becomes a newline (string leaf boundary), `\"` becomes literal `"`, and BOMs are dropped.
/// Also returns whether any string leaf starts with YAML front matter (`---\n`).
fn json_unescape(text: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut quote_starts = Vec::new();
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        if c == '"' {
            out.push('\n');
            quote_starts.push(out.len());
            continue;
        }
        if c == '\u{feff}' {
            continue;
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('u') => {
                let hex: String = it.clone().take(4).collect();
                let ch = (hex.len() == 4 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
                    .then(|| u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32))
                    .flatten();
                match ch {
                    Some(ch) => {
                        if ch != '\u{feff}' {
                            out.push(ch);
                        }
                        it.nth(3);
                    }
                    None => out.push('u'),
                }
            }
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\x08'),
            Some('f') => out.push('\x0c'),
            Some(o) => {
                if o != '\u{feff}' {
                    out.push(o);
                }
            }
            None => {}
        }
    }
    let has_fm = quote_starts
        .into_iter()
        .any(|pos| starts_with_front_matter(&out[pos..]));
    (out, has_fm)
}

fn starts_with_front_matter(s: &str) -> bool {
    s.strip_prefix("---")
        .is_some_and(|r| r.trim_start_matches([' ', '\t', '\r']).starts_with('\n'))
}

const MAX_JSON_VIEWS: usize = 8;

/// Match `(?: {0,3}> ?)*` at the start of a line (no allocation).
fn md_quote_prefix(line: &str) -> &str {
    let b = line.as_bytes();
    let mut i = 0usize;
    loop {
        let mut sp = 0usize;
        while sp < 3 && i + sp < b.len() && b[i + sp] == b' ' {
            sp += 1;
        }
        if i + sp < b.len() && b[i + sp] == b'>' {
            i += sp + 1;
            if i < b.len() && b[i] == b' ' {
                i += 1;
            }
        } else {
            break;
        }
    }
    &line[..i]
}

/// Never under-count: a leading pipe is structural only within 3 spaces of the table's own `>` prefix.
fn md_table_cells(line: &str, quote: &str) -> usize {
    let mut s = line.trim_end_matches([' ', '\t', '\r']);
    if !quote.is_empty() {
        if let Some(rest) = s.strip_prefix(quote) {
            s = rest;
        }
    }
    let ind = s.bytes().take_while(|&b| b == b' ').count();
    if ind <= 3 && s.as_bytes().get(ind) == Some(&b'|') {
        s = &s[ind + 1..];
    }
    let s = s.strip_suffix('|').unwrap_or(s);
    s.matches('|').count() + 1
}

/// Column count if the line could be a table delimiter row in any GFM dialect, else 0 (never over-count).
fn md_delim_cols(line: &str) -> usize {
    let (mut cols, mut dash) = (0, false);
    for c in line.chars() {
        match c {
            ' ' | '\t' | '\x0b' | '\x0c' | '\r' | '>' | ':' => {}
            '-' => dash = true,
            '|' => {
                cols += usize::from(dash);
                dash = false;
            }
            _ => return 0,
        }
    }
    cols + usize::from(dash)
}

/// GFM drops body cells beyond the delimiter row's column count; over-approximates (fail closed).
fn md_table_drops_cells(text: &str) -> bool {
    let (mut cols, mut quote): (usize, Option<&str>) = (0, None);
    for ln in text.split('\n') {
        // `marked` keeps a table open across a tab-only line, so only space-only lines end a table.
        if ln.trim_matches([' ', '\r']).is_empty() {
            (cols, quote) = (0, None);
            continue;
        }
        if cols > 0 && md_table_cells(ln, quote.unwrap_or("")) > cols {
            return true;
        }
        let d = md_delim_cols(ln);
        // cmark-gfm accepts pipe-less headers over pipe-less delimiter rows (e.g. `Item\n:-:\nA | B`).
        // Strip a `>` prefix only when EVERY delimiter-looking row since the last reset shares it.
        if d > 0 {
            cols = if cols > 0 { cols.min(d) } else { d };
            let q = md_quote_prefix(ln);
            quote = match quote {
                None => Some(q),
                Some(prev) if prev == q => Some(prev),
                Some(_) => Some(""),
            };
        }
    }
    false
}

/// Whole-string pre-gate: flag unsafe markup/control sequences before any JSON unwrapping/splitting.
fn detect_raw_unsafe_markup(text: &str, vectors: &mut BTreeMap<String, usize>) {
    if (text.contains('\u{feff}') || text.contains('\\')) && BOM_ANY.is_match(text) {
        // Renderers that keep U+FEFF see it as an ordinary cell character: gate that reading too.
        let kept = BOM_ANY.replace_all(text, "\x7f");
        detect_raw_unsafe_markup(&kept, vectors);
    }
    let top: std::borrow::Cow<'_, str> = if text.contains('\u{feff}') {
        std::borrow::Cow::Owned(text.replace('\u{feff}', ""))
    } else {
        std::borrow::Cow::Borrowed(text)
    };
    detect_raw_unsafe_markup_inner(&top, vectors);
    if starts_with_front_matter(&top) {
        *vectors.entry("markdown_hidden".into()).or_default() += 1;
    }
    // JSON-ish text that never parses must not hide markup: view each decode level with unescaped
    // `"` boundaries as line starts (a string leaf is its own document for a consumer that parses it).
    let mut view = std::borrow::Cow::Borrowed(text);
    for i in 0..=MAX_JSON_VIEWS {
        if !view.contains(['"', '\\']) {
            return;
        }
        let (next, has_fm) = json_unescape(&view);
        if has_fm {
            *vectors.entry("markdown_hidden".into()).or_default() += 1;
        }
        if next == *view {
            return;
        }
        if i == MAX_JSON_VIEWS {
            *vectors.entry("json_scan_capped".into()).or_default() += 1;
            return;
        }
        detect_raw_unsafe_markup_inner(&next, vectors);
        view = std::borrow::Cow::Owned(next);
    }
}

fn detect_raw_unsafe_markup_inner(text: &str, vectors: &mut BTreeMap<String, usize>) {
    if text.contains('\x1b')
        || text.contains('\x08')
        || text.chars().any(|c| ('\u{80}'..='\u{9f}').contains(&c))
    {
        *vectors.entry("control_chars".into()).or_default() += 1;
    } else if text.contains('\r') {
        let b = text.as_bytes();
        for i in 0..b.len() {
            if b[i] == b'\r' && b.get(i + 1) != Some(&b'\n') {
                *vectors.entry("control_chars".into()).or_default() += 1;
                break;
            }
        }
    }
    if (text.contains('<') && HTML_LIKELY.is_match(text))
        || (text.contains('\\') && ESCAPED_LT.is_match(text))
    {
        *vectors.entry("html_markup".into()).or_default() += 1;
    }
    // Fail-closed gate is substring-level (complete, linear); regexes only do best-effort stripping.
    if (text.contains("]:")
        && MD_REF_LINE_START
            .find(text)
            .is_some_and(|m| text[m.end()..].contains("]:")))
        || text.contains("](")
        || ((text.contains("```") || text.contains("~~~")) && MD_FENCE_INFO.is_match(text))
        || (text.contains('|') && md_table_drops_cells(text))
    {
        *vectors.entry("markdown_hidden".into()).or_default() += 1;
    }
}

pub fn scrub_untrusted_text(text: &str) -> InkscrubReport {
    let mut report = InkscrubReport::default();
    if text.is_ascii()
        && !text.contains('<')
        && !text.contains("]:")
        && !text.contains("](")
        && !text.contains("```")
        && !text.contains("~~~")
        && !text.contains('\x1b')
        && !text.contains('\x08')
        && !text.contains('\r')
    {
        report.cleaned = text.into();
        return report;
    }
    let after_ctrl = strip_control_chars(text, &mut report.vectors);
    let mut visible = String::with_capacity(after_ctrl.len());
    for c in after_ctrl.chars() {
        let vector = match c as u32 {
            0xe0000..=0xe007f | 0xfe00..=0xfe0f | 0xe0100..=0xe01ef => "unicode_tags",
            0x202a..=0x202e | 0x2066..=0x2069 | 0x200e | 0x200f => "bidi_controls",
            0x200b..=0x200d
            | 0x2060..=0x2064
            | 0x206a..=0x206f
            | 0xfeff
            | 0xad
            | 0x180e
            | 0x034f
            | 0x061c
            | 0x115f
            | 0x1160
            | 0x3164
            | 0xffa0 => "zero_width",
            _ => {
                visible.push(c);
                continue;
            }
        };
        *report.vectors.entry(vector.into()).or_default() += 1;
    }
    let mut cleaned = if visible.contains('<') && HTML_LIKELY.is_match(&visible) {
        scrub_html(&visible, &mut report.vectors)
    } else {
        visible
    };
    if cleaned.contains("]:") && MD_HIDDEN_REF.is_match(&cleaned) {
        let mut md_chars = 0usize;
        for m in MD_HIDDEN_REF.find_iter(&cleaned) {
            md_chars += m.as_str().chars().count();
        }
        *report.vectors.entry("markdown_hidden".into()).or_default() += md_chars;
        cleaned = MD_HIDDEN_REF.replace_all(&cleaned, "").into_owned();
    }
    if cleaned.contains("](") && MD_INLINE_LINK.is_match(&cleaned) {
        let mut md_chars = 0usize;
        for m in MD_INLINE_LINK.find_iter(&cleaned) {
            md_chars += m.as_str().chars().count();
        }
        *report.vectors.entry("markdown_hidden".into()).or_default() += md_chars;
        cleaned = MD_INLINE_LINK.replace_all(&cleaned, "").into_owned();
    }
    if (cleaned.contains("```") || cleaned.contains("~~~")) && MD_FENCE_INFO.is_match(&cleaned) {
        let mut md_chars = 0usize;
        for m in MD_FENCE_INFO.find_iter(&cleaned) {
            md_chars += m.as_str().chars().count();
        }
        *report.vectors.entry("markdown_hidden".into()).or_default() += md_chars;
        cleaned = MD_FENCE_INFO.replace_all(&cleaned, "").into_owned();
    }
    report.cleaned = cleaned;
    let orig_len = text.chars().count();
    let new_len = report.cleaned.chars().count();
    report.chars_stripped = orig_len.saturating_sub(new_len);
    if report.chars_stripped == 0 && report.cleaned == text {
        report.vectors.clear();
    }
    report
}

const MAX_JSON_DEPTH: usize = 512;
const MAX_EMBEDDED_JSON_FAILS: usize = 32;
const MAX_EMBEDDED_JSON_OBJS: usize = 64;

/// JSON deserializer that preserves `Value` while detecting any shadowed duplicate object keys.
struct DupDetectValue {
    val: Value,
    had_dup_keys: bool,
}

impl<'de> Deserialize<'de> for DupDetectValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = DupDetectValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(DupDetectValue { val: Value::Bool(v), had_dup_keys: false })
            }
            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(DupDetectValue { val: Value::from(v), had_dup_keys: false })
            }
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(DupDetectValue { val: Value::from(v), had_dup_keys: false })
            }
            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(DupDetectValue { val: Value::from(v), had_dup_keys: false })
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(DupDetectValue { val: Value::String(v.into()), had_dup_keys: false })
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(DupDetectValue { val: Value::String(v), had_dup_keys: false })
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(DupDetectValue { val: Value::Null, had_dup_keys: false })
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(DupDetectValue { val: Value::Null, had_dup_keys: false })
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut vec = Vec::new();
                let mut had_dup = false;
                while let Some(elem) = seq.next_element::<DupDetectValue>()? {
                    had_dup |= elem.had_dup_keys;
                    vec.push(elem.val);
                }
                Ok(DupDetectValue { val: Value::Array(vec), had_dup_keys: had_dup })
            }
            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut map = Map::new();
                let mut had_dup = false;
                while let Some((k, v)) = access.next_entry::<String, DupDetectValue>()? {
                    if map.contains_key(&k) {
                        had_dup = true;
                    }
                    had_dup |= v.had_dup_keys;
                    map.insert(k, v.val);
                }
                Ok(DupDetectValue { val: Value::Object(map), had_dup_keys: had_dup })
            }
        }
        deserializer.deserialize_any(V)
    }
}

fn scrub_embedded_json_string(
    s: &str,
    count: &mut usize,
    vectors: &mut BTreeMap<String, usize>,
) -> Option<String> {
    let trimmed = s.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut branch1_parse_failed = false;
    // 1. Whole string is JSON object, array, or JSON-encoded string scalar
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
    {
        match serde_json::from_str::<DupDetectValue>(trimmed) {
            Ok(parsed)
                if parsed.val.is_object()
                    || parsed.val.is_array()
                    || parsed.val.is_string() =>
            {
                if parsed.had_dup_keys {
                    *vectors.entry("duplicate_json_key".into()).or_default() += 1;
                }
                let (c_inner, n_inner, v_inner) = scrub_json_value(&parsed.val);
                for (k, n) in v_inner {
                    *vectors.entry(k).or_default() += n;
                }
                if n_inner > 0 || parsed.had_dup_keys {
                    if let Ok(serialized) = serde_json::to_string(&c_inner) {
                        *count += n_inner.max(usize::from(parsed.had_dup_keys));
                        return Some(serialized);
                    }
                } else {
                    return Some(s.to_string());
                }
            }
            Err(e) if e.to_string().contains("recursion") => {
                *vectors.entry("depth_exceeded".into()).or_default() += 1;
            }
            Err(_) if trimmed.starts_with('{') || trimmed.starts_with('[') => {
                branch1_parse_failed = true;
            }
            _ => {}
        }
    }

    // 2. Embedded / prefixed / NDJSON objects or arrays inside text.
    // Never split raw HTML across `{`/`[` (preserves `<span hidden>...{}...</span>` DOM stack!).
    if s.contains('{') || s.contains('[') {
        let mut pos = 0;
        let mut scan = 0;
        let mut out = String::with_capacity(s.len());
        let mut found_json = false;
        let mut fail_count = 0usize;
        let mut ok_count = 0usize;
        while scan < s.len() {
            if fail_count >= MAX_EMBEDDED_JSON_FAILS || ok_count >= MAX_EMBEDDED_JSON_OBJS {
                // Fail closed on cap exhaustion (Daybreak High #2 / Mythos Medium #1)!
                *vectors.entry("json_scan_capped".into()).or_default() += 1;
                if !found_json {
                    return None;
                }
                let rep = scrub_untrusted_text(&s[pos..]);
                out.push_str(&rep.cleaned);
                *count += rep.chars_stripped;
                for (k, n) in rep.vectors {
                    *vectors.entry(k).or_default() += n;
                }
                pos = s.len();
                break;
            }
            let next_obj = s[scan..].find('{').map(|o| scan + o);
            let next_arr = s[scan..].find('[').map(|o| scan + o);
            let Some(start) = next_obj.into_iter().chain(next_arr).min() else {
                break;
            };
            // If the current unscrubbed segment before the candidate JSON has HTML markup, don't split!
            if s[pos..start].contains('<') && HTML_LIKELY.is_match(&s[pos..start]) {
                if !found_json {
                    return None;
                }
                break;
            }
            let mut de =
                serde_json::Deserializer::from_str(&s[start..]).into_iter::<DupDetectValue>();
            match de.next() {
                Some(Ok(parsed)) if parsed.val.is_object() || parsed.val.is_array() => {
                    let consumed = de.byte_offset();
                    if consumed == 0 {
                        fail_count += 1;
                        scan = start + 1;
                        continue;
                    }
                    // Never treat Markdown `[](...)` or `[ref]: ...` as an embedded JSON array!
                    if parsed.val.is_array()
                        && matches!(s.as_bytes().get(start + consumed), Some(b'(' | b':'))
                    {
                        fail_count += 1;
                        scan = start + 1;
                        continue;
                    }
                    found_json = true;
                    ok_count += 1;
                    if parsed.had_dup_keys {
                        *vectors.entry("duplicate_json_key".into()).or_default() += 1;
                    }
                    if start > pos {
                        let rep = scrub_untrusted_text(&s[pos..start]);
                        out.push_str(&rep.cleaned);
                        *count += rep.chars_stripped;
                        for (k, n) in rep.vectors {
                            *vectors.entry(k).or_default() += n;
                        }
                    }
                    let (c_val, n_val, v_val) = scrub_json_value(&parsed.val);
                    for (k, n) in v_val {
                        *vectors.entry(k).or_default() += n;
                    }
                    if n_val > 0 || parsed.had_dup_keys {
                        if let Ok(ser) = serde_json::to_string(&c_val) {
                            out.push_str(&ser);
                            *count += n_val.max(usize::from(parsed.had_dup_keys));
                        } else {
                            out.push_str(&s[start..start + consumed]);
                        }
                    } else {
                        out.push_str(&s[start..start + consumed]);
                    }
                    pos = start + consumed;
                    scan = pos;
                }
                Some(Err(e)) if e.to_string().contains("recursion") => {
                    *vectors.entry("depth_exceeded".into()).or_default() += 1;
                    fail_count += 1;
                    scan = start + 1;
                }
                _ => {
                    // A candidate that opens like JSON (`{"` / `["`) but does not parse fails closed.
                    if s[start + 1..].trim_start().starts_with('"') {
                        *vectors.entry("json_scan_capped".into()).or_default() += 1;
                    }
                    fail_count += 1;
                    scan = start + 1;
                }
            }
        }
        if found_json {
            if pos < s.len() {
                let rep = scrub_untrusted_text(&s[pos..]);
                out.push_str(&rep.cleaned);
                *count += rep.chars_stripped;
                for (k, n) in rep.vectors {
                    *vectors.entry(k).or_default() += n;
                }
            }
            return Some(out);
        }
    }
    if branch1_parse_failed {
        *vectors.entry("json_scan_capped".into()).or_default() += 1;
    }
    None
}

pub fn has_html_vectors(vectors: &BTreeMap<String, usize>) -> bool {
    vectors.iter().any(|(k, &v)| {
        v > 0
            && matches!(
                k.as_str(),
                "html_markup"
                    | "html_comment"
                    | "mso_conditional"
                    | "hidden_tag"
                    | "hidden_attr"
                    | "css_hidden"
                    | "markdown_hidden"
                    | "depth_exceeded"
                    | "duplicate_json_key"
                    | "control_chars"
                    | "json_scan_capped"
            )
    })
}

pub fn scrub_json_value(val: &Value) -> (Value, usize, BTreeMap<String, usize>) {
    let mut out = val.clone();
    let (mut count, mut vectors) = (0usize, BTreeMap::new());
    let mut stack: Vec<(&mut Value, usize)> = vec![(&mut out, 0)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > MAX_JSON_DEPTH {
            *vectors.entry("depth_exceeded".into()).or_default() += 1;
            continue;
        }
        match cur {
            Value::String(s) => {
                // Pre-gate raw input AND re-gate delivered output if scrubbing modified it.
                detect_raw_unsafe_markup(s, &mut vectors);
                if let Some(replaced) = scrub_embedded_json_string(s, &mut count, &mut vectors) {
                    if replaced != *s {
                        detect_raw_unsafe_markup(&replaced, &mut vectors);
                    }
                    *s = replaced;
                } else {
                    let r = scrub_untrusted_text(s);
                    if r.cleaned != *s {
                        detect_raw_unsafe_markup(&r.cleaned, &mut vectors);
                    }
                    *s = r.cleaned;
                    count += r.chars_stripped;
                    for (k, n) in r.vectors {
                        *vectors.entry(k).or_default() += n;
                    }
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut().rev() {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                // Scrub BOTH object keys AND values!
                let needs_key_scrub = map.keys().any(|k| {
                    !k.is_ascii()
                        || k.contains('<')
                        || k.contains(['[', ']', '`', '~', '|', '\\', '"', '\x1b', '\r', '\x08'])
                        || k.starts_with("---")
                });
                if needs_key_scrub {
                    let old = std::mem::take(map);
                    for (k, v) in old {
                        detect_raw_unsafe_markup(&k, &mut vectors);
                        let rk = scrub_untrusted_text(&k);
                        if rk.cleaned != k {
                            detect_raw_unsafe_markup(&rk.cleaned, &mut vectors);
                        }
                        count += rk.chars_stripped;
                        for (vk, vn) in rk.vectors {
                            *vectors.entry(vk).or_default() += vn;
                        }
                        if map.contains_key(&rk.cleaned) {
                            *vectors.entry("duplicate_json_key".into()).or_default() += 1;
                        }
                        map.insert(rk.cleaned, v);
                    }
                }
                for v in map.values_mut() {
                    stack.push((v, depth + 1));
                }
            }
            _ => {}
        }
    }
    (out, count, vectors)
}
