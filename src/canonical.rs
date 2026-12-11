//! Invariant I4: Bijective canonical wire parsing (strict JSON, fixpoint URLs, HTTP headers & Host validation).

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use thiserror::Error;

const MAX_URL_UNQUOTE_ROUNDS: usize = 8;

/// Errors raised when an input fails strict canonical parsing or grammar-preservation checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    #[error("canonical parse error: {0}")]
    ParseError(String),
    #[error("grammar breakout error: {0}")]
    GrammarBreakout(String),
}

#[inline]
pub fn has_control_char(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

// ---------------------------------------------------------------------------
// Strict Canonical JSON Parsing (rejects duplicate keys at any depth, NaN/Inf, trailing bytes)
// ---------------------------------------------------------------------------

struct StrictJsonSeed;

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

struct StrictJsonVisitor;

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid canonical JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-standard JSON float constant rejected"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut vec = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonSeed)? {
            vec.push(elem);
        }
        Ok(Value::Array(vec))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut obj = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON key rejected: {key:?}"
                )));
            }
            let val = map.next_value_seed(StrictJsonSeed)?;
            obj.insert(key, val);
        }
        Ok(Value::Object(obj))
    }
}

/// Parse JSON strictly: valid UTF-8, no duplicate object keys at any nesting depth,
/// no NaN/Infinity constants, and no trailing non-whitespace bytes.
pub fn parse_canonical_json(raw: &[u8]) -> Result<Value, CanonicalError> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| CanonicalError::ParseError(format!("invalid UTF-8 in JSON payload: {e}")))?;
    parse_canonical_json_str(text)
}

/// Parse a UTF-8 JSON string strictly.
pub fn parse_canonical_json_str(text: &str) -> Result<Value, CanonicalError> {
    let mut de = serde_json::Deserializer::from_str(text);
    let val = StrictJsonSeed
        .deserialize(&mut de)
        .map_err(|e| CanonicalError::ParseError(e.to_string()))?;
    de.end()
        .map_err(|e| CanonicalError::ParseError(format!("trailing data after JSON value: {e}")))?;
    Ok(val)
}

/// Deterministic canonical JSON serialization (sorted keys, compact separators, UTF-8).
///
/// Because `serde_json::Map` uses `BTreeMap` by default, object keys are strictly sorted.
pub fn canonical_json_bytes(val: &Value) -> Result<Vec<u8>, CanonicalError> {
    serde_json::to_vec(val).map_err(|e| CanonicalError::ParseError(e.to_string()))
}

/// Structural shape of a JSON AST ignoring scalar leaf values (used for AST_Shape invariance).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstShape {
    Object(Vec<(String, AstShape)>),
    Array(Vec<AstShape>),
    Bool,
    Num,
    Str,
    Null,
}

/// Compute the structural AST shape of a JSON value.
pub fn ast_shape(val: &Value) -> AstShape {
    match val {
        Value::Null => AstShape::Null,
        Value::Bool(_) => AstShape::Bool,
        Value::Number(_) => AstShape::Num,
        Value::String(_) => AstShape::Str,
        Value::Array(arr) => AstShape::Array(arr.iter().map(ast_shape).collect()),
        Value::Object(map) => AstShape::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), ast_shape(v)))
                .collect(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Strict Percent Encoding / Decoding & Hostname / URL Canonicalization
// ---------------------------------------------------------------------------

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
#[inline]
fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Canonical percent-encoding matching `urllib.parse.quote(s, safe="")`.
pub fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if is_rfc3986_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Single-layer percent-decoding with strict UTF-8 validation.
/// If `plus_as_space` is true, `+` is decoded to ASCII space (for query / form-urlencoded).
pub fn percent_decode(input: &str, plus_as_space: bool) -> Result<String, CanonicalError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 < bytes.len() {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
            return Err(CanonicalError::ParseError(format!(
                "malformed percent-encoding in {input:?}"
            )));
        } else if plus_as_space && b == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        CanonicalError::ParseError(format!("invalid UTF-8 after percent-decoding {input:?}"))
    })
}

/// Encode query pairs canonically (`k=v&...` using RFC 3986 percent-encoding).
pub fn encode_query_pairs(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&percent_encode(k));
        out.push('=');
        out.push_str(&percent_encode(v));
    }
    out
}

/// Parse URL query or `application/x-www-form-urlencoded` string into `(key, value)` pairs.
pub fn parse_query_pairs(query: &str) -> Result<Vec<(String, String)>, CanonicalError> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        let k = percent_decode(raw_k, true)?;
        let v = percent_decode(raw_v, true)?;
        pairs.push((k, v));
    }
    Ok(pairs)
}

/// Validate an RFC-1123 hostname (already lowercased, trailing root dot stripped).
///
/// Also enforces RFC 3696 §2 / WHATWG URL host rules forbidding all-numeric final labels
/// and `0x`-hex dotted/single-label `inet_aton` aliases (e.g. `2130706433`, `0177.0.0.1`,
/// `127.1`, `0x7f.0.0.1`, `0x7f000001`) so `getaddrinfo` cannot reinterpret hostnames as IPv4.
fn is_valid_rfc1123_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let mut last_label = "";
    let mut all_numeric_or_hex_ip = true;
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
            return false;
        }
        if !bytes[bytes.len() - 1].is_ascii_lowercase()
            && !bytes[bytes.len() - 1].is_ascii_digit()
        {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        let is_dec = bytes.iter().all(|b| b.is_ascii_digit());
        let is_hex = label
            .strip_prefix("0x")
            .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()));
        if !is_dec && !is_hex {
            all_numeric_or_hex_ip = false;
        }
        last_label = label;
    }
    !(all_numeric_or_hex_ip || last_label.bytes().all(|b| b.is_ascii_digit()))
}

/// Normalize hostname: lowercase, strip trailing DNS root dot, collapse IPv4-mapped IPv6,
/// and enforce strict IP literal or RFC-1123 hostname (no wildcards, delimiters, or control chars).
pub fn canonicalize_hostname(raw_host: &str) -> Result<String, CanonicalError> {
    if has_control_char(raw_host) {
        return Err(CanonicalError::ParseError(format!(
            "control characters forbidden in hostname: {raw_host:?}"
        )));
    }
    let trimmed = raw_host.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(CanonicalError::ParseError(format!(
            "invalid hostname: {raw_host:?}"
        )));
    }
    let (bracketed, inner) = if trimmed.starts_with('[') && trimmed.ends_with(']') {
        (true, &trimmed[1..trimmed.len() - 1])
    } else {
        (false, trimmed.as_str())
    };
    let host = if !bracketed && inner.ends_with('.') {
        inner.trim_end_matches('.')
    } else {
        inner
    };
    if host.is_empty() || host.contains("..") || host.starts_with('.') {
        return Err(CanonicalError::ParseError(format!(
            "invalid hostname: {raw_host:?}"
        )));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Ok(v4.to_string())
                } else {
                    Ok(v6.to_string())
                }
            }
            IpAddr::V4(v4) => Ok(v4.to_string()),
        };
    }
    if bracketed {
        return Err(CanonicalError::ParseError(format!(
            "bracketed host must be a valid IPv6 literal: {raw_host:?}"
        )));
    }
    if !is_valid_rfc1123_host(host) {
        return Err(CanonicalError::ParseError(format!(
            "invalid RFC-1123 hostname (wildcards/delimiters forbidden): {raw_host:?}"
        )));
    }
    Ok(host.to_string())
}

/// Canonical parsed HTTP(S) URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub raw_path: String,
    pub normalized_path: String,
    pub query_pairs: Vec<(String, String)>,
}

impl CanonicalUrl {
    pub fn host_port(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn canonical_query(&self) -> String {
        encode_query_pairs(&self.query_pairs)
    }

    /// Re-encode normalized path segments canonically so `emit(parse(url))` is bijective.
    pub fn canonical_wire_path(&self) -> String {
        let encoded = self
            .normalized_path
            .split('/')
            .map(percent_encode)
            .collect::<Vec<_>>()
            .join("/");
        if encoded.starts_with('/') {
            encoded
        } else {
            format!("/{encoded}")
        }
    }

    pub fn rebuild_path_and_query(&self, override_pairs: Option<&[(String, String)]>) -> String {
        let wire_path = self.canonical_wire_path();
        let pairs = override_pairs.unwrap_or(&self.query_pairs);
        if pairs.is_empty() {
            wire_path
        } else {
            format!("{}?{}", wire_path, encode_query_pairs(pairs))
        }
    }
}

/// Parse authority (`host` or `host:port` or `[ipv6]` or `[ipv6]:port`), rejecting userinfo (`@`).
fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), CanonicalError> {
    if authority.is_empty() {
        return Err(CanonicalError::ParseError("missing host in URL".to_string()));
    }
    if authority.contains('@') {
        return Err(CanonicalError::ParseError(
            "URL userinfo (user:pass@host) forbidden".to_string(),
        ));
    }
    if authority.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(CanonicalError::ParseError(
            "whitespace forbidden in URL authority".to_string(),
        ));
    }

    let (raw_host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| CanonicalError::ParseError("unclosed IPv6 bracket".to_string()))?;
        let host_part = &authority[..=close];
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            (host_part, default_port)
        } else if let Some(p_str) = rest.strip_prefix(':') {
            let p = parse_port(p_str)?;
            (host_part, p)
        } else {
            return Err(CanonicalError::ParseError(format!(
                "malformed authority after IPv6 literal: {authority:?}"
            )));
        }
    } else if let Some((h_part, p_str)) = authority.rsplit_once(':') {
        if h_part.contains(':') {
            return Err(CanonicalError::ParseError(format!(
                "unbracketed IPv6 literal or multiple colons in authority: {authority:?}"
            )));
        }
        let p = parse_port(p_str)?;
        (h_part, p)
    } else {
        (authority, default_port)
    };

    let host = canonicalize_hostname(raw_host)?;
    Ok((host, port))
}

fn parse_port(p_str: &str) -> Result<u16, CanonicalError> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CanonicalError::ParseError(format!(
            "invalid port: {p_str:?}"
        )));
    }
    let port: u16 = p_str
        .parse()
        .map_err(|_| CanonicalError::ParseError(format!("port out of range: {p_str:?}")))?;
    if port == 0 {
        return Err(CanonicalError::ParseError("port 0 is forbidden".to_string()));
    }
    Ok(port)
}

/// Strictly parse and normalize an HTTP(S) URL to fixpoint, rejecting traversal,
/// double/N-layer percent-encoding smuggling, encoded slashes (`%2f`), backslashes, CRLF, and userinfo.
pub fn parse_canonical_url(url: &str) -> Result<CanonicalUrl, CanonicalError> {
    if has_control_char(url) {
        return Err(CanonicalError::ParseError(
            "control characters (CRLF/NUL) forbidden in URL".to_string(),
        ));
    }
    if url.contains('\\') {
        return Err(CanonicalError::ParseError(
            "backslash forbidden in URL".to_string(),
        ));
    }

    let Some((raw_scheme, after_scheme)) = url.split_once("://") else {
        return Err(CanonicalError::ParseError(format!(
            "missing scheme separator '://' in URL: {url:?}"
        )));
    };
    let scheme = raw_scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(CanonicalError::ParseError(format!(
            "unsupported URL scheme: {scheme:?}"
        )));
    }
    let default_port = if scheme == "https" { 443 } else { 80 };

    // Split authority from path/query/fragment
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let remainder = &after_scheme[auth_end..];

    let (host, port) = parse_authority(authority, default_port)?;

    // Strip fragment (if any), then split path and query
    let without_frag = match remainder.split_once('#') {
        Some((before, _)) => before,
        None => remainder,
    };
    let (path_part, query_part) = match without_frag.split_once('?') {
        Some((p, q)) => (p, q),
        None => (without_frag, ""),
    };

    let raw_path = if path_part.is_empty() { "/" } else { path_part };

    // Iterative percent-unquoting to fixpoint (catches 2, 3, ... N-layer encoding!)
    let mut current = raw_path.to_string();
    let mut first_unquoted: Option<String> = None;
    let mut reached_fixpoint = false;

    for _round in 0..MAX_URL_UNQUOTE_ROUNDS {
        if has_control_char(&current) || current.contains('\\') {
            return Err(CanonicalError::ParseError(
                "control char or backslash in URL path".to_string(),
            ));
        }
        if current.contains('?') || current.contains('#') {
            return Err(CanonicalError::ParseError(format!(
                "smuggled query/fragment delimiter rejected in URL path: {raw_path:?}"
            )));
        }
        if current.split('/').any(|seg| {
            let base = seg.split(';').next().unwrap_or(seg);
            base == "." || base == ".."
        }) {
            return Err(CanonicalError::ParseError(format!(
                "path traversal segment rejected in {raw_path:?}"
            )));
        }

        let next_val = percent_decode(&current, false)?;
        if first_unquoted.is_none() {
            first_unquoted = Some(next_val.clone());
        }
        if next_val == current {
            reached_fixpoint = true;
            break;
        }
        // Reject encoded path separator (%2f / %2F) that alters path segmentation across decode layers
        let cur_slashes = current.bytes().filter(|&b| b == b'/').count();
        let next_slashes = next_val.bytes().filter(|&b| b == b'/').count();
        if next_slashes != cur_slashes {
            return Err(CanonicalError::ParseError(format!(
                "encoded path separator rejected in {raw_path:?}"
            )));
        }
        current = next_val;
    }

    if !reached_fixpoint {
        return Err(CanonicalError::ParseError(format!(
            "excessive nested percent-encoding rejected in {raw_path:?}"
        )));
    }

    if has_control_char(&current)
        || current.contains('\\')
        || current.contains('?')
        || current.contains('#')
    {
        return Err(CanonicalError::ParseError(format!(
            "forbidden character at URL fixpoint: {raw_path:?}"
        )));
    }
    if current.split('/').any(|seg| {
        let base = seg.split(';').next().unwrap_or(seg);
        base == "." || base == ".."
    }) {
        return Err(CanonicalError::ParseError(format!(
            "path traversal segment rejected at fixpoint in {raw_path:?}"
        )));
    }

    // Collapse consecutive slashes so POSIX `//` protocol-relative paths never survive!
    let base_src = first_unquoted.as_deref().unwrap_or(raw_path);
    let mut collapsed = String::with_capacity(base_src.len());
    let mut prev_slash = false;
    for ch in base_src.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if !collapsed.starts_with('/') {
        collapsed.insert(0, '/');
    }

    let query_pairs = parse_query_pairs(query_part)?;

    Ok(CanonicalUrl {
        scheme,
        host,
        port,
        raw_path: raw_path.to_string(),
        normalized_path: collapsed,
        query_pairs,
    })
}

/// Validate HTTP header name & value, rejecting CRLF / NUL / control characters and malformed names.
pub fn validate_header_name_value(name: &str, value: &str) -> Result<(), CanonicalError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(CanonicalError::ParseError(format!(
            "invalid HTTP header name: {name:?}"
        )));
    }
    if has_control_char(value) {
        return Err(CanonicalError::ParseError(format!(
            "control characters (CRLF/NUL) rejected in header {name:?}"
        )));
    }
    Ok(())
}

/// Validate and canonicalize HTTP headers, rejecting duplicate case-variant keys (e.g. `Host` vs `host`).
pub fn canonicalize_headers<I, K, V>(headers: I) -> Result<BTreeMap<String, String>, CanonicalError>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut seen_lower: BTreeMap<String, String> = BTreeMap::new();
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in headers {
        let hk = k.as_ref();
        let hv = v.as_ref();
        validate_header_name_value(hk, hv)?;
        let low = hk.to_ascii_lowercase();
        if let Some(prev) = seen_lower.get(&low) {
            return Err(CanonicalError::ParseError(format!(
                "duplicate case-variant HTTP header rejected: {prev:?} vs {hk:?}"
            )));
        }
        seen_lower.insert(low, hk.to_string());
        out.insert(hk.to_string(), hv.to_string());
    }
    Ok(out)
}

/// Verify that an HTTP `Host` header strictly matches the canonical target URL's `(host, port)`.
pub fn validate_host_header(
    url: &CanonicalUrl,
    host_header: &str,
) -> Result<(), CanonicalError> {
    let default_port = if url.scheme == "https" { 443 } else { 80 };
    let (hdr_host, hdr_port) = parse_authority(host_header.trim(), default_port)?;
    if hdr_host != url.host || hdr_port != url.port {
        return Err(CanonicalError::ParseError(format!(
            "Host header mismatch: header={hdr_host}:{hdr_port} vs url={}:{}",
            url.host, url.port
        )));
    }
    Ok(())
}
