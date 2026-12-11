//! Offline log redaction. Keep one log line in memory and track PEM boundaries across lines.

use crate::providers::PROVIDER_REGISTRY;
use crate::store::{find_handle_spans, parse_handle};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::bytes::Regex;
use std::io::{self, BufRead, Write};
use std::sync::LazyLock;

const MASK: &[u8] = b"[REDACTED]";

static DIRECT: LazyLock<Regex> = LazyLock::new(|| {
    let mut tokens = vec![regex::escape("whsec_")];
    let mut urls = Vec::new();
    let mut names = vec!["API_KEY".to_string()];
    for provider in PROVIDER_REGISTRY {
        names.extend(provider.env_names.iter().map(|name| regex::escape(name)));
        for prefix in provider.value_prefixes {
            if prefix.ends_with("://") {
                urls.push(regex::escape(prefix));
            } else {
                tokens.push(regex::escape(prefix));
            }
        }
    }
    let urls = urls.join("|");
    let tokens = tokens.join("|");
    let names = names.join("|");
    let context =
        format!(r#"(?i:\b(?:Bearer|Basic)[ \t]+|(?:\b(?:{names})|_API_KEY)["']?[ \t]*[:=][ \t]*)"#);
    let field = r#""(?:\\[^\r\n]|[^"\\\r\n])*"?|'(?:\\[^\r\n]|[^'\\\r\n])*'?|[^\s"'<>;,\[\]{})]+"#;
    Regex::new(&format!(
        r#"(?-u:{context}(?P<field>{field})|\b(?i:{urls})[^\s"'<>]+|\b(?:{tokens})[A-Za-z0-9_+./=-]+)"#
    )).expect("valid credential patterns")
});

static ENCODED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:[A-Za-z0-9_+/\-]{8,}={0,2})").unwrap());
static PEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----BEGIN ([A-Z0-9]+(?:[ -][A-Z0-9]+)*)-----").unwrap());

#[derive(Debug, Default)]
pub struct ScrubStats {
    pub bytes: u64,
    pub redactions: u64,
}

// Validate the JOSE header before treating dotted log text as a compact JWT.
fn jwt_end(input: &[u8], header: regex::bytes::Match<'_>) -> Option<usize> {
    let tail = input[header.end()..].strip_prefix(b".")?;
    let url_char = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let payload = tail.iter().take_while(|b| url_char(b)).count();
    let signature = tail[payload..].strip_prefix(b".")?;
    if payload == 0 {
        return None;
    }
    let json = URL_SAFE_NO_PAD.decode(header.as_bytes()).ok()?;
    let jose: serde_json::Value = serde_json::from_slice(&json).ok()?;
    jose.get("alg")?.as_str()?;
    Some(header.end() + 2 + payload + signature.iter().take_while(|b| url_char(b)).count())
}

fn encoded_secret(token: &[u8], decoded: &mut Vec<u8>) -> bool {
    // Hashes and UUIDs occur on nearly every trace line.
    if matches!(token.len(), 32 | 40 | 64) && token.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    if token.len() == 36
        && token.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return false;
    }
    let url_safe = token.contains(&b'_') || token.contains(&b'-');
    let engine = match (url_safe, token.ends_with(b"=")) {
        (false, true) => &STANDARD,
        (false, false) => &STANDARD_NO_PAD,
        (true, true) => &URL_SAFE,
        (true, false) => &URL_SAFE_NO_PAD,
    };
    decoded.clear();
    engine.decode_vec(token, decoded).is_ok()
        && (PEM.is_match(decoded)
            || (decoded.contains(&b'.')
                && ENCODED
                    .find_iter(decoded)
                    .any(|m| jwt_end(decoded, m).is_some()))
            || DIRECT.captures_iter(decoded).any(|m| {
                let span = secret_span(&m);
                !is_handle(&decoded[span])
            }))
}

fn secret_span(m: &regex::bytes::Captures<'_>) -> std::ops::Range<usize> {
    let Some(field) = m.name("field") else {
        return m.get(0).unwrap().range();
    };
    let mut span = field.range();
    let value = field.as_bytes();
    if matches!(value[0], b'\'' | b'"') {
        span.start += 1;
        if value.len() > 1 && value.last() == value.first() {
            span.end -= 1;
        }
    }
    span
}

fn is_handle(value: &[u8]) -> bool {
    value.starts_with(b"veil_")
        && std::str::from_utf8(value)
            .ok()
            .and_then(parse_handle)
            .is_some()
}

fn scrub_encoded(
    input: &[u8],
    output: &mut impl Write,
    decoded: &mut Vec<u8>,
    stats: &mut ScrubStats,
) -> io::Result<()> {
    let mut start = 0;
    for m in ENCODED.find_iter(input) {
        if m.start() < start {
            continue;
        }
        let jwt = jwt_end(input, m);
        if jwt.is_some() || encoded_secret(m.as_bytes(), decoded) {
            output.write_all(&input[start..m.start()])?;
            output.write_all(MASK)?;
            start = jwt.unwrap_or(m.end());
            stats.redactions += 1;
        }
    }
    output.write_all(&input[start..])
}

fn scrub_fields(
    input: &[u8],
    output: &mut impl Write,
    decoded: &mut Vec<u8>,
    stats: &mut ScrubStats,
) -> io::Result<()> {
    let mut start = 0;
    for m in DIRECT.captures_iter(input) {
        let range = secret_span(&m);
        let value = &input[range.clone()];
        scrub_encoded(
            &input[start..m.get(0).unwrap().start()],
            output,
            decoded,
            stats,
        )?;
        output.write_all(&input[m.get(0).unwrap().start()..range.start])?;
        if value.is_empty() || is_handle(value) {
            output.write_all(value)?;
        } else {
            // Preserve real capability handles even inside a larger redacted field.
            output.write_all(MASK)?;
            if value.windows(5).any(|w| w == b"veil_") {
                if let Ok(text) = std::str::from_utf8(value) {
                    for (_, _, handle) in find_handle_spans(text) {
                        output.write_all(handle.as_bytes())?;
                    }
                }
            }
            stats.redactions += 1;
        }
        start = range.end;
    }
    scrub_encoded(&input[start..], output, decoded, stats)
}

/// Scrub arbitrary log bytes, preserving surrounding text and line endings.
pub fn scrub(mut input: impl BufRead, mut output: impl Write) -> io::Result<ScrubStats> {
    let mut stats = ScrubStats::default();
    let mut line = Vec::new();
    let mut decoded = Vec::new();
    let mut pem_end = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        stats.bytes += line.len() as u64;
        let mut rest = line.as_slice();
        loop {
            if !pem_end.is_empty() {
                let Some(end) = rest.windows(pem_end.len()).position(|w| w == pem_end) else {
                    break;
                };
                rest = &rest[end + pem_end.len()..];
                pem_end.clear();
            }
            let Some(header) = PEM.captures(rest) else {
                scrub_fields(rest, &mut output, &mut decoded, &mut stats)?;
                break;
            };
            let m = header.get(0).unwrap();
            scrub_fields(&rest[..m.start()], &mut output, &mut decoded, &mut stats)?;
            output.write_all(MASK)?;
            stats.redactions += 1;
            pem_end.extend_from_slice(b"-----END ");
            pem_end.extend_from_slice(&header[1]);
            pem_end.extend_from_slice(b"-----");
            rest = &rest[m.end()..];
        }
    }
    output.flush()?;
    Ok(stats)
}
