//! Offline log redaction. Keep one log line in memory and track PEM boundaries across lines.

use crate::providers::PROVIDER_REGISTRY;
use crate::store::{find_handle_spans, parse_handle};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::bytes::Regex;
use std::io::{self, BufRead, Write};
use std::sync::LazyLock;

const MASK: &[u8] = b"[REDACTED]";
pub const MAX_SCRUB_LINE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_SPLIT_LOOKBACK: usize = 64 * 1024; // 64 KiB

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

fn reserve_capped(buf: &mut Vec<u8>, additional: usize, max_bytes: usize) {
    let needed = buf.len() + additional;
    if needed > buf.capacity() {
        let target = needed
            .checked_next_power_of_two()
            .unwrap_or(max_bytes)
            .min(max_bytes)
            .max(needed);
        buf.reserve_exact(target - buf.len());
    }
}

/// Read from `input` into `buf` until `b'\n'`, EOF, or `buf.len() == max_bytes`, retrying `EINTR`.
fn read_until_bounded(
    input: &mut impl BufRead,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<(usize, bool)> {
    let mut appended = 0usize;
    while buf.len() < max_bytes {
        let available = match input.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok((appended, true));
        }
        let remaining = max_bytes - buf.len();
        let window = &available[..available.len().min(remaining)];
        if let Some(nl_pos) = window.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            reserve_capped(buf, take, max_bytes);
            buf.extend_from_slice(&window[..take]);
            input.consume(take);
            appended += take;
            return Ok((appended, true));
        }
        let take = window.len();
        reserve_capped(buf, take, max_bytes);
        buf.extend_from_slice(window);
        input.consume(take);
        appended += take;
    }
    Ok((appended, false))
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn ends_with_auth_scheme(prefix: &[u8]) -> bool {
    for kw in [b"bearer".as_slice(), b"basic".as_slice()] {
        if prefix.len() >= kw.len()
            && prefix[prefix.len() - kw.len()..].eq_ignore_ascii_case(kw)
            && (prefix.len() == kw.len() || !is_word_byte(prefix[prefix.len() - kw.len() - 1]))
        {
            return true;
        }
    }
    false
}

fn has_unclosed_assigned_quote(window: &[u8]) -> bool {
    let Some(assign_rel) = window.iter().rposition(|&b| b == b'=' || b == b':') else {
        return false;
    };
    let after = &window[assign_rel + 1..];
    let Some(first_non_ws) = after.iter().position(|&b| b != b' ' && b != b'\t') else {
        return false;
    };
    let quote = after[first_non_ws];
    if quote != b'"' && quote != b'\'' {
        return false;
    }
    let mut escaped = false;
    for &b in &after[first_non_ws + 1..] {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if b == quote {
            return false;
        }
    }
    true
}

fn find_safe_split(line: &[u8], min_idx: usize) -> usize {
    for idx in (min_idx..line.len()).rev() {
        if matches!(line[idx], b' ' | b'\t') {
            if idx == 0 || matches!(line[idx - 1], b' ' | b'\t' | b':' | b'=') {
                continue;
            }
            let next_non_ws = line[idx..].iter().copied().find(|&b| b != b' ' && b != b'\t');
            if !matches!(next_non_ws, Some(b) if b != b':' && b != b'=') {
                continue;
            }
            if ends_with_auth_scheme(&line[..idx]) {
                continue;
            }
            if line[idx.saturating_sub(64)..idx]
                .windows(5)
                .any(|w| w == b"-----")
            {
                continue;
            }
            if has_unclosed_assigned_quote(&line[idx.saturating_sub(256)..idx]) {
                continue;
            }
            return idx;
        }
    }
    for idx in (min_idx..line.len().saturating_sub(1)).rev() {
        if matches!(line[idx], b',' | b'}' | b']')
            && matches!(line[idx + 1], b'"' | b'{')
            && !has_unclosed_assigned_quote(&line[idx.saturating_sub(256)..=idx])
        {
            return idx + 1;
        }
    }
    line.len()
}

pub(crate) fn scrub_with_limit(
    mut input: impl BufRead,
    mut output: impl Write,
    max_line_bytes: usize,
) -> io::Result<ScrubStats> {
    let max_bytes = max_line_bytes.max(128);
    let mut stats = ScrubStats::default();
    let mut line = Vec::new();
    let mut decoded = Vec::new();
    let mut pem_end = Vec::new();
    loop {
        let (appended, ended_line) = read_until_bounded(&mut input, &mut line, max_bytes)?;
        stats.bytes += appended as u64;
        if line.is_empty() {
            break;
        }
        let split_at = if ended_line {
            line.len()
        } else if !pem_end.is_empty() && !line.windows(pem_end.len()).any(|w| w == pem_end) {
            let keep = pem_end.len().saturating_sub(1).min(max_bytes / 2);
            line.drain(..line.len() - keep);
            continue;
        } else {
            let lookback = (max_bytes / 2).min(MAX_SPLIT_LOOKBACK);
            find_safe_split(&line, line.len() - lookback)
        };

        let mut rest = &line[..split_at];
        let mut tail_pem_keep = 0usize;
        loop {
            if !pem_end.is_empty() {
                let Some(end) = rest.windows(pem_end.len()).position(|w| w == pem_end) else {
                    if !ended_line {
                        tail_pem_keep = rest
                            .len()
                            .min(pem_end.len().saturating_sub(1))
                            .min(split_at.saturating_sub(1));
                    }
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

        if ended_line {
            line.clear();
        } else {
            let drain_to = split_at.saturating_sub(tail_pem_keep);
            line.drain(..drain_to);
        }
    }
    output.flush()?;
    Ok(stats)
}

/// Scrub arbitrary log bytes, preserving surrounding text and line endings.
pub fn scrub(input: impl BufRead, output: impl Write) -> io::Result<ScrubStats> {
    scrub_with_limit(input, output, MAX_SCRUB_LINE_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FlakyBufReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
        fail_next: bool,
    }

    impl<'a> FlakyBufReader<'a> {
        fn new(data: &'a [u8], step: usize) -> Self {
            Self {
                data,
                pos: 0,
                step,
                fail_next: true,
            }
        }
    }

    impl io::Read for FlakyBufReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.fail_next {
                self.fail_next = false;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "simulated EINTR"));
            }
            self.fail_next = true;
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(buf.len()).min(self.step);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    impl BufRead for FlakyBufReader<'_> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.fail_next {
                self.fail_next = false;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "simulated EINTR"));
            }
            self.fail_next = true;
            let end = (self.pos + self.step).min(self.data.len());
            Ok(&self.data[self.pos..end])
        }

        fn consume(&mut self, amt: usize) {
            self.pos += amt;
        }
    }

    #[test]
    fn scrub_handles_eintr_and_giant_newlineless_chunks_without_splitting_secrets() {
        let mut payload = Vec::new();
        for _ in 0..40 {
            payload.extend_from_slice(b"status=200 ");
        }
        // Place secrets across small 256-byte chunk boundaries without any newline
        payload.extend_from_slice(b"Authorization: Bearer opaqueBoundaryToken999 ");
        for _ in 0..30 {
            payload.extend_from_slice(b"ok=1 ");
        }
        payload.extend_from_slice(b"API_KEY=\"quoted boundary secret\" ");
        for _ in 0..30 {
            payload.extend_from_slice(b"ok=2 ");
        }
        payload.extend_from_slice(
            b"-----BEGIN PRIVATE KEY-----c3ludGhldGlj-----END PRIVATE KEY----- tail",
        );

        let reader = FlakyBufReader::new(&payload, 17);
        let mut out = Vec::new();
        let stats = scrub_with_limit(reader, &mut out, 256).unwrap();
        assert_eq!(stats.bytes, payload.len() as u64);
        assert_eq!(stats.redactions, 3);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("opaqueBoundaryToken999"), "{text}");
        assert!(!text.contains("quoted boundary secret"), "{text}");
        assert!(!text.contains("c3ludGhldGlj"), "{text}");
        assert!(text.ends_with("[REDACTED] tail"), "{text}");
    }
}
