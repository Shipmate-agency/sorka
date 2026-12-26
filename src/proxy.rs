//! Local HTTP + Ephemeral-CA HTTPS MITM Forward Proxy Server (`VeilCapHttpProxy`).
//!
//! Features:
//! - Strict RFC HTTP/1.1 wire parser with zero silent header normalization:
//!   - Rejects `Transfer-Encoding` (`I4_CHUNKED_FORBIDDEN`)
//!   - Rejects duplicate `Content-Length` (`I4_DUPLICATE_HEADER`)
//!   - Rejects duplicate `Host` (`I4_DUPLICATE_HOST`)
//!   - Rejects unsupported verbs (`I4_UNSUPPORTED_METHOD`)
//! - Real Ephemeral-CA HTTPS `CONNECT` MITM:
//!   - Strictly parses `host:port` / `[ipv6]:port` authority (`I4_INVALID_CONNECT`)
//!   - Verifies `Host` header on `CONNECT` matches target (`I3_HOST_MISMATCH`)
//!   - Enforces TLS SNI == CONNECT host inside the `rustls` handshake (`I3_SNI_MISMATCH`)
//!   - Enforces inner HTTP/1.1 `Host` & request-target binding to the tunnel origin
//!     (`I3_TUNNEL_HOST_MISMATCH`, `I3_TUNNEL_SCHEME_DOWNGRADE`)

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::{ServerConnection, StreamOwned};
use serde_json::{json, Map};

use crate::broker::{VeilCapBroker, VeilCapError};
use crate::canonical::{canonicalize_hostname, CanonicalError};
use crate::store::DEFAULT_AGENT_ID;
use crate::tls::{EphemeralCa, SniRejectCallback, TlsError};

pub const MAX_ACTIVE_CONNECTIONS: usize = 64;
pub(crate) const MAX_HEADER_LINE: usize = 65_536;
const MAX_HEADER_COUNT: usize = 256;
const MAX_BODY_BYTES: usize = 20 * 1024 * 1024; // 20 MiB
const INITIAL_BODY_CAP: usize = 8 * 1024;
const ALLOWED_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// Strictly parse `CONNECT host:port` (or `[ipv6]:port`) authority target.
pub fn parse_connect_authority(authority: &str) -> Result<(String, u16), CanonicalError> {
    let raw = authority.trim();
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '\0' | '/' | '?' | '#' | '@'))
    {
        return Err(CanonicalError::ParseError(format!(
            "invalid CONNECT authority: {authority:?}"
        )));
    }

    let (raw_host, port_str) = if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| {
            CanonicalError::ParseError(format!("invalid IPv6 CONNECT authority: {authority:?}"))
        })?;
        let host_part = &rest[..end];
        let after = &rest[end + 1..];
        let port_part = after.strip_prefix(':').ok_or_else(|| {
            CanonicalError::ParseError(format!("invalid IPv6 CONNECT authority: {authority:?}"))
        })?;
        if host_part.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(CanonicalError::ParseError(format!(
                "bracketed CONNECT host must be valid IPv6: {authority:?}"
            )));
        }
        (host_part, port_part)
    } else {
        let mut parts = raw.split(':');
        let h = parts.next().unwrap_or("");
        let p = parts.next().ok_or_else(|| {
            CanonicalError::ParseError(format!(
                "CONNECT authority must be host:port, got {authority:?}"
            ))
        })?;
        if parts.next().is_some() {
            return Err(CanonicalError::ParseError(format!(
                "CONNECT authority must be host:port, got {authority:?}"
            )));
        }
        (h, p)
    };

    if raw_host.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CanonicalError::ParseError(format!(
            "invalid CONNECT host/port: {authority:?}"
        )));
    }
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| {
            CanonicalError::ParseError(format!("CONNECT port out of range: {port_str}"))
        })?;

    let canon_host = canonicalize_hostname(raw_host)?;
    Ok((canon_host, port))
}

fn format_url_authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_strict_port(ps: &str) -> Option<u16> {
    if !ps.is_empty() && ps.bytes().all(|b| b.is_ascii_digit()) {
        ps.parse::<u16>().ok().filter(|&p| p >= 1)
    } else {
        None
    }
}

fn matches_authority(host_header: &str, expected_host: &str, expected_port: u16, default_port: u16) -> bool {
    let raw = host_header.trim();
    if raw.is_empty() || raw.contains('@') || raw.contains('/') || raw.contains('?') || raw.contains('#') {
        return false;
    }
    let (h_part, p_opt) = if let Some(rest) = raw.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let host_s = &rest[..end];
        let tail = &rest[end + 1..];
        let port = if tail.is_empty() {
            None
        } else if let Some(ps) = tail.strip_prefix(':') {
            let Some(p) = parse_strict_port(ps) else {
                return false;
            };
            Some(p)
        } else {
            return false;
        };
        (host_s, port)
    } else if let Some((h, ps)) = raw.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        let Some(p) = parse_strict_port(ps) else {
            return false;
        };
        (h, Some(p))
    } else {
        (raw, None)
    };

    let Ok(canon_hdr_host) = canonicalize_hostname(h_part) else {
        return false;
    };
    let hdr_port = p_opt.unwrap_or(default_port);
    canon_hdr_host == expected_host && hdr_port == expected_port
}

fn http_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

struct ActiveConnectionGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveConnectionGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        while cur < limit {
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
        None
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn reject_saturated_connection(mut stream: TcpStream) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    write_deny_response(
        &mut stream,
        "I4_PROXY_BUSY",
        "proxy active connection limit reached",
        503,
    );
    let _ = stream.shutdown(Shutdown::Write);
    let _ = stream.set_nonblocking(true);
    let mut discard = [0u8; 2048];
    for _ in 0..4 {
        match stream.read(&mut discard) {
            Ok(n) if n > 0 => continue,
            _ => break,
        }
    }
}

/// Real local HTTP + Ephemeral-CA HTTPS MITM proxy bound to `127.0.0.1` backed by `VeilCapBroker`.
pub struct VeilCapHttpProxy {
    pub broker: Arc<VeilCapBroker>,
    pub host: String,
    pub port: u16,
    pub enable_https_mitm: bool,
    ca: Arc<Mutex<Option<Arc<EphemeralCa>>>>,
    listener: Option<TcpListener>,
    shutdown: Arc<AtomicBool>,
    active_connections: Arc<AtomicUsize>,
    max_connections: usize,
    accept_thread: Option<JoinHandle<()>>,
}

impl VeilCapHttpProxy {
    pub fn bind(
        broker: Arc<VeilCapBroker>,
        host: impl Into<String>,
        port: u16,
        enable_https_mitm: bool,
    ) -> std::io::Result<Self> {
        let host_s = host.into();
        let addr_str = format!("{host_s}:{port}");
        let listener = TcpListener::bind(&addr_str)?;
        let actual_port = listener.local_addr()?.port();
        Ok(Self {
            broker,
            host: host_s,
            port: actual_port,
            enable_https_mitm,
            ca: Arc::new(Mutex::new(None)),
            listener: Some(listener),
            shutdown: Arc::new(AtomicBool::new(false)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            max_connections: MAX_ACTIVE_CONNECTIONS,
            accept_thread: None,
        })
    }

    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections.max(1);
        self
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    pub fn proxy_url(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
    }

    pub fn ensure_ca(&self) -> Result<Arc<EphemeralCa>, TlsError> {
        if !self.enable_https_mitm {
            return Err(TlsError::InvalidPem(
                "HTTPS MITM is disabled on this proxy instance".into(),
            ));
        }
        let mut guard = self.ca.lock().unwrap();
        if let Some(ca) = guard.as_ref() {
            return Ok(Arc::clone(ca));
        }
        let created = Arc::new(EphemeralCa::new()?);
        *guard = Some(Arc::clone(&created));
        Ok(created)
    }

    pub fn ca_cert_path(&self) -> Result<std::path::PathBuf, TlsError> {
        Ok(self.ensure_ca()?.ca_cert_path().to_path_buf())
    }

    pub fn ca_bundle_path(&self) -> Result<std::path::PathBuf, TlsError> {
        Ok(self.ensure_ca()?.ca_bundle_path().to_path_buf())
    }

    pub fn ca_private_dir(&self) -> Result<std::path::PathBuf, TlsError> {
        Ok(self.ensure_ca()?.private_dir().to_path_buf())
    }

    pub fn start(&mut self) {
        if self.accept_thread.is_some() {
            return;
        }
        let Some(listener) = self.listener.take() else {
            return;
        };
        let broker = Arc::clone(&self.broker);
        let ca_slot = Arc::clone(&self.ca);
        let shutdown = Arc::clone(&self.shutdown);
        let active_connections = Arc::clone(&self.active_connections);
        let max_connections = self.max_connections;
        let enable_https_mitm = self.enable_https_mitm;

        let handle = thread::spawn(move || {
            while !shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let Some(conn_guard) =
                            ActiveConnectionGuard::try_acquire(&active_connections, max_connections)
                        else {
                            reject_saturated_connection(stream);
                            continue;
                        };
                        let b = Arc::clone(&broker);
                        let c = Arc::clone(&ca_slot);
                        let _ = thread::Builder::new().spawn(move || {
                            let _conn_guard = conn_guard;
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
                            handle_client_connection(stream, b, c, enable_https_mitm);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
        self.accept_thread = Some(handle);
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        // Unblock listener.accept() cleanly.
        let wake_ip: IpAddr = self
            .host
            .parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let _ = TcpStream::connect_timeout(
            &SocketAddr::new(wake_ip, self.port),
            Duration::from_millis(200),
        );
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        // Drop ephemeral CA cleanly (removes temp files via EphemeralCa::drop).
        if let Ok(mut guard) = self.ca.lock() {
            guard.take();
        }
    }
}

impl Drop for VeilCapHttpProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

#[inline]
fn has_http_scheme(s: &str) -> bool {
    s.len() >= 7 && s.as_bytes()[..7].eq_ignore_ascii_case(b"http://")
}

#[inline]
fn has_https_scheme(s: &str) -> bool {
    s.len() >= 8 && s.as_bytes()[..8].eq_ignore_ascii_case(b"https://")
}

#[inline]
fn has_any_http_scheme(s: &str) -> bool {
    has_http_scheme(s) || has_https_scheme(s)
}

struct ParsedHttpHead {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

pub(crate) fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> Result<Option<String>, &'static str> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().map_err(|_| "read error")?;
        if available.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > limit {
                return Err("line too long");
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if total + len > limit {
                return Err("line too long");
            }
            buf.extend_from_slice(available);
            total += len;
            reader.consume(len);
        }
    }
    let s = String::from_utf8(buf).map_err(|_| "invalid UTF-8/ASCII in HTTP head")?;
    let line = s.strip_suffix("\r\n").ok_or("HTTP line must end in CRLF")?;
    if line.contains(['\r', '\n']) { return Err("unexpected control in HTTP line"); }
    Ok(Some(line.to_owned()))
}

fn read_http_head<R: BufRead>(reader: &mut R) -> Result<Option<ParsedHttpHead>, (String, String)> {
    let req_line = loop {
        match read_bounded_line(reader, MAX_HEADER_LINE) {
            Ok(None) => return Ok(None),
            Ok(Some(line)) if line.is_empty() => continue,
            Ok(Some(line)) => break line,
            Err(e) => {
                return Err((
                    "I4_CANONICAL_PARSE".into(),
                    format!("request line error: {e}"),
                ))
            }
        }
    };

    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 {
        return Err((
            "I4_CANONICAL_PARSE".into(),
            format!("malformed HTTP request line: {req_line:?}"),
        ));
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1].to_string();
    let version = parts[2].to_string();
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err((
            "I4_CANONICAL_PARSE".into(),
            format!("unsupported HTTP version: {version:?}"),
        ));
    }

    let mut headers = Vec::new();
    let mut total = 0;
    loop {
        match read_bounded_line(reader, MAX_HEADER_LINE) {
            Ok(None) => return Err(("I4_CANONICAL_PARSE".into(), "truncated HTTP head".into())),
            Ok(Some(line)) if line.is_empty() => break,
            Ok(Some(line)) => {
                total += line.len() + 2;
                if headers.len() >= MAX_HEADER_COUNT || total > MAX_HEADER_LINE {
                    return Err((
                        "I4_CANONICAL_PARSE".into(),
                        "too many HTTP headers".into(),
                    ));
                }
                let Some((k, v)) = line.split_once(':') else {
                    return Err((
                        "I4_CANONICAL_PARSE".into(),
                        format!("malformed HTTP header line: {line:?}"),
                    ));
                };
                let value = v.trim_matches([' ', '\t']);
                crate::canonical::validate_header_name_value(k, value)
                    .map_err(|_| ("I4_CANONICAL_PARSE".into(), "invalid header field".into()))?;
                headers.push((k.to_owned(), value.to_owned()));
            }
            Err(e) => {
                return Err((
                    "I4_CANONICAL_PARSE".into(),
                    format!("header line error: {e}"),
                ))
            }
        }
    }

    if version == "HTTP/1.1" && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        return Err(("I4_MISSING_HOST".into(), "HTTP/1.1 requires Host".into()));
    }
    if method == "CONNECT" && headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding") || k.eq_ignore_ascii_case("content-length")) {
        return Err(("I4_CANONICAL_PARSE".into(), "CONNECT forbids body framing".into()));
    }
    if method != "CONNECT" && !(target.starts_with('/') || has_any_http_scheme(&target)) {
        return Err(("I4_CANONICAL_PARSE".into(), "invalid HTTP request target".into()));
    }
    Ok(Some(ParsedHttpHead {
        method,
        target,
        version,
        headers,
    }))
}

fn write_http_response<W: Write>(
    writer: &mut W,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
    head_only: bool,
    close: bool,
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {status} {}\r\n", http_reason(status));
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    if close {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    writer.write_all(head.as_bytes())?;
    if !head_only && !body.is_empty() {
        writer.write_all(body)?;
    }
    writer.flush()
}

fn write_deny_response<W: Write>(writer: &mut W, code: &str, detail: &str, status: u16) {
    let payload = serde_json::to_vec(&json!({ "error": code, "detail": detail }))
        .unwrap_or_else(|_| b"{\"error\":\"DENY\"}".to_vec());
    let _ = write_http_response(
        writer,
        status,
        &[("Content-Type".into(), "application/json".into())],
        &payload,
        false,
        true,
    );
}

fn read_bounded_body<R: Read>(reader: &mut R, content_len: usize) -> std::io::Result<Vec<u8>> {
    if content_len == 0 {
        return Ok(Vec::new());
    }
    if content_len > MAX_BODY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Content-Length exceeds MAX_BODY_BYTES",
        ));
    }
    let mut buf = Vec::with_capacity(content_len.min(INITIAL_BODY_CAP));
    let mut chunk = [0u8; INITIAL_BODY_CAP];
    while buf.len() < content_len {
        let want = (content_len - buf.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "premature EOF while reading HTTP request body",
                ));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(buf)
}

fn ensure_ca_shared(ca_slot: &Arc<Mutex<Option<Arc<EphemeralCa>>>>) -> Result<Arc<EphemeralCa>, TlsError> {
    let mut guard = ca_slot.lock().unwrap();
    if let Some(ca) = guard.as_ref() {
        return Ok(Arc::clone(ca));
    }
    let created = Arc::new(EphemeralCa::new()?);
    *guard = Some(Arc::clone(&created));
    Ok(created)
}

fn handle_client_connection(
    stream: TcpStream,
    broker: Arc<VeilCapBroker>,
    ca_slot: Arc<Mutex<Option<Arc<EphemeralCa>>>>,
    enable_https_mitm: bool,
) {
    let Ok(write_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut writer = write_clone;

    let head = match read_http_head(&mut reader) {
        Ok(Some(h)) => h,
        Ok(None) => return,
        Err((code, detail)) => {
            broker.record_event("DENY", "http_proxy", "", "DENY", &code, &detail, DEFAULT_AGENT_ID, Map::new());
            write_deny_response(&mut writer, &code, &detail, 403);
            return;
        }
    };

    if head.method == "CONNECT" {
        if !enable_https_mitm {
            let detail = "HTTP verb \"CONNECT\" forbidden at proxy boundary";
            broker.record_event("DENY", "http_proxy", &head.target, "DENY", "I4_UNSUPPORTED_METHOD", detail, DEFAULT_AGENT_ID, Map::new());
            write_deny_response(&mut writer, "I4_UNSUPPORTED_METHOD", detail, 403);
            return;
        }
        handle_connect_mitm(head, reader, writer, broker, ca_slot);
        return;
    }

    if !ALLOWED_METHODS.contains(&head.method.as_str()) {
        let detail = format!("HTTP verb {:?} forbidden at proxy boundary", head.method);
        broker.record_event("DENY", "http_proxy", &head.target, "DENY", "I4_UNSUPPORTED_METHOD", &detail, DEFAULT_AGENT_ID, Map::new());
        write_deny_response(&mut writer, "I4_UNSUPPORTED_METHOD", &detail, 403);
        return;
    }

    // Strict smuggling defenses at plain HTTP proxy boundary.
    let has_te = head
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
    if has_te {
        let detail = "Transfer-Encoding framing rejected at proxy boundary";
        broker.record_event("DENY", "http_proxy", &head.target, "DENY", "I4_CHUNKED_FORBIDDEN", detail, DEFAULT_AGENT_ID, Map::new());
        write_deny_response(&mut writer, "I4_CHUNKED_FORBIDDEN", detail, 403);
        return;
    }

    let cl_headers: Vec<&str> = head
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.as_str())
        .collect();
    if cl_headers.len() > 1 {
        let detail = "duplicate Content-Length header rejected";
        broker.record_event("DENY", "http_proxy", &head.target, "DENY", "I4_DUPLICATE_HEADER", detail, DEFAULT_AGENT_ID, Map::new());
        write_deny_response(&mut writer, "I4_DUPLICATE_HEADER", detail, 403);
        return;
    }

    let host_headers: Vec<&str> = head
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .collect();
    if host_headers.len() > 1 {
        let detail = "duplicate Host header rejected at proxy boundary";
        broker.record_event("DENY", "http_proxy", &head.target, "DENY", "I4_DUPLICATE_HOST", detail, DEFAULT_AGENT_ID, Map::new());
        write_deny_response(&mut writer, "I4_DUPLICATE_HOST", detail, 403);
        return;
    }

    let content_len = match cl_headers.first() {
        None => 0usize,
        Some(raw) => match raw.trim().parse::<usize>() {
            Ok(n) if raw.bytes().all(|b| b.is_ascii_digit()) && n <= MAX_BODY_BYTES => n,
            _ => {
                let detail = "invalid Content-Length header";
                broker.record_event("DENY", "http_proxy", &head.target, "DENY", "I4_CANONICAL_PARSE", detail, DEFAULT_AGENT_ID, Map::new());
                write_deny_response(&mut writer, "I4_CANONICAL_PARSE", detail, 403);
                return;
            }
        },
    };

    let Ok(body) = read_bounded_body(&mut reader, content_len) else {
        return;
    };

    let first_host_hdr = host_headers.first().copied().unwrap_or("").to_string();

    let req_headers: Vec<(String, String)> = head
        .headers
        .into_iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("proxy-connection")
                && !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("connection")
        })
        .collect();

    let url = if has_any_http_scheme(&head.target) {
        head.target
    } else {
        if first_host_hdr.trim().is_empty() {
            let detail = "origin-form HTTP request requires Host header";
            broker.record_event("DENY", "http_proxy", &head.target, "DENY", "I4_MISSING_HOST", detail, DEFAULT_AGENT_ID, Map::new());
            write_deny_response(&mut writer, "I4_MISSING_HOST", detail, 403);
            return;
        }
        format!("http://{first_host_hdr}{}", head.target)
    };

    match broker.handle_http_request(
        &head.method,
        &url,
        &req_headers,
        &body,
        Duration::from_secs(10),
        DEFAULT_AGENT_ID,
    ) {
        Ok(resp) => {
            let _ = write_http_response(
                &mut writer,
                resp.status,
                &resp.headers,
                &resp.body,
                head.method == "HEAD",
                true,
            );
        }
        Err(VeilCapError { code, message }) => {
            write_deny_response(&mut writer, &code, &message, 403);
        }
    }
}

fn handle_connect_mitm(
    head: ParsedHttpHead,
    reader: BufReader<TcpStream>,
    mut writer: TcpStream,
    broker: Arc<VeilCapBroker>,
    ca_slot: Arc<Mutex<Option<Arc<EphemeralCa>>>>,
) {
    let (connect_host, connect_port) = match parse_connect_authority(&head.target) {
        Ok(pair) => pair,
        Err(e) => {
            let detail = e.to_string();
            broker.record_event("DENY", "http", &format!("CONNECT {}", head.target), "DENY", "I4_INVALID_CONNECT", &detail, DEFAULT_AGENT_ID, Map::new());
            write_deny_response(&mut writer, "I4_INVALID_CONNECT", &detail, 403);
            return;
        }
    };

    let host_headers: Vec<&str> = head
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .collect();
    if host_headers.len() > 1 {
        let detail = "duplicate Host header on CONNECT";
        broker.record_event("DENY", "http", &format!("CONNECT {}", head.target), "DENY", "I4_DUPLICATE_HOST", detail, DEFAULT_AGENT_ID, Map::new());
        write_deny_response(&mut writer, "I4_DUPLICATE_HOST", detail, 403);
        return;
    }
    if let Some(&host_hdr) = host_headers.first() {
        if !matches_authority(host_hdr, &connect_host, connect_port, connect_port) {
            let detail = format!(
                "CONNECT Host header {host_hdr:?} mismatches authority {connect_host}:{connect_port}"
            );
            broker.record_event("DENY", "http", &format!("CONNECT {}", head.target), "DENY", "I3_HOST_MISMATCH", &detail, DEFAULT_AGENT_ID, Map::new());
            write_deny_response(&mut writer, "I3_HOST_MISMATCH", &detail, 403);
            return;
        }
    }

    let ca = match ensure_ca_shared(&ca_slot) {
        Ok(c) => c,
        Err(e) => {
            write_deny_response(&mut writer, "I4_TLS_CA_ERROR", &e.to_string(), 500);
            return;
        }
    };

    let broker_for_sni = Arc::clone(&broker);
    let target_label = format!("CONNECT {connect_host}:{connect_port}");
    let on_sni_reject: SniRejectCallback = Arc::new(move |_sni, detail| {
        broker_for_sni.record_event(
            "DENY",
            "http",
            &target_label,
            "DENY",
            "I3_SNI_MISMATCH",
            detail,
            DEFAULT_AGENT_ID,
            Map::new(),
        );
    });

    let server_cfg = match ca.build_server_config(&connect_host, Some(on_sni_reject)) {
        Ok(c) => c,
        Err(e) => {
            write_deny_response(&mut writer, "I4_TLS_CA_ERROR", &e.to_string(), 500);
            return;
        }
    };

    if writer
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .and_then(|_| writer.flush())
        .is_err()
    {
        return;
    }
    drop(writer);

    // Recover underlying TcpStream cleanly (any client TLS ClientHello bytes are unread because
    // the client waits for 200 Connection Established before starting TLS).
    let raw_stream = reader.into_inner();
    let Ok(conn) = ServerConnection::new(server_cfg) else {
        return;
    };
    let mut tls_stream = StreamOwned::new(conn, raw_stream);

    // Complete TLS handshake immediately so SNI mismatch rejects before reading HTTP.
    while tls_stream.conn.is_handshaking() {
        if tls_stream.conn.complete_io(&mut tls_stream.sock).is_err() {
            return;
        }
    }

    serve_https_tunnel(tls_stream, &broker, &connect_host, connect_port);
}

fn serve_https_tunnel(
    tls_stream: StreamOwned<ServerConnection, TcpStream>,
    broker: &VeilCapBroker,
    connect_host: &str,
    connect_port: u16,
) {
    let authority_str = format_url_authority(connect_host, connect_port);
    let mut reader = BufReader::new(tls_stream);

    loop {
        let head = match read_http_head(&mut reader) {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err((code, detail)) => {
                broker.record_event("DENY", "http_proxy", &authority_str, "DENY", &code, &detail, DEFAULT_AGENT_ID, Map::new());
                write_deny_response(reader.get_mut(), &code, &detail, 403);
                break;
            }
        };

        if !ALLOWED_METHODS.contains(&head.method.as_str()) {
            let detail = format!("HTTP verb {:?} forbidden inside HTTPS tunnel", head.method);
            broker.record_event("DENY", "http_proxy", &format!("{} {authority_str}{}", head.method, head.target), "DENY", "I4_UNSUPPORTED_METHOD", &detail, DEFAULT_AGENT_ID, Map::new());
            write_deny_response(reader.get_mut(), "I4_UNSUPPORTED_METHOD", &detail, 403);
            break;
        }

        if head
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        {
            let detail = "Transfer-Encoding forbidden inside tunnel";
            broker.record_event("DENY", "http_proxy", &format!("{} {authority_str}{}", head.method, head.target), "DENY", "I4_CHUNKED_FORBIDDEN", detail, DEFAULT_AGENT_ID, Map::new());
            write_deny_response(
                reader.get_mut(),
                "I4_CHUNKED_FORBIDDEN",
                detail,
                403,
            );
            break;
        }

        let cl_headers: Vec<&str> = head
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map(|(_, v)| v.as_str())
            .collect();
        if cl_headers.len() > 1 {
            let detail = "duplicate Content-Length inside tunnel";
            broker.record_event("DENY", "http_proxy", &format!("{} {authority_str}{}", head.method, head.target), "DENY", "I4_DUPLICATE_HEADER", detail, DEFAULT_AGENT_ID, Map::new());
            write_deny_response(
                reader.get_mut(),
                "I4_DUPLICATE_HEADER",
                detail,
                403,
            );
            break;
        }

        let host_headers: Vec<&str> = head
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.as_str())
            .collect();
        if host_headers.len() > 1 {
            let detail = "duplicate Host header inside tunnel";
            broker.record_event("DENY", "http_proxy", &format!("{} {authority_str}{}", head.method, head.target), "DENY", "I4_DUPLICATE_HOST", detail, DEFAULT_AGENT_ID, Map::new());
            write_deny_response(
                reader.get_mut(),
                "I4_DUPLICATE_HOST",
                detail,
                403,
            );
            break;
        }
        if head.version == "HTTP/1.1" && host_headers.is_empty() {
            let detail = "missing Host header in HTTP/1.1 tunnel request";
            broker.record_event("DENY", "http_proxy", &format!("{} {authority_str}{}", head.method, head.target), "DENY", "I4_MISSING_HOST", detail, DEFAULT_AGENT_ID, Map::new());
            write_deny_response(
                reader.get_mut(),
                "I4_MISSING_HOST",
                detail,
                403,
            );
            break;
        }
        if let Some(&host_hdr) = host_headers.first() {
            if !matches_authority(host_hdr, connect_host, connect_port, 443) {
                let detail = format!(
                    "Host header {host_hdr:?} does not match CONNECT tunnel {authority_str:?}"
                );
                broker.record_event(
                    "DENY",
                    "http",
                    &format!("{} {authority_str}{}", head.method, head.target),
                    "DENY",
                    "I3_TUNNEL_HOST_MISMATCH",
                    &detail,
                    DEFAULT_AGENT_ID,
                    Map::new(),
                );
                write_deny_response(reader.get_mut(), "I3_TUNNEL_HOST_MISMATCH", &detail, 403);
                break;
            }
        }

        // Bind request-target strictly to HTTPS tunnel origin.
        let url = if has_any_http_scheme(&head.target) {
            if !has_https_scheme(&head.target) {
                let detail = "plain http:// target forbidden inside HTTPS tunnel";
                broker.record_event(
                    "DENY",
                    "http",
                    &head.target,
                    "DENY",
                    "I3_TUNNEL_SCHEME_DOWNGRADE",
                    detail,
                    DEFAULT_AGENT_ID,
                    Map::new(),
                );
                write_deny_response(
                    reader.get_mut(),
                    "I3_TUNNEL_SCHEME_DOWNGRADE",
                    detail,
                    403,
                );
                break;
            }
            match crate::canonical::parse_canonical_url(&head.target) {
                Ok(parsed) => {
                    if parsed.host != connect_host || parsed.port != connect_port {
                        let detail = format!(
                            "absolute URI authority {}:{} mismatches CONNECT tunnel {authority_str}",
                            parsed.host, parsed.port
                        );
                        broker.record_event(
                            "DENY",
                            "http",
                            &head.target,
                            "DENY",
                            "I3_TUNNEL_HOST_MISMATCH",
                            &detail,
                            DEFAULT_AGENT_ID,
                            Map::new(),
                        );
                        write_deny_response(
                            reader.get_mut(),
                            "I3_TUNNEL_HOST_MISMATCH",
                            &detail,
                            403,
                        );
                        break;
                    }
                    head.target.clone()
                }
                Err(e) => {
                    let detail = format!("invalid absolute target: {e}");
                    broker.record_event("DENY", "http_proxy", &head.target, "DENY", "I4_CANONICAL_PARSE", &detail, DEFAULT_AGENT_ID, Map::new());
                    write_deny_response(
                        reader.get_mut(),
                        "I4_CANONICAL_PARSE",
                        &detail,
                        403,
                    );
                    break;
                }
            }
        } else {
            if !head.target.starts_with('/') {
                let detail = format!("invalid tunnel request-target: {:?}", head.target);
                broker.record_event("DENY", "http_proxy", &head.target, "DENY", "I4_CANONICAL_PARSE", &detail, DEFAULT_AGENT_ID, Map::new());
                write_deny_response(
                    reader.get_mut(),
                    "I4_CANONICAL_PARSE",
                    &detail,
                    403,
                );
                break;
            }
            format!("https://{authority_str}{}", head.target)
        };

        let content_len = match cl_headers.first() {
            None => 0usize,
            Some(raw) => match raw.trim().parse::<usize>() {
                Ok(n) if raw.bytes().all(|b| b.is_ascii_digit()) && n <= MAX_BODY_BYTES => n,
                _ => {
                    let detail = "invalid Content-Length inside tunnel";
                    broker.record_event("DENY", "http_proxy", &format!("{} {authority_str}{}", head.method, head.target), "DENY", "I4_CANONICAL_PARSE", detail, DEFAULT_AGENT_ID, Map::new());
                    write_deny_response(
                        reader.get_mut(),
                        "I4_CANONICAL_PARSE",
                        detail,
                        403,
                    );
                    break;
                }
            },
        };

        let Ok(body) = read_bounded_body(&mut reader, content_len) else {
            break;
        };

        let conn_hdr = head
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("connection"))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();
        let should_close = (head.version == "HTTP/1.0" && !conn_hdr.contains("keep-alive"))
            || conn_hdr.contains("close");

        let req_headers: Vec<(String, String)> = head
            .headers
            .into_iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case("proxy-connection")
                    && !k.eq_ignore_ascii_case("content-length")
                    && !k.eq_ignore_ascii_case("connection")
            })
            .collect();

        match broker.handle_http_request(
            &head.method,
            &url,
            &req_headers,
            &body,
            Duration::from_secs(10),
            DEFAULT_AGENT_ID,
        ) {
            Ok(resp) => {
                if write_http_response(
                    reader.get_mut(),
                    resp.status,
                    &resp.headers,
                    &resp.body,
                    head.method == "HEAD",
                    should_close,
                )
                .is_err()
                {
                    break;
                }
                if should_close {
                    break;
                }
            }
            Err(VeilCapError { code, message }) => {
                write_deny_response(reader.get_mut(), &code, &message, 403);
                break;
            }
        }
    }
}

/// Export helper to confirm a PEM file exists (re-exported convenience).
pub fn verify_ca_bundle_exists(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_authority_rejects_plus_prefixed_and_invalid_ports() {
        assert!(matches_authority("example.com:443", "example.com", 443, 443));
        assert!(matches_authority("example.com", "example.com", 443, 443));
        assert!(matches_authority("[::1]:8443", "::1", 8443, 443));
        assert!(!matches_authority("example.com:+443", "example.com", 443, 443));
        assert!(!matches_authority("[::1]:+8443", "::1", 8443, 443));
        assert!(!matches_authority("example.com:0", "example.com", 0, 443));
        assert!(!matches_authority("example.com:", "example.com", 443, 443));
        assert!(!matches_authority("[::1]:", "::1", 443, 443));
    }

    #[test]
    fn read_bounded_body_incremental_eof_and_eintr() {
        struct EintrThenShortReader<'a> {
            data: &'a [u8],
            pos: usize,
            interrupted: bool,
        }
        impl Read for EintrThenShortReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "eintr"));
                }
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let n = (self.data.len() - self.pos).min(buf.len()).min(5);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        // Premature EOF when client claims 20 MiB but closes after 12 bytes
        let mut short = EintrThenShortReader {
            data: b"partial-body",
            pos: 0,
            interrupted: false,
        };
        let err = read_bounded_body(&mut short, MAX_BODY_BYTES).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

        // Exact read across EINTR + multiple small reads
        let mut exact = EintrThenShortReader {
            data: b"hello-incremental-world",
            pos: 0,
            interrupted: false,
        };
        let got = read_bounded_body(&mut exact, 23).unwrap();
        assert_eq!(got, b"hello-incremental-world");
    }
}
