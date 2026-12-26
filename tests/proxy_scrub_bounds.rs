use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection, StreamOwned};

use sorka::broker::VeilCapBroker;
use sorka::lattice::{Integrity, Policy, SecurityProfile, SinkSpec};
use sorka::proxy::{VeilCapHttpProxy, MAX_ACTIVE_CONNECTIONS};
use sorka::scrub::{scrub, MAX_SCRUB_LINE_BYTES};
use sorka::tls::{build_upstream_client_config, generate_test_leaf_and_ca};

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    pred()
}

#[test]
fn proxy_enforces_active_connection_cap_returns_503_and_recovers_via_drop_guard() {
    assert_eq!(MAX_ACTIVE_CONNECTIONS, 64);

    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let stop_upstream = Arc::new(AtomicBool::new(false));
    let stop_u = Arc::clone(&stop_upstream);
    let upstream_thread = thread::spawn(move || {
        while !stop_u.load(Ordering::Acquire) {
            let Ok((mut sock, _)) = upstream.accept() else {
                break;
            };
            if stop_u.load(Ordering::Acquire) {
                break;
            }
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            );
            let _ = sock.flush();
        }
    });

    let mut policy = Policy::new(SecurityProfile::Strict);
    let hp = format!("127.0.0.1:{upstream_port}");
    let mut sink = SinkSpec::new(&hp);
    sink.source_integrity = Integrity::Trusted;
    policy.http_sinks.insert(hp.clone(), sink);
    policy
        .pinned_http_destinations
        .insert(hp, vec!["/".into()]);

    let broker = Arc::new(VeilCapBroker::new(policy, None).unwrap());
    let cap = 6usize;
    let mut proxy = VeilCapHttpProxy::bind(broker, "127.0.0.1", 0, false)
        .unwrap()
        .with_max_connections(cap);
    proxy.start();

    // Hold `cap` stalled connections open (sending partial HTTP head without final CRLF).
    let mut held = Vec::with_capacity(cap);
    for _ in 0..cap {
        let mut s = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        s.write_all(b"GET /ok HTTP/1.1\r\n").unwrap();
        s.flush().unwrap();
        held.push(s);
    }
    assert!(
        wait_until(Duration::from_secs(2), || proxy.active_connections() == cap),
        "expected {cap} active connections, got {}",
        proxy.active_connections()
    );

    // Extra connection while saturated must get HTTP 503 Service Unavailable cleanly!
    let mut extra = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let _ = extra.write_all(
        format!("GET http://127.0.0.1:{upstream_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n")
            .as_bytes(),
    );
    let mut resp = String::new();
    extra.read_to_string(&mut resp).unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 503 Service Unavailable"),
        "expected 503 Service Unavailable, got: {resp:?}"
    );
    assert!(resp.contains("I4_PROXY_BUSY"), "resp={resp:?}");
    drop(extra);

    // Drop held connections -> RAII Drop guard releases all slots -> proxy recovers cleanly!
    drop(held);
    assert!(
        wait_until(Duration::from_secs(2), || proxy.active_connections() == 0),
        "expected active_connections to return to 0, got {}",
        proxy.active_connections()
    );

    let mut recovered = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    recovered
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    recovered
        .write_all(
            format!(
                "GET http://127.0.0.1:{upstream_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let mut ok_resp = String::new();
    recovered.read_to_string(&mut ok_resp).unwrap();
    assert!(
        ok_resp.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK after slot release, got: {ok_resp:?}"
    );

    proxy.stop();
    stop_upstream.store(true, Ordering::Release);
    let _ = TcpStream::connect(("127.0.0.1", upstream_port));
    let _ = upstream_thread.join();
}

#[test]
fn proxy_incremental_body_read_aborts_cleanly_on_premature_eof_and_rejects_plus_ports() {
    let tmp = tempfile::tempdir().unwrap();
    let (upstream_ca_pem, server_cfg) = generate_test_leaf_and_ca("127.0.0.1").unwrap();
    let upstream_ca_path = tmp.path().join("ca.pem");
    fs::write(&upstream_ca_path, &upstream_ca_pem).unwrap();

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    let stop_tls = Arc::new(AtomicBool::new(false));
    let stop_t = Arc::clone(&stop_tls);

    let tls_thread = thread::spawn(move || {
        while !stop_t.load(Ordering::Acquire) {
            let Ok((sock, _)) = tls_listener.accept() else {
                break;
            };
            if stop_t.load(Ordering::Acquire) {
                break;
            }
            let cfg = Arc::clone(&server_cfg);
            let hits = Arc::clone(&hits_clone);
            thread::spawn(move || {
                let Ok(conn) = ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = StreamOwned::new(conn, sock);
                let mut reader = BufReader::new(&mut tls);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let mut cl = 0usize;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = line.trim_end_matches(['\r', '\n']);
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            cl = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; cl];
                if cl > 0 && reader.read_exact(&mut body).is_err() {
                    return;
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                drop(reader);
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.write_all(&body);
                let _ = tls.flush();
            });
        }
    });

    let mut policy = Policy::new(SecurityProfile::Strict);
    let hp = format!("127.0.0.1:{tls_port}");
    let mut sink = SinkSpec::new(&hp);
    sink.source_integrity = Integrity::Trusted;
    policy.http_sinks.insert(hp.clone(), sink);
    policy
        .pinned_http_destinations
        .insert(hp, vec!["/v1/".into()]);

    let broker = Arc::new(VeilCapBroker::new(policy, Some(&upstream_ca_path)).unwrap());
    let mut proxy = VeilCapHttpProxy::bind(broker, "127.0.0.1", 0, true).unwrap();
    let proxy_ca_path = proxy.ca_cert_path().unwrap();
    proxy.start();

    // 1. Plain HTTP POST declaring 20 MiB Content-Length with premature EOF after 8 bytes
    {
        let mut s = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(
            format!(
                "POST http://127.0.0.1:{tls_port}/v1/upload HTTP/1.1\r\n\
                 Host: 127.0.0.1:{tls_port}\r\n\
                 Content-Length: 20971520\r\n\r\n\
                 12345678"
            )
            .as_bytes(),
        )
        .unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        assert!(out.is_empty(), "truncated plain POST must abort without forwarding");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
    }

    // 2. `+port` in Host header on CONNECT (both IPv4 and IPv6) rejected with 403 I3_HOST_MISMATCH!
    for (authority, bad_host) in [
        (
            format!("127.0.0.1:{tls_port}"),
            format!("127.0.0.1:+{tls_port}"),
        ),
        ("[::1]:443".to_string(), "[::1]:+443".to_string()),
    ] {
        let mut s = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(
            format!("CONNECT {authority} HTTP/1.1\r\nHost: {bad_host}\r\n\r\n").as_bytes(),
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "expected 403 for Host {bad_host}, got: {resp:?}"
        );
        assert!(
            resp.contains("I3_HOST_MISMATCH"),
            "expected I3_HOST_MISMATCH, got: {resp:?}"
        );
    }

    // 3. Inside HTTPS CONNECT tunnel: `+port` Host rejected with I3_TUNNEL_HOST_MISMATCH,
    //    and premature EOF on 20 MiB POST aborts cleanly without hitting upstream!
    let client_tls_cfg = build_upstream_client_config(Some(&proxy_ca_path)).unwrap();
    {
        let mut tcp = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp.write_all(
            format!("CONNECT 127.0.0.1:{tls_port} HTTP/1.1\r\nHost: 127.0.0.1:{tls_port}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut br = BufReader::new(tcp);
        let mut status_line = String::new();
        br.read_line(&mut status_line).unwrap();
        assert!(status_line.contains("200"), "{status_line:?}");
        let mut blank = String::new();
        br.read_line(&mut blank).unwrap();
        let raw_sock = br.into_inner();

        let sni = ServerName::try_from("127.0.0.1").unwrap().to_owned();
        let conn = ClientConnection::new(Arc::clone(&client_tls_cfg), sni).unwrap();
        let mut tls = StreamOwned::new(conn, raw_sock);
        tls.write_all(
            format!(
                "GET /v1/check HTTP/1.1\r\nHost: 127.0.0.1:+{tls_port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        tls.flush().unwrap();
        let mut resp = String::new();
        let _ = tls.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp:?}");
        assert!(resp.contains("I3_TUNNEL_HOST_MISMATCH"), "got: {resp:?}");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
    }

    // Premature EOF inside HTTPS tunnel when declaring 20 MiB Content-Length
    {
        let mut tcp = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp.write_all(
            format!("CONNECT 127.0.0.1:{tls_port} HTTP/1.1\r\nHost: 127.0.0.1:{tls_port}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut br = BufReader::new(tcp);
        let mut line = String::new();
        br.read_line(&mut line).unwrap();
        assert!(line.contains("200"));
        line.clear();
        br.read_line(&mut line).unwrap();
        let raw_sock = br.into_inner();

        let sni = ServerName::try_from("127.0.0.1").unwrap().to_owned();
        let conn = ClientConnection::new(Arc::clone(&client_tls_cfg), sni).unwrap();
        let mut tls = StreamOwned::new(conn, raw_sock);
        tls.write_all(
            format!(
                "POST /v1/upload HTTP/1.1\r\nHost: 127.0.0.1:{tls_port}\r\nContent-Length: 20971520\r\n\r\nabcdef"
            )
            .as_bytes(),
        )
        .unwrap();
        tls.flush().unwrap();
        tls.conn.send_close_notify();
        let _ = tls.conn.complete_io(&mut tls.sock);
        let _ = tls.sock.shutdown(Shutdown::Write);
        drop(tls);
        assert!(wait_until(Duration::from_secs(2), || {
            proxy.active_connections() == 0
        }));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
    }

    // Valid full POST inside HTTPS tunnel still succeeds cleanly!
    {
        let mut tcp = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp.write_all(
            format!("CONNECT 127.0.0.1:{tls_port} HTTP/1.1\r\nHost: 127.0.0.1:{tls_port}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut br = BufReader::new(tcp);
        let mut line = String::new();
        br.read_line(&mut line).unwrap();
        line.clear();
        br.read_line(&mut line).unwrap();
        let raw_sock = br.into_inner();

        let sni = ServerName::try_from("127.0.0.1").unwrap().to_owned();
        let conn = ClientConnection::new(client_tls_cfg, sni).unwrap();
        let mut tls = StreamOwned::new(conn, raw_sock);
        tls.write_all(
            format!(
                "POST /v1/upload HTTP/1.1\r\nHost: 127.0.0.1:{tls_port}\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-world"
            )
            .as_bytes(),
        )
        .unwrap();
        tls.flush().unwrap();
        let mut resp = String::new();
        let _ = tls.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp:?}");
        assert!(resp.ends_with("hello-world"), "got: {resp:?}");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    }

    proxy.stop();
    stop_tls.store(true, Ordering::Release);
    let _ = TcpStream::connect(("127.0.0.1", tls_port));
    let _ = tls_thread.join();
}

/// Streaming reader generating >16 MiB without a single newline while using O(1) memory,
/// embedding synthetic secrets before, straddling, and after `MAX_SCRUB_LINE_BYTES`.
struct GiantNewlinelessStream {
    segments: Vec<Segment>,
    seg_idx: usize,
    seg_off: usize,
    scratch: [u8; 8192],
}

enum Segment {
    RepeatByte { byte: u8, remaining: usize },
    RepeatPattern { pat: &'static [u8], total: usize },
    Literal(&'static [u8]),
}

impl GiantNewlinelessStream {
    fn new() -> (Self, u64) {
        let pad_pat = b"event=heartbeat ";
        // Place secret #2 so it straddles the exact 16 MiB (`MAX_SCRUB_LINE_BYTES`) boundary!
        let prefix_secret = b"ghp_firstToken0123456789 ";
        let boundary_secret = b"Authorization: Bearer boundarySecretAcross16MiB ";
        let suffix_secret = b" whsec_trailingWebhookSecret999";

        let pre_pad_len = MAX_SCRUB_LINE_BYTES - prefix_secret.len() - 12;
        let post_pad_len = 2 * 1024 * 1024;
        let segments = vec![
            Segment::Literal(prefix_secret),
            Segment::RepeatPattern {
                pat: pad_pat,
                total: pre_pad_len,
            },
            Segment::Literal(b" "),
            Segment::Literal(boundary_secret),
            Segment::RepeatByte {
                byte: b'.',
                remaining: post_pad_len,
            },
            Segment::Literal(suffix_secret),
        ];
        let total_bytes = (prefix_secret.len()
            + pre_pad_len
            + 1
            + boundary_secret.len()
            + post_pad_len
            + suffix_secret.len()) as u64;
        (
            Self {
                segments,
                seg_idx: 0,
                seg_off: 0,
                scratch: [0u8; 8192],
            },
            total_bytes,
        )
    }
}

impl Read for GiantNewlinelessStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.seg_idx < self.segments.len() {
            match &mut self.segments[self.seg_idx] {
                Segment::Literal(bytes) => {
                    if self.seg_off >= bytes.len() {
                        self.seg_idx += 1;
                        self.seg_off = 0;
                        continue;
                    }
                    let n = (bytes.len() - self.seg_off).min(out.len());
                    out[..n].copy_from_slice(&bytes[self.seg_off..self.seg_off + n]);
                    self.seg_off += n;
                    return Ok(n);
                }
                Segment::RepeatByte { byte, remaining } => {
                    if *remaining == 0 {
                        self.seg_idx += 1;
                        self.seg_off = 0;
                        continue;
                    }
                    let n = (*remaining).min(out.len());
                    out[..n].fill(*byte);
                    *remaining -= n;
                    return Ok(n);
                }
                Segment::RepeatPattern { pat, total } => {
                    if self.seg_off >= *total {
                        self.seg_idx += 1;
                        self.seg_off = 0;
                        continue;
                    }
                    let n = (*total - self.seg_off).min(out.len()).min(self.scratch.len());
                    for (i, slot) in out[..n].iter_mut().enumerate() {
                        *slot = pat[(self.seg_off + i) % pat.len()];
                    }
                    self.seg_off += n;
                    return Ok(n);
                }
            }
        }
        Ok(0)
    }
}

/// Sink writer retaining only a sliding window check for leaked needles + redaction marker count.
struct NeedleCheckWriter {
    tail: Vec<u8>,
    out_bytes: u64,
    redaction_markers: usize,
}

impl NeedleCheckWriter {
    fn new() -> Self {
        Self {
            tail: Vec::new(),
            out_bytes: 0,
            redaction_markers: 0,
        }
    }
}

impl Write for NeedleCheckWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.out_bytes += buf.len() as u64;
        let prev_len = self.tail.len();
        self.tail.extend_from_slice(buf);

        for forbidden in [
            b"ghp_firstToken0123456789".as_slice(),
            b"boundarySecretAcross16MiB".as_slice(),
            b"whsec_trailingWebhookSecret999".as_slice(),
        ] {
            let start = prev_len.saturating_sub(forbidden.len() - 1);
            assert!(
                !self.tail[start..]
                    .windows(forbidden.len())
                    .any(|w| w == forbidden),
                "leaked unredacted secret {:?} across bounded scrub stream!",
                std::str::from_utf8(forbidden)
            );
        }

        let marker = b"[REDACTED]";
        let m_start = prev_len.saturating_sub(marker.len() - 1);
        self.redaction_markers += self.tail[m_start..]
            .windows(marker.len())
            .filter(|&w| w == marker)
            .count();

        if self.tail.len() > 256 {
            let drain = self.tail.len() - 128;
            self.tail.drain(..drain);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn scrub_streams_above_16_mib_newlineless_input_without_oom_or_boundary_leak() {
    assert_eq!(MAX_SCRUB_LINE_BYTES, 16 * 1024 * 1024);
    let (stream, expected_bytes) = GiantNewlinelessStream::new();
    assert!(expected_bytes > (MAX_SCRUB_LINE_BYTES + 2 * 1024 * 1024) as u64);

    let reader = BufReader::with_capacity(16 * 1024, stream);
    let mut checker = NeedleCheckWriter::new();
    let stats = scrub(reader, &mut checker).unwrap();

    assert_eq!(stats.bytes, expected_bytes);
    assert_eq!(stats.redactions, 3);
    assert_eq!(checker.redaction_markers, 3);
}
