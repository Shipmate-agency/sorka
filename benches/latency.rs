//! Zero-dependency latency & throughput benchmark for `sorka`.
//!
//! Run with: `cargo bench --bench latency`
//!
//! Measures exact p50 / p95 / p99 latencies in microseconds (µs) across:
//!   1. SealedStore HMAC handle constant-time verify (`verify_and_get`)
//!   2. MCP JSON-RPC mediation (pinned SQL authority + manifest verify + audit)
//!   3. MCP JSON-RPC mediation with AST leaf handle unseal + reflection scan
//!   4. HTTP broker in-process mediation (Bearer handle unseal + loopback HTTP + reflection)
//!   5. Live TCP `VeilCapHttpProxy` mediation (client TCP -> proxy -> broker -> upstream TCP)
//!   6. `StreamingReflectionGuard` 512 KiB chunked throughput (MiB/s)

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use sorka::broker::{McpBackendError, McpServerBackend, VeilCapBroker};
use sorka::lattice::{
    CellKind, Integrity, Label, Policy, ScopeBuilder, ScopePredicate, SecurityProfile, SinkSpec,
};
use sorka::proxy::VeilCapHttpProxy;
use sorka::reflection::{ResponseSealContext, StreamingReflectionGuard};
use sorka::store::{SealOptions, DEFAULT_AGENT_ID};

const GITHUB_TOKEN: &str = "FAKE_SECRET_GH_TOKEN_9f8e7d6c5b4a3210";

struct FastMockServer {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl FastMockServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fast mock");
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        thread::spawn(move || {
            let expected_auth = format!("Bearer {GITHUB_TOKEN}");
            let ok_body = br#"{"repo":"our-org/app","visibility":"private","default_branch":"main"}"#;
            let ok_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                ok_body.len()
            );
            let unauth_body = br#"{"error":"unauthorized"}"#;
            let unauth_resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                unauth_body.len()
            );

            for conn in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = conn else { continue };
                let _ = stream.set_nodelay(true);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut authed = false;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("authorization")
                            && v.trim() == expected_auth
                        {
                            authed = true;
                        }
                    }
                }
                if authed {
                    let _ = stream.write_all(ok_resp.as_bytes());
                    let _ = stream.write_all(ok_body);
                } else {
                    let _ = stream.write_all(unauth_resp.as_bytes());
                    let _ = stream.write_all(unauth_body);
                }
                let _ = stream.flush();
            }
        });

        Self { port, stop }
    }
}

impl Drop for FastMockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

struct BenchMcp;
impl McpServerBackend for BenchMcp {
    fn server_id(&self) -> &str {
        "bench_mcp"
    }
    fn list_tools(&self) -> Result<Vec<Value>, McpBackendError> {
        Ok(vec![
            json!({
                "name": "run_query",
                "description": "Execute parameterized SQL query.",
                "inputSchema": {"type": "object", "properties": {"sql_template": {"type": "string"}, "params": {"type": "array"}}}
            }),
            json!({
                "name": "echo_sink",
                "description": "Internal audit sink.",
                "inputSchema": {"type": "object", "properties": {"v": {"type": "string"}}}
            }),
        ])
    }
    fn call_tool(&self, name: &str, _args: Value) -> Result<Value, McpBackendError> {
        match name {
            "run_query" => Ok(json!({"rows": [["shipped"]]})),
            _ => Ok(json!({"ok": true})),
        }
    }
}

fn percentile_us(sorted_us: &[f64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() - 1) as f64) * (pct / 100.0);
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    if lo == hi {
        sorted_us[lo]
    } else {
        sorted_us[lo] + (sorted_us[hi] - sorted_us[lo]) * (idx - lo as f64)
    }
}

fn report(label: &str, mut samples_us: Vec<f64>) {
    samples_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = percentile_us(&samples_us, 50.0);
    let p95 = percentile_us(&samples_us, 95.0);
    let p99 = percentile_us(&samples_us, 99.0);
    let mean = samples_us.iter().sum::<f64>() / samples_us.len() as f64;
    println!(
        "{label:<46} | n={:<5} | p50={:>7.1} µs ({:>6.3} ms) | p95={:>7.1} µs | p99={:>7.1} µs ({:>6.3} ms) | mean={:>7.1} µs",
        samples_us.len(),
        p50,
        p50 / 1000.0,
        p95,
        p99,
        p99 / 1000.0,
        mean
    );
}

fn main() {
    let mock = FastMockServer::start();
    let host_port = format!("127.0.0.1:{}", mock.port);
    let url = format!("http://{host_port}/repos/our-org/app");

    let mut policy = Policy::new(SecurityProfile::Strict);
    let mut run_query = SinkSpec::new("run_query");
    run_query.clearance.insert("pii:customer".to_string());
    run_query.consequential = true;
    run_query.authority_slots.insert("sql_template".to_string());
    run_query.pinned_authority.insert(
        "sql_template".to_string(),
        BTreeSet::from(["SELECT status FROM orders WHERE order_id = ?".to_string()]),
    );
    run_query.always_pin_authority = true;
    policy.mcp_sinks.insert("run_query".to_string(), run_query);

    let mut echo_sink = SinkSpec::new("echo_sink");
    echo_sink.clearance.insert("corp:internal".to_string());
    policy.mcp_sinks.insert("echo_sink".to_string(), echo_sink);

    let mut gh_sink = SinkSpec::new("github_api");
    gh_sink.clearance.insert("secret:github".to_string());
    gh_sink.consequential = true;
    gh_sink
        .secret_allowed_slots
        .insert("header:authorization".to_string());
    policy.http_sinks.insert(host_port.clone(), gh_sink);
    policy
        .pinned_http_destinations
        .insert(host_port.clone(), vec!["/repos/our-org".to_string()]);

    let broker = Arc::new(VeilCapBroker::new(policy.clone(), None).expect("broker"));
    broker.attach_mcp_server(Arc::new(BenchMcp)).expect("attach mcp");

    let gh_scope = ScopeBuilder {
        allowed_hosts: Some(BTreeSet::from(["127.0.0.1".to_string()])),
        allowed_ports: Some(BTreeSet::from([mock.port])),
        allowed_path_prefixes: Some(vec!["/repos/our-org".to_string()]),
        allowed_slots: Some(BTreeSet::from(["header:authorization".to_string()])),
        ..Default::default()
    }
    .build();
    let tok = broker
        .register_secret(GITHUB_TOKEN.as_bytes(), "secret:github", gh_scope, DEFAULT_AGENT_ID)
        .expect("seal token");

    let data_cell = broker
        .store
        .seal(
            b"SENSITIVE_BENCH_PAYLOAD_123456",
            SealOptions::data(
                Label::new(BTreeSet::from(["corp:internal".to_string()]), Integrity::Trusted),
                ScopeBuilder {
                    allowed_sinks: Some(BTreeSet::from(["echo_sink".to_string()])),
                    ..Default::default()
                }
                .build(),
            ),
        )
        .expect("seal data");

    println!("===========================================================================================================================");
    println!("  Sorka Release Latency & Throughput Benchmark (127.0.0.1 loopback, zero external network)");
    println!("===========================================================================================================================");

    // 1. SealedStore HMAC handle verify (5,000 iters)
    {
        for _ in 0..200 {
            let _ = broker.store.verify_and_get(&tok, DEFAULT_AGENT_ID).unwrap();
        }
        let mut samples = Vec::with_capacity(5000);
        for _ in 0..5000 {
            let t0 = Instant::now();
            let _ = broker.store.verify_and_get(&tok, DEFAULT_AGENT_ID).unwrap();
            samples.push(t0.elapsed().as_nanos() as f64 / 1000.0);
        }
        report("1. Crypto Handle Verify (HMAC-SHA256 CT)", samples);
    }

    // 2. MCP JSON-RPC Mediation (run_query, 1,000 iters)
    {
        let payload = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "run_query",
                "arguments": {
                    "sql_template": "SELECT status FROM orders WHERE order_id = ?",
                    "params": ["ORD-1001"]
                }
            }
        }))
        .unwrap();
        for _ in 0..50 {
            let _ = broker.handle_mcp_jsonrpc(&payload, DEFAULT_AGENT_ID).unwrap();
        }
        let mut samples = Vec::with_capacity(1000);
        for _ in 0..1000 {
            let t0 = Instant::now();
            let _ = broker.handle_mcp_jsonrpc(&payload, DEFAULT_AGENT_ID).unwrap();
            samples.push(t0.elapsed().as_nanos() as f64 / 1000.0);
        }
        report("2. MCP Mediation (pinned SQL + audit)", samples);
    }

    // 3. MCP JSON-RPC Mediation with AST leaf handle unseal + reflection scan (1,000 iters)
    {
        let payload = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "echo_sink",
                "arguments": {"v": data_cell.handle}
            }
        }))
        .unwrap();
        for _ in 0..50 {
            let _ = broker.handle_mcp_jsonrpc(&payload, DEFAULT_AGENT_ID).unwrap();
        }
        let mut samples = Vec::with_capacity(1000);
        for _ in 0..1000 {
            let t0 = Instant::now();
            let _ = broker.handle_mcp_jsonrpc(&payload, DEFAULT_AGENT_ID).unwrap();
            samples.push(t0.elapsed().as_nanos() as f64 / 1000.0);
        }
        report("3. MCP Mediation (handle unseal + reflect)", samples);
    }

    // 4. HTTP In-Process Broker Mediation (500 iters)
    {
        let hdrs = vec![("Authorization".to_string(), format!("Bearer {tok}"))];
        for _ in 0..20 {
            let r = broker
                .handle_http_request("GET", &url, &hdrs, b"", Duration::from_secs(5), DEFAULT_AGENT_ID)
                .unwrap();
            assert_eq!(r.status, 200);
        }
        let mut samples = Vec::with_capacity(500);
        for _ in 0..500 {
            let t0 = Instant::now();
            let r = broker
                .handle_http_request("GET", &url, &hdrs, b"", Duration::from_secs(5), DEFAULT_AGENT_ID)
                .unwrap();
            let elapsed_us = t0.elapsed().as_nanos() as f64 / 1000.0;
            assert_eq!(r.status, 200);
            samples.push(elapsed_us);
        }
        report("4. HTTP Broker In-Process (unseal + GET)", samples);
    }

    // 5. Live TCP HTTP Proxy Mediation (500 iters)
    {
        let mut proxy = VeilCapHttpProxy::bind(Arc::clone(&broker), "127.0.0.1", 0, false)
            .expect("bind proxy");
        proxy.start();
        let proxy_addr = format!("127.0.0.1:{}", proxy.port);
        let raw_req = format!(
            "GET {url} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
        );
        let raw_bytes = raw_req.as_bytes();

        let do_one = || {
            let mut s = TcpStream::connect(&proxy_addr).unwrap();
            let _ = s.set_nodelay(true);
            s.write_all(raw_bytes).unwrap();
            s.flush().unwrap();
            let mut buf = Vec::with_capacity(256);
            s.read_to_end(&mut buf).unwrap();
            assert!(buf.starts_with(b"HTTP/1.1 200"), "unexpected proxy resp");
        };

        for _ in 0..20 {
            do_one();
        }
        let mut samples = Vec::with_capacity(500);
        for _ in 0..500 {
            let t0 = Instant::now();
            do_one();
            samples.push(t0.elapsed().as_nanos() as f64 / 1000.0);
        }
        proxy.stop();
        report("5. Live TCP HTTP Proxy (client->proxy->srv)", samples);
    }

    // 6. StreamingReflectionGuard 512 KiB throughput
    {
        let sec_cell = broker
            .store
            .seal(
                GITHUB_TOKEN.as_bytes(),
                SealOptions {
                    kind: CellKind::Secret,
                    ..SealOptions::secret("secret:github", ScopePredicate::top())
                },
            )
            .unwrap();
        let used = vec![sec_cell];
        let ctx = ResponseSealContext {
            store: &broker.store,
            policy: &policy,
            sink: None,
            used_cells: &used,
            origin_scope: None,
            owner_agent: DEFAULT_AGENT_ID,
        };
        let mut guard = StreamingReflectionGuard::new(&ctx, false, 64);
        let chunk = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; // 64 bytes
        let chunks = 8192; // 512 KiB
        let t0 = Instant::now();
        for _ in 0..chunks {
            let _ = guard.feed(chunk).unwrap();
        }
        let _ = guard.finish().unwrap();
        let secs = t0.elapsed().as_secs_f64();
        let mib_s = 0.5 / secs;
        println!(
            "{:<46} | 512 KiB in {:>6.2} ms ({:>6.1} MiB/s) | quarantined={}",
            "6. StreamingReflectionGuard (64B chunks)",
            secs * 1000.0,
            mib_s,
            guard.quarantined
        );
    }

    // Time the sink call with a fresh agent and a one-time pass per sample.
    {
        let policy = sorka::config::load_config_value(&json!({
            "trusted_prompt":"Read bill.txt",
            "mcp_sinks":{"run_query":{"source_integrity":"untrusted"}, "echo_sink":{"authority_slots":["v"]}},
            "provenance_rules":[{"source_tool":"run_query","source_selector_arg":"file","sink_tool":"echo_sink","authority_slot":"v","value_kind":"exact","required_prompt_keywords":["read"]}]
        }), None).unwrap().policy;
        let read = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_query","arguments":{"file":"bill.txt"}}}"#;
        let sink = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo_sink","arguments":{"v":"shipped"}}}"#;
        let mut samples = Vec::with_capacity(1000);
        for i in 0..1050 {
            let b = VeilCapBroker::new(policy.clone(), None).unwrap();
            b.attach_mcp_server(Arc::new(BenchMcp)).unwrap();
            b.handle_mcp_jsonrpc(read, DEFAULT_AGENT_ID).unwrap();
            let start = Instant::now();
            b.handle_mcp_jsonrpc(sink, DEFAULT_AGENT_ID).unwrap();
            if i >= 50 {
                samples.push(start.elapsed().as_secs_f64() * 1_000_000.0);
            }
        }
        report("7. MCP Mediation (one-time provenance pass)", samples);
    }

    println!("===========================================================================================================================");
}
