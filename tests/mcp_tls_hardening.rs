use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use sorka::broker::McpBackendError;
use sorka::mcp::{StdioBackendClient, MAX_RPC_BYTES};
use sorka::tls::{EphemeralCa, MAX_LEAF_CACHE};

#[test]
fn stdio_backend_client_times_out_on_stalled_child_without_deadlocking_drop() {
    let script = r#"
import sys, time
for _line in sys.stdin:
    time.sleep(60)
"#;
    let cmd = vec![
        "python3".to_string(),
        "-u".to_string(),
        "-c".to_string(),
        script.to_string(),
    ];
    let client =
        StdioBackendClient::spawn_with_timeout("stalled_srv", &cmd, None, Duration::from_millis(150))
            .expect("spawn stalled backend");

    let start = Instant::now();
    let err = client
        .request("tools/list", json!({}))
        .expect_err("stalled backend must time out");
    let elapsed = start.elapsed();

    match err {
        McpBackendError::Transport(msg) => {
            assert!(msg.contains("timed out"), "expected timeout error, got: {msg}");
        }
        other => panic!("expected Transport timeout error, got: {other:?}"),
    }
    assert!(
        elapsed < Duration::from_secs(3),
        "request timeout took too long: {elapsed:?}"
    );

    let close_start = Instant::now();
    client.close();
    drop(client);
    assert!(
        close_start.elapsed() < Duration::from_secs(2),
        "close/drop must not block on stalled child"
    );
}

#[test]
fn stdio_backend_client_concurrent_close_unblocks_stalled_request_without_deadlock() {
    let script = r#"
import sys, time
for _line in sys.stdin:
    time.sleep(60)
"#;
    let cmd = vec![
        "python3".to_string(),
        "-u".to_string(),
        "-c".to_string(),
        script.to_string(),
    ];
    let client = Arc::new(
        StdioBackendClient::spawn_with_timeout("stalled_concurrent", &cmd, None, Duration::from_secs(30))
            .expect("spawn stalled backend"),
    );

    let req_client = Arc::clone(&client);
    let req_handle = thread::spawn(move || req_client.request("tools/list", json!({})));

    thread::sleep(Duration::from_millis(80));
    let close_start = Instant::now();
    client.close();
    assert!(
        close_start.elapsed() < Duration::from_secs(2),
        "concurrent close() deadlocked or blocked too long"
    );

    let res = req_handle.join().expect("request thread panicked");
    assert!(res.is_err(), "in-flight request must abort when client is closed");
    assert!(
        close_start.elapsed() < Duration::from_secs(3),
        "in-flight request must unblock promptly after close()"
    );
}

#[test]
fn stdio_backend_client_drains_oversized_line_and_recovers_subsequent_framing() {
    let oversized_payload_len = MAX_RPC_BYTES + 64 * 1024;
    let script = format!(
        r#"
import json, sys
for raw in sys.stdin:
    req = json.loads(raw)
    rid = req["id"]
    if req["method"] == "oversized":
        sys.stdout.write('{{"jsonrpc":"2.0","id":' + str(rid) + ',"result":"' + ('X' * {oversized_payload_len}) + '"}}\n')
        sys.stdout.flush()
    else:
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"ok": True, "echo": req["params"]}}}}) + "\n")
        sys.stdout.flush()
"#
    );
    let cmd = vec![
        "python3".to_string(),
        "-u".to_string(),
        "-c".to_string(),
        script,
    ];
    let client =
        StdioBackendClient::spawn_with_timeout("oversized_srv", &cmd, None, Duration::from_secs(10))
            .expect("spawn oversized test backend");

    // 1. Oversized response (> MAX_RPC_BYTES) fails cleanly and drains through '\n'.
    let err = client
        .request("oversized", json!({}))
        .expect_err("oversized response must be rejected");
    match err {
        McpBackendError::Transport(msg) => {
            assert!(
                msg.contains("MCP message too large"),
                "unexpected error on oversized line: {msg}"
            );
        }
        other => panic!("expected Transport error on oversized line, got: {other:?}"),
    }

    // 2. Subsequent RPC request succeeds without stdout framing desync.
    let recovered = client
        .request("healthy", json!({"seq": 2}))
        .expect("subsequent request must succeed after draining oversized frame");
    assert_eq!(recovered, json!({"ok": true, "echo": {"seq": 2}}));

    client.close();
}

#[test]
fn ephemeral_ca_bounds_leaf_cache_and_supports_concurrent_keygen() {
    let ca = Arc::new(EphemeralCa::new().expect("create EphemeralCa"));

    // 1. Concurrent leaf issuance across multiple threads for distinct and shared hosts.
    let workers = 8usize;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);
    for idx in 0..workers {
        let ca_ref = Arc::clone(&ca);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            let shared = ca_ref
                .issue_leaf_certified_key("shared.concurrent.test")
                .expect("shared leaf");
            let distinct = ca_ref
                .issue_leaf_certified_key(&format!("worker-{idx}.concurrent.test"))
                .expect("distinct leaf");
            (shared, distinct)
        }));
    }

    let mut shared_certs = Vec::with_capacity(workers);
    for h in handles {
        let (shared, _distinct) = h.join().expect("worker panicked");
        shared_certs.push(shared);
    }
    for cert in &shared_certs[1..] {
        assert!(
            Arc::ptr_eq(&shared_certs[0], cert),
            "concurrent callers for the same host must converge on one cached CertifiedKey"
        );
    }

    // 2. Flood past MAX_LEAF_CACHE distinct hostnames while periodically touching a hot host.
    let hot = ca
        .issue_leaf_certified_key("hot-api.example.test")
        .expect("issue hot host");
    let total_hosts = MAX_LEAF_CACHE + 160;
    for i in 0..total_hosts {
        if i % 64 == 0 {
            let hit = ca
                .issue_leaf_certified_key("hot-api.example.test")
                .expect("hot host lookup");
            assert!(
                Arc::ptr_eq(&hot, &hit),
                "frequently accessed host should remain cached across eviction sweeps"
            );
        }
        let _ = ca
            .issue_leaf_certified_key(&format!("flood-{i}.example.test"))
            .expect("issue flood host");
        assert!(
            ca.cached_leaf_count() <= MAX_LEAF_CACHE,
            "leaf_cache exceeded MAX_LEAF_CACHE ({} > {})",
            ca.cached_leaf_count(),
            MAX_LEAF_CACHE
        );
    }
    assert_eq!(ca.cached_leaf_count(), MAX_LEAF_CACHE);
}
