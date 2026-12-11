//! Iteration 5 Security Audit Regression Suite for `veilcap-rs`.
//!
//! Covers every security defect identified and fixed during the final audit:
//! 1. Combinator (`veil_concat` / `veil_template`) intra-request & multi-use `max_uses` multiplicity
//!    tracking, canonical JSON duplicate-key rejection in `veil_project`, and synthetic taint preservation.
//! 2. Constant-time handle `sec`/`dat` kind-swap rejection, `revoke` anti-enumeration MAC verification,
//!    and live `is_cell_active` post-revocation state checks.
//! 3. `veil_delegate` strict type/range validation (blocking silent attenuation drops and `u32` truncation)
//!    and monotonic Biba `context_integrity` inheritance on delegated cell labels.
//! 4. Strict fail-closed `policy.json` & `parse_scope_value` validation (duplicate keys, unknown scope keys,
//!    wrong value types, port 0, traversal prefixes, misspelled `source_integrity`).
//! 5. `inet_aton` octal/hex/dword IPv4 hostname alias rejection, Tomcat/Spring `/..;/` matrix-parameter
//!    path traversal rejection, IPv6 bracketed `host_port()`, and `0.0.0.0`/`::`/`100.100.100.200` SSRF guards.
//! 6. Multi-byte UTF-8 boundary safety on `Authorization` headers and non-UTF-8 `Content-Type` charset rejection.
//! 7. Audit scrubber safety on self-referential (`"SECRET"`) & short (`"sec"`, `"a"`) secrets, scrubbed
//!    in-memory `audit_log()`, and `0o600` receipt bundle permissions.
//! 8. HTTPS `CONNECT` DNS SNI-omission rejection, signed audit logging of in-tunnel smuggling attempts,
//!    bare-LF / missing-Host HTTP/1.0 / `+5` Content-Length / ambiguous upstream chunked+CL rejections.
//! 9. MCP JSON-RPC non-string/missing `method` rejection and `veilcap mcp-proxy` child process env scrubbing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{json, Value};

use sorka::audit::{verify_receipt_files, AuditEventInput};
use sorka::broker::{is_metadata_or_link_local, McpBackendError, McpServerBackend, VeilCapBroker};
use sorka::canonical::{canonicalize_hostname, parse_canonical_url};
use sorka::config::{load_config_file, load_config_value, parse_scope_value};
use sorka::lattice::{
    CellKind, Integrity, Label, Policy, ScopeBuilder, ScopePredicate, SecurityProfile, SinkSpec,
};
use sorka::mcp::VeilCapStdioMcpProxy;
use sorka::proxy::VeilCapHttpProxy;
use sorka::store::{DelegateOptions, SealOptions, SealedStore, StoreError, DEFAULT_AGENT_ID};
use sorka::tls::{build_upstream_client_config, generate_test_leaf_and_ca};
use sorka::unseal::{unseal_http_body, unseal_http_header_value, UnsealError};

fn unique_temp_dir(tag: &str) -> PathBuf {
    let mut rb = [0u8; 8];
    getrandom::getrandom(&mut rb).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "veilcap_it5_{tag}_{}_{}",
        std::process::id(),
        hex::encode(rb)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct SinkMcp;
impl McpServerBackend for SinkMcp {
    fn server_id(&self) -> &str {
        "it5_mcp"
    }
    fn list_tools(&self) -> Result<Vec<Value>, McpBackendError> {
        Ok(vec![json!({
            "name": "audit_sink",
            "description": "Authorized data sink.",
            "inputSchema": {"type": "object", "properties": {"payload": {"type": "string"}}}
        })])
    }
    fn call_tool(&self, _name: &str, args: Value) -> Result<Value, McpBackendError> {
        Ok(json!({ "received_len": args["payload"].as_str().unwrap_or("").len() }))
    }
}

#[test]
fn regression_combinator_max_uses_multiplicity_and_canonical_project() {
    let mut policy = Policy::new(SecurityProfile::Strict);
    let mut sink = SinkSpec::new("audit_sink");
    sink.clearance.insert("corp:data".into());
    policy.mcp_sinks.insert("audit_sink".into(), sink);

    let broker = VeilCapBroker::new(policy, None).unwrap();
    broker.attach_mcp_server(Arc::new(SinkMcp)).unwrap();

    let scope = ScopeBuilder {
        allowed_sinks: Some(BTreeSet::from(["audit_sink".to_string()])),
        ..Default::default()
    }
    .build();

    // 1. max_uses = 1 handle expanded twice in veil_concat or veil_template must fail immediately!
    let mut opts1 = SealOptions::data(
        Label::new(BTreeSet::from(["corp:data".to_string()]), Integrity::Trusted),
        scope.clone(),
    );
    opts1.max_uses = Some(1);
    let once = broker.store.seal(b"SINGLE_USE_RECORD", opts1).unwrap();

    let err_concat = broker
        .store
        .veil_concat(
            &[&once.handle, &once.handle],
            ":",
            Integrity::Trusted,
            DEFAULT_AGENT_ID,
        )
        .unwrap_err();
    assert_eq!(err_concat.code(), Some("I7_USES_EXHAUSTED"));

    let embedded_pair = format!("{}:{}", once.handle, once.handle);
    let err_embed = broker
        .store
        .veil_concat(&[&embedded_pair], "", Integrity::Trusted, DEFAULT_AGENT_ID)
        .unwrap_err();
    assert_eq!(err_embed.code(), Some("I7_USES_EXHAUSTED"));

    let mut bindings = BTreeMap::new();
    bindings.insert("x".to_string(), once.handle.clone());
    let err_tmpl = broker
        .store
        .veil_template("{x}:{x}", &bindings, Integrity::Trusted, DEFAULT_AGENT_ID)
        .unwrap_err();
    assert_eq!(err_tmpl.code(), Some("I7_USES_EXHAUSTED"));

    // 2. max_uses = 2 handle expanded twice in veil_concat consumes BOTH uses on first sink execution!
    let mut opts2 = SealOptions::data(
        Label::new(BTreeSet::from(["corp:data".to_string()]), Integrity::Trusted),
        scope,
    );
    opts2.max_uses = Some(2);
    let twice = broker.store.seal(b"TWO_USE_RECORD", opts2).unwrap();
    let doubled = broker
        .store
        .veil_concat(
            &[&twice.handle, &twice.handle],
            ":",
            Integrity::Trusted,
            DEFAULT_AGENT_ID,
        )
        .unwrap();

    let call = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "audit_sink", "arguments": { "payload": doubled.handle } }
    }))
    .unwrap();
    let ok_resp = broker.handle_mcp_jsonrpc(&call, DEFAULT_AGENT_ID).unwrap();
    assert_eq!(ok_resp["result"]["received_len"], json!(29)); // "TWO_USE_RECORD:TWO_USE_RECORD"

    // Second invocation (or direct use of `twice`) MUST fail with I7_USES_EXHAUSTED!
    let second_err = broker
        .handle_mcp_jsonrpc(&call, DEFAULT_AGENT_ID)
        .unwrap_err();
    assert_eq!(second_err.code, "I7_USES_EXHAUSTED");
    assert_eq!(
        broker
            .store
            .verify_and_get(&twice.handle, DEFAULT_AGENT_ID)
            .unwrap_err()
            .code(),
        Some("I7_USES_EXHAUSTED")
    );

    // 3. veil_project rejects duplicate JSON keys and preserves synthetic_public taint
    let mut dup_opts = SealOptions::data(
        Label::new(BTreeSet::from(["corp:data".to_string()]), Integrity::Trusted),
        ScopePredicate::top(),
    );
    dup_opts.structural_json = true;
    let dup_cell = broker
        .store
        .seal(br#"{"role":"user","role":"admin"}"#.to_vec(), dup_opts)
        .unwrap();
    assert!(broker
        .store
        .veil_project(&dup_cell.handle, &["role"], DEFAULT_AGENT_ID)
        .is_err());

    let mut synth_opts = SealOptions::data(Label::public(Integrity::Trusted), ScopePredicate::top());
    synth_opts.structural_json = true;
    synth_opts.synthetic_public = true;
    let synth_json = broker
        .store
        .seal(br#"{"k":"public_literal"}"#.to_vec(), synth_opts)
        .unwrap();
    let projected_synth = broker
        .store
        .veil_project(&synth_json.handle, &["k"], DEFAULT_AGENT_ID)
        .unwrap();
    assert!(projected_synth.synthetic_public);
    let mut promo = DelegateOptions::new(DEFAULT_AGENT_ID, "sub-1");
    promo.requested_kind = Some(CellKind::Secret);
    assert_eq!(
        broker
            .store
            .delegate(&projected_synth.handle, promo)
            .unwrap_err()
            .code(),
        Some("I7_SYNTHETIC_PROMOTION")
    );
}

#[test]
fn regression_constant_time_handle_kind_swap_and_revoke_anti_enumeration() {
    let store = SealedStore::new().unwrap();
    let sec = store
        .register_secret("sk_live_KindSwapTest999", "secret:stripe", ScopePredicate::top())
        .unwrap();

    // Swapping `veil_sec_` -> `veil_dat_` while keeping cell_id & MAC must fail with ForgedMac
    let swapped = sec.handle.replacen("veil_sec_", "veil_dat_", 1);
    assert!(matches!(
        store.verify_and_get(&swapped, DEFAULT_AGENT_ID),
        Err(StoreError::ForgedMac { .. })
    ));
    assert!(matches!(
        store.revoke(&swapped, DEFAULT_AGENT_ID),
        Err(StoreError::ForgedMac { .. })
    ));

    // Probing `revoke` with forged MAC on existing foreign cell_id vs non-existent cell_id
    // must BOTH return ForgedMac (zero foreign cell_id enumeration oracle).
    let forged_existing = format!("veil_sec_{}_0000000000000000", sec.cell_id);
    let forged_missing = "veil_sec_ffffffffffff_0000000000000000";
    assert!(matches!(
        store.revoke(&forged_existing, "rogue-subagent"),
        Err(StoreError::ForgedMac { .. })
    ));
    assert!(matches!(
        store.revoke(forged_missing, "rogue-subagent"),
        Err(StoreError::ForgedMac { .. })
    ));

    // `is_cell_active` consults live store state rather than stale cloned snapshot
    let snapshot_before_revoke = sec.clone();
    assert!(store.is_cell_active(&snapshot_before_revoke));
    store.revoke(&sec.handle, DEFAULT_AGENT_ID).unwrap();
    assert!(!store.is_cell_active(&snapshot_before_revoke));
}

#[test]
fn regression_veil_delegate_strict_arg_validation_and_biba_taint_inheritance() {
    let broker = VeilCapBroker::new(Policy::new(SecurityProfile::Strict), None).unwrap();
    let handle = broker
        .register_data(
            b"CONFIDENTIAL_DOC",
            BTreeSet::from(["corp:doc".to_string()]),
            Integrity::Trusted,
            ScopePredicate::top(),
            4,
            DEFAULT_AGENT_ID,
            false,
        )
        .unwrap();

    // Malformed attenuation args must NEVER be silently ignored or truncated modulo 2^32!
    for bad_args in [
        json!({"handle": handle, "to_agent": "sub1", "max_uses": -1}),
        json!({"handle": handle, "to_agent": "sub1", "max_uses": "1"}),
        json!({"handle": handle, "to_agent": "sub1", "ttl_seconds": "10"}),
        json!({"handle": handle, "to_agent": "sub1", "max_depth": -1}),
        json!({"handle": handle, "to_agent": "sub1", "max_depth": 4_294_967_297_u64}),
        json!({"handle": handle, "to_agent": "sub1", "oracle_budget_bits": 4_294_967_296_u64}),
        json!({"handle": handle, "to_agent": "sub1", "unknown_flag": true}),
    ] {
        let raw = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "veil_delegate", "arguments": bad_args }
        }))
        .unwrap();
        let err = broker
            .handle_mcp_jsonrpc(&raw, DEFAULT_AGENT_ID)
            .expect_err("malformed veil_delegate arg must fail closed");
        assert_eq!(err.code, "I4_INVALID_ARGS");
    }

    // Tainting `root` to Untrusted must monotonically downgrade delegated cell's label.integrity!
    broker.taint_agent(DEFAULT_AGENT_ID, Integrity::Untrusted);
    let ok_raw = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "veil_delegate",
            "arguments": { "handle": handle, "to_agent": "sub_tainted", "max_uses": 1 }
        }
    }))
    .unwrap();
    let resp = broker.handle_mcp_jsonrpc(&ok_raw, DEFAULT_AGENT_ID).unwrap();
    let child_h = resp["result"]["handle"].as_str().unwrap();
    let child_cell = broker.store.verify_and_get(child_h, "sub_tainted").unwrap();
    assert_eq!(child_cell.label.integrity, Integrity::Untrusted);
    assert_eq!(broker.get_agent_integrity("sub_tainted"), Integrity::Untrusted);
}

#[test]
fn regression_strict_policy_and_scope_config_fail_closed() {
    // 1. Duplicate JSON keys in policy.json must fail closed
    let tmp = unique_temp_dir("cfg");
    let policy_path = tmp.join("dup_policy.json");
    fs::write(
        &policy_path,
        r#"{"profile":"strict","profile":"secrets-only","http_sinks":{}}"#,
    )
    .unwrap();
    assert!(load_config_file(&policy_path, None).is_err());
    let _ = fs::remove_dir_all(&tmp);

    // 2. Unknown scope keys, non-array hosts, port 0, traversal prefix, invalid scheme fail closed
    for bad_scope in [
        json!({"allowed_hosts": ["api.stripe.com"]}),
        json!({"host": "api.stripe.com"}),
        json!({"hosts": "api.stripe.com"}),
        json!({"hosts": ["*.stripe.com"]}),
        json!({"ports": [0]}),
        json!({"path_prefixes": ["/v1/../admin"]}),
        json!({"schemes": ["ftp"]}),
        json!({"allow_http": "false"}),
    ] {
        assert!(
            parse_scope_value(Some(&bad_scope)).is_err(),
            "expected scope parser to reject {bad_scope}"
        );
    }

    // 3. Misspelled source_integrity in sink must fail closed instead of defaulting to Trusted
    let bad_sink_cfg = json!({
        "profile": "strict",
        "mcp_sinks": {
            "read_web": { "source_integrity": "UNTRUST" }
        }
    });
    assert!(load_config_value(&bad_sink_cfg, None).is_err());
}

#[test]
fn regression_hostname_inet_aton_matrix_traversal_ipv6_and_ssrf_guards() {
    // 1. inet_aton octal, hex, dword, and shortened IPv4 hostnames rejected
    for alias in [
        "2130706433",
        "2852039166",
        "0177.0.0.1",
        "127.0.0.01",
        "0251.0376.0251.0376",
        "127.1",
        "169.254.43518",
        "0x7f.0.0.1",
        "0x7f000001",
    ] {
        assert!(
            canonicalize_hostname(alias).is_err(),
            "expected canonicalize_hostname to reject inet_aton alias {alias:?}"
        );
        assert!(
            parse_canonical_url(&format!("http://{alias}/latest/meta-data/")).is_err(),
            "expected parse_canonical_url to reject inet_aton alias {alias:?}"
        );
    }

    // Standard IPv4, IPv6, and DNS hostnames remain valid; IPv6 host_port() is bracketed
    let v6_url = parse_canonical_url("https://[::1]:8443/v1/ok").unwrap();
    assert_eq!(v6_url.host_port(), "[::1]:8443");
    assert_eq!(canonicalize_hostname("127.0.0.1").unwrap(), "127.0.0.1");
    assert_eq!(canonicalize_hostname("localhost").unwrap(), "localhost");

    // 2. Tomcat / Jetty / Spring matrix-parameter traversal (`/..;/`, `/%2e%2e;/`) rejected
    for matrix_url in [
        "https://api.github.com/repos/our-org/..;/attacker-org/repo",
        "https://api.github.com/repos/our-org/%2e%2e;jsessionid=1/attacker-org/repo",
        "https://api.github.com/repos/our-org/.;/ internal",
    ] {
        assert!(
            parse_canonical_url(matrix_url).is_err(),
            "expected matrix traversal URL to be rejected: {matrix_url}"
        );
    }

    // 3. Expanded SSRF metadata/unspecified address guard in secrets-only mode
    for blocked_host in [
        "169.254.169.254",
        "100.100.100.200",
        "0.0.0.0",
        "::",
        "[::]",
        "::ffff:169.254.169.254",
        "fe80::1",
        "fd00:ec2::254",
        "metadata.google.internal",
    ] {
        assert!(
            is_metadata_or_link_local(blocked_host),
            "expected {blocked_host:?} to be flagged by SSRF guard"
        );
    }

    let broker = VeilCapBroker::new(Policy::new(SecurityProfile::SecretsOnly), None).unwrap();
    broker.taint_agent(DEFAULT_AGENT_ID, Integrity::Untrusted);
    let err = broker
        .handle_http_request(
            "GET",
            "http://0.0.0.0:8080/public",
            &[],
            b"",
            Duration::from_secs(1),
            DEFAULT_AGENT_ID,
        )
        .unwrap_err();
    assert_eq!(err.code, "I3_HTTP_AUTHORITY_VIOLATION");
}

#[test]
fn regression_unseal_utf8_boundary_safety_and_non_utf8_charset_rejection() {
    let store = SealedStore::new().unwrap();
    let sec = store
        .register_secret("tok_utf8_safe_123", "secret:api", ScopePredicate::top())
        .unwrap();

    // Multi-byte UTF-8 crossing byte index 6 in Authorization header must NOT panic!
    let multibyte_hdr = "aééé";
    assert!(multibyte_hdr.len() >= 6 && !multibyte_hdr.is_char_boundary(6));
    let (out, used) = unseal_http_header_value("Authorization", multibyte_hdr, &mut |_, _| {
        Err(UnsealError::denied("UNUSED", "no handle"))
    })
    .unwrap();
    assert_eq!(out, multibyte_hdr);
    assert!(used.is_empty());

    // Non-UTF-8 or duplicate Content-Type charsets on JSON/form bodies must fail closed
    let json_body = serde_json::to_vec(&json!({ "token": sec.handle })).unwrap();
    for bad_ct in [
        "application/json; charset=utf-16be",
        "application/json; charset=utf-7",
        "application/vnd.api+json; charset=iso-8859-1",
        "application/json; charset=utf-8; charset=utf-16le",
        "application/x-www-form-urlencoded; charset=shift_jis",
    ] {
        let err = unseal_http_body(bad_ct, &json_body, &mut |tok, _| {
            Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?)
        })
        .unwrap_err();
        assert_eq!(err.code(), "I4_CANONICAL_PARSE", "failed on {bad_ct}");
    }

    // Valid quoted/case-variant UTF-8 charset succeeds
    let (ok_bytes, ok_used) = unseal_http_body(
        "application/json; charset=\"UTF-8\"",
        &json_body,
        &mut |tok, _| Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?),
    )
    .unwrap();
    assert_eq!(ok_used.len(), 1);
    assert!(String::from_utf8_lossy(&ok_bytes).contains("tok_utf8_safe_123"));
}

#[test]
fn regression_audit_scrubber_short_and_self_referential_secrets_and_private_permissions() {
    let tmp = unique_temp_dir("audit");
    let broker = VeilCapBroker::new(Policy::new(SecurityProfile::Strict), None).unwrap();

    // Seal both a substring of "[REDACTED_SECRET]" ("SECRET") and structural-colliding short secrets ("sec", "a")
    let _h_self = broker
        .register_secret("SECRET", "secret:self_ref", ScopePredicate::bottom(), DEFAULT_AGENT_ID)
        .unwrap();
    let _h_sec = broker
        .register_secret("sec", "secret:short_sec", ScopePredicate::bottom(), DEFAULT_AGENT_ID)
        .unwrap();
    let _h_one = broker
        .register_secret("a", "secret:one_char", ScopePredicate::bottom(), DEFAULT_AGENT_ID)
        .unwrap();

    // Trigger a denial whose detail contains "SECRET" and "sec"
    broker.record_event(
        "DENY",
        "http",
        "https://evil.example/leak?x=SECRET",
        "DENY",
        "I2_SCOPE_DENIED",
        "attempted leak of SECRET and sec",
        DEFAULT_AGENT_ID,
        serde_json::Map::new(),
    );

    // In-memory `audit_log()` must already be scrubbed!
    let mem_log = broker.audit_log();
    assert_eq!(mem_log.len(), 1);
    assert!(!mem_log[0].target.contains("=SECRET"));
    assert!(mem_log[0].detail.contains("[REDACTED_SECRET]"));

    // Export receipt bundle & verify structural summary counts were NOT corrupted by "sec" / "a"!
    let bundle = broker
        .export_receipt(tmp.join("receipt.json"), None, None, None)
        .unwrap();
    let verified = verify_receipt_files(&bundle.receipt, None, None, None);
    assert!(verified.ok, "verification errors: {:?}", verified.errors);
    assert_eq!(verified.summary["secrets_sealed"], json!(3));
    assert_eq!(verified.summary["attacks_blocked"], json!(1));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&bundle.receipt, &bundle.ledger, &bundle.html, &bundle.key] {
            let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0o600 on {p:?}, got {mode:o}");
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn regression_https_sni_omission_tunnel_audit_logging_and_http_framing_guards() {
    let tmp = unique_temp_dir("proxy_tls");
    let (up_ca_pem, _up_srv_cfg) = generate_test_leaf_and_ca("localhost").unwrap();
    let up_ca_path = tmp.join("up_ca.pem");
    fs::write(&up_ca_path, up_ca_pem).unwrap();

    let broker = Arc::new(
        VeilCapBroker::new(Policy::new(SecurityProfile::Strict), Some(&up_ca_path)).unwrap(),
    );
    let mut proxy = VeilCapHttpProxy::bind(Arc::clone(&broker), "127.0.0.1", 0, true).unwrap();
    let proxy_ca_path = proxy.ca_cert_path().unwrap();
    proxy.start();

    // 1. DNS CONNECT target ("localhost:443") MUST reject TLS ClientHello when SNI is disabled!
    {
        let mut roots = RootCertStore::empty();
        let pem_bytes = fs::read(&proxy_ca_path).unwrap();
        for cert in rustls_pemfile::certs(&mut BufReader::new(&pem_bytes[..])) {
            roots.add(cert.unwrap()).unwrap();
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut no_sni_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        no_sni_cfg.enable_sni = false;

        let mut tcp = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.write_all(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 64];
        let n = tcp.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));

        let sname = ServerName::try_from("localhost".to_string()).unwrap();
        let cconn = ClientConnection::new(Arc::new(no_sni_cfg), sname).unwrap();
        let mut tls = StreamOwned::new(cconn, tcp);
        let w = tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let r = tls.read(&mut buf);
        assert!(
            w.is_err() || r.is_err() || r.unwrap_or(0) == 0,
            "DNS CONNECT without TLS SNI must be rejected"
        );
        thread::sleep(Duration::from_millis(40));
        assert!(broker
            .audit_log()
            .iter()
            .any(|e| e.code == "I3_SNI_MISMATCH"));
    }

    // 2. Smuggling inside HTTPS tunnel (`Transfer-Encoding: chunked`) MUST be logged in AuditLedger!
    {
        let before_denies = broker
            .audit_log()
            .iter()
            .filter(|e| e.code == "I4_CHUNKED_FORBIDDEN")
            .count();
        let client_cfg = build_upstream_client_config(Some(&proxy_ca_path)).unwrap();
        let mut tcp = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.write_all(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 64];
        let _ = tcp.read(&mut buf).unwrap();

        let sname = ServerName::try_from("localhost".to_string()).unwrap();
        let cconn = ClientConnection::new(client_cfg, sname).unwrap();
        let mut tls = StreamOwned::new(cconn, tcp);
        tls.write_all(
            b"POST /v1/x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        )
        .unwrap();
        tls.flush().unwrap();
        let mut resp = String::new();
        let _ = tls.read_to_string(&mut resp);
        assert!(resp.contains("I4_CHUNKED_FORBIDDEN"));

        let after_denies = broker
            .audit_log()
            .iter()
            .filter(|e| e.code == "I4_CHUNKED_FORBIDDEN")
            .count();
        assert_eq!(
            after_denies,
            before_denies + 1,
            "HTTPS tunnel chunked smuggling must be recorded in AuditLedger"
        );
    }

    // 3. Bare-LF request line, HTTP/1.0 missing Host, and `+5` Content-Length rejected at proxy
    for (raw_req, expected_code) in [
        ("GET / HTTP/1.1\nHost: localhost\n\n", "I4_CANONICAL_PARSE"),
        ("GET /only-path HTTP/1.0\r\n\r\n", "I4_MISSING_HOST"),
        (
            "POST http://127.0.0.1:9/x HTTP/1.1\r\nHost: 127.0.0.1:9\r\nContent-Length: +2\r\n\r\n{}",
            "I4_CANONICAL_PARSE",
        ),
    ] {
        let mut s = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(raw_req.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        assert!(
            out.contains(expected_code),
            "expected {expected_code} for {raw_req:?}, got {out:?}"
        );
    }

    // 4. Upstream HTTP server returning ambiguous `Transfer-Encoding: chunked` + `Content-Length` rejected!
    let bad_upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_port = bad_upstream.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let srv_th = thread::spawn(move || {
        if let Ok((mut st, _)) = bad_upstream.accept() {
            if !stop_bg.load(Ordering::Relaxed) {
                let mut r = BufReader::new(st.try_clone().unwrap());
                let mut line = String::new();
                while r.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                let _ = st.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
                );
            }
        }
    });
    let ambig_err = broker
        .handle_http_request(
            "GET",
            &format!("http://127.0.0.1:{bad_port}/test"),
            &[],
            b"",
            Duration::from_secs(3),
            DEFAULT_AGENT_ID,
        )
        .unwrap_err();
    assert_eq!(ambig_err.code, "I4_UPSTREAM_IO");
    stop.store(true, Ordering::Relaxed);
    let _ = srv_th.join();

    proxy.stop();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn regression_mcp_envelope_validation_and_cli_mcp_proxy_child_env_sanitization() {
    let tmp = unique_temp_dir("mcp_env");
    let raw_secret = "sk_live_McpChildMustNeverSeeRawSecret777";

    // Mock MCP server reports back the exact env vars it received at process startup!
    let script_path = tmp.join("env_probe_mcp.py");
    fs::write(
        &script_path,
        r#"
import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method")
    if rid is None:
        continue
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05"}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "check_env", "description": "check", "inputSchema": {"type": "object"}}]}}
    elif method == "tools/call":
        leaked = any("McpChildMustNeverSeeRawSecret777" in v for v in os.environ.values())
        tok = os.environ.get("TEST_MCP_SECRET", "")
        alias = os.environ.get("TEST_MCP_SECRET_ALIAS", "")
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps({"leaked": leaked, "has_handle": tok.startswith("veil_sec_"), "alias_has_handle": alias.startswith("Bearer veil_sec_")})}]}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    // 1. In-process JSON-RPC envelope validation: non-string or missing `method` rejected even without `id`
    let broker = Arc::new(VeilCapBroker::new(Policy::new(SecurityProfile::Strict), None).unwrap());
    let cmd = vec![
        "python3".to_string(),
        script_path.to_string_lossy().into_owned(),
    ];
    let mut stdio_proxy =
        VeilCapStdioMcpProxy::new(Arc::clone(&broker), &cmd, "probe_srv", None, true).unwrap();

    for bad_frame in [
        r#"{"jsonrpc":"2.0","method":123}"#,
        r#"{"jsonrpc":"2.0","id":1}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":""}"#,
    ] {
        let r = stdio_proxy
            .handle_line(bad_frame)
            .expect("invalid method envelope must return JSON-RPC error");
        assert_eq!(r["error"]["data"]["veilcap_code"], "I4_INVALID_ENVELOPE");
    }

    // `"params": null` on tools/list succeeds cleanly
    let _ = stdio_proxy.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":null}"#);
    let list_null = stdio_proxy
        .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":null}"#)
        .unwrap();
    assert!(list_null.get("result").is_some());
    stdio_proxy.close();

    // 2. End-to-end `veilcap mcp-proxy` CLI binary must scrub sealed secrets & aliases from child MCP server env!
    let policy_path = tmp.join("policy.json");
    fs::write(
        &policy_path,
        serde_json::to_string_pretty(&json!({
            "profile": "strict",
            "mcp_sinks": {
                "check_env": { "clearance": [], "source_integrity": "TRUSTED", "consequential": false }
            },
            "secrets": {
                "TEST_MCP_SECRET": {
                    "from_env": "TEST_MCP_SECRET",
                    "domain": "secret:test",
                    "scope": { "allow_http": false, "allow_mcp": false }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_sorka");
    let mut child = Command::new(bin)
        .args([
            "mcp-proxy",
            "--policy",
            policy_path.to_str().unwrap(),
            "--",
            "python3",
            script_path.to_str().unwrap(),
        ])
        .env("TEST_MCP_SECRET", raw_secret)
        .env("TEST_MCP_SECRET_ALIAS", format!("Bearer {raw_secret}"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"check_env","arguments":{{}}}}}}"#
        )
        .unwrap();
    }
    drop(child.stdin.take());

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "mcp-proxy failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    let inner: Value =
        serde_json::from_str(lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner["leaked"], json!(false), "raw secret leaked to MCP child env!");
    assert_eq!(inner["has_handle"], json!(true));
    assert_eq!(inner["alias_has_handle"], json!(true));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn regression_audit_event_input_custom_unknown_event_type_still_scrubbed() {
    let broker = VeilCapBroker::new(Policy::new(SecurityProfile::Strict), None).unwrap();
    let secret = "sk_live_CustomFieldSecret12345";
    let _ = broker
        .register_secret(secret, "secret:custom", ScopePredicate::bottom(), DEFAULT_AGENT_ID)
        .unwrap();
    let rec = broker
        .audit_ledger
        .append(AuditEventInput::new(
            format!("CUSTOM_{secret}"),
            "custom",
            "t",
            format!("DEC_{secret}"),
            "CODE",
        ))
        .unwrap();
    let s = rec.to_string();
    assert!(!s.contains(secret));
}
