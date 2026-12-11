use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD as B64_STANDARD, URL_SAFE as B64_URL_SAFE};
use base64::Engine;
use serde_json::{json, Map, Value};

use sorka::audit::{
    compute_key_id, verify_receipt_files, AuditEventInput, AuditLedger, SecretValuesProvider,
};
use sorka::canonical::{ast_shape, parse_canonical_json, parse_query_pairs, percent_encode};
use sorka::lattice::{Integrity, Label, Policy, ScopePredicate, SinkSpec};
use sorka::reflection::{
    build_needle_map, contains_reflection, seal_response_form, seal_response_object,
    seal_response_text, ResponseSealContext, StreamingReflectionGuard,
};
use sorka::store::{SealOptions, SealedStore, DEFAULT_AGENT_ID};
use sorka::unseal::{
    unseal_http_body, unseal_http_header_value, unseal_json_ast, unseal_query_pairs, UnsealError,
};

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "veilcap-it2-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn unseal_all_grammars_ast_shape_and_breakout_guards() {
    let store = SealedStore::new().unwrap();
    let s1 = store
        .register_secret(
            r#"sec","evil":1,"z":""#,
            "secret:stripe",
            ScopePredicate::top(),
        )
        .unwrap();
    // Non-recursive unsealing test: plaintext of s2 literally contains s1's valid handle!
    let s2 = store
        .register_secret(
            &format!("literal-not-double-unsealed:{}", s1.handle),
            "secret:nested",
            ScopePredicate::top(),
        )
        .unwrap();

    // 1. JSON AST: root slot_overrides apply ONLY to root scalar string leaves (not nested objects)
    let payload = json!({
        "auth": s2.handle,
        "authority_target": s1.handle,
        "nested": { "auth": s1.handle, "arr": [s1.handle, 123, false, null] }
    });
    let mut overrides = BTreeMap::new();
    overrides.insert("auth".to_string(), "mcp:auth".to_string());
    let mut skip = BTreeSet::new();
    skip.insert("authority_target".to_string());

    let mut observed_slots = Vec::new();
    let (unsealed, used) = unseal_json_ast(
        &payload,
        "mcp:arg",
        Some(&overrides),
        &skip,
        &mut |tok, slot| {
            observed_slots.push(slot.to_string());
            Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?)
        },
    )
    .unwrap();

    assert_eq!(used.len(), 3);
    assert_eq!(ast_shape(&payload), ast_shape(&unsealed));
    // Root "auth" got "mcp:auth"; nested "auth" and array element got "mcp:arg"
    assert_eq!(observed_slots, vec!["mcp:auth", "mcp:arg", "mcp:arg"]);
    // Authority slot untouched!
    assert_eq!(unsealed["authority_target"], s1.handle);
    // Single-pass non-recursive unseal!
    assert_eq!(
        unsealed["auth"].as_str().unwrap(),
        format!("literal-not-double-unsealed:{}", s1.handle)
    );
    assert!(!unsealed.as_object().unwrap().contains_key("evil"));

    // 2. URL Query Pairs: reject handle in key, safely unseal value with `&` and `=`
    let q_sec = store
        .register_secret("tok&admin=true#frag", "secret:q", ScopePredicate::top())
        .unwrap();
    let bad_pairs = vec![(q_sec.handle.clone(), "ok".to_string())];
    let err = unseal_query_pairs(&bad_pairs, "query_value", &mut |tok, _| {
        Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?)
    })
    .unwrap_err();
    assert_eq!(err.code(), "I4_GRAMMAR_BREAKOUT");

    let good_pairs = vec![("api_key".to_string(), q_sec.handle.clone())];
    let (unsealed_q, q_used) = unseal_query_pairs(&good_pairs, "query_value", &mut |tok, _| {
        Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?)
    })
    .unwrap();
    assert_eq!(q_used.len(), 1);
    assert_eq!(
        unsealed_q,
        vec![("api_key".to_string(), "tok&admin=true#frag".to_string())]
    );

    // 3. HTTP Body strict media-type dispatch (JSON, +json, form-urlencoded, untyped rejection)
    let json_body = serde_json::to_vec(&json!({"key": q_sec.handle})).unwrap();
    let (u_json, used_j) = unseal_http_body("application/vnd.api+json; charset=utf-8", &json_body, &mut |tok, slot| {
        assert_eq!(slot, "body");
        Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?)
    })
    .unwrap();
    assert_eq!(used_j.len(), 1);
    assert_eq!(
        parse_canonical_json(&u_json).unwrap()["key"],
        "tok&admin=true#frag"
    );

    let form_body = format!("token={}&mode=live", q_sec.handle);
    let (u_form, used_f) = unseal_http_body(
        "application/x-www-form-urlencoded",
        form_body.as_bytes(),
        &mut |tok, _| Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?),
    )
    .unwrap();
    assert_eq!(used_f.len(), 1);
    let reparsed_form = parse_query_pairs(std::str::from_utf8(&u_form).unwrap()).unwrap();
    assert_eq!(
        reparsed_form,
        vec![
            ("token".to_string(), "tok&admin=true#frag".to_string()),
            ("mode".to_string(), "live".to_string()),
        ]
    );

    // Untyped text/plain carrying a handle MUST fail closed (R2-06)
    let err = unseal_http_body(
        "text/plain",
        format!("hello {}", q_sec.handle).as_bytes(),
        &mut |tok, _| Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?),
    )
    .unwrap_err();
    assert_eq!(err.code(), "I4_UNTYPED_BODY_UNSEAL");

    // Untyped text/plain WITHOUT handles passes through untouched
    let (plain_out, plain_used) = unseal_http_body(
        "text/plain",
        b"just normal text",
        &mut |_, _| Err(UnsealError::denied("SHOULD_NOT_CALL", "no handles")),
    )
    .unwrap();
    assert!(plain_used.is_empty());
    assert_eq!(plain_out, b"just normal text");

    // 4. Basic Auth username `:` injection & malformed base64 rejection
    let colon_sec = store
        .register_secret("user:injected_pass", "secret:basic", ScopePredicate::top())
        .unwrap();
    let hdr = format!("Basic {}", B64_STANDARD.encode(format!("{}:", colon_sec.handle)));
    let err = unseal_http_header_value("Authorization", &hdr, &mut |tok, _| {
        Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?)
    })
    .unwrap_err();
    assert_eq!(err.code(), "I4_GRAMMAR_BREAKOUT");

    let bad_b64 = unseal_http_header_value("Authorization", "Basic !!!not_base64!!!", &mut |_, _| {
        Err(UnsealError::denied("NO", "no"))
    })
    .unwrap_err();
    assert_eq!(bad_b64.code(), "I4_CANONICAL_PARSE");
}

#[test]
fn reflection_multi_encoding_cross_leaf_and_dead_capability_quarantine() {
    let store = SealedStore::new().unwrap();
    let policy = Policy::default();

    let sec_a = store
        .register_secret("sk_live_UniqueSecretAlpha111", "secret:stripe_a", ScopePredicate::top())
        .unwrap();
    let sec_b = store
        .register_secret("sk_live_UniqueSecretBeta222", "secret:stripe_b", ScopePredicate::top())
        .unwrap();

    // Shared prefix `sk_live_` across distinct domains must NOT cross-taint!
    let needles = build_needle_map(&store, &policy, &[]);
    assert!(
        contains_reflection("prefix is sk_live_ only", &needles).is_empty(),
        "shared prefix across domains must not false-positive"
    );

    // Depth-2 URL-encoded Base64 & URL-safe Base64 mod-3 reflection
    let b64_url_offset = B64_URL_SAFE.encode(format!("X{}YY", "sk_live_UniqueSecretAlpha111"));
    let url_of_b64 = percent_encode(&b64_url_offset);
    let hits = contains_reflection(&format!("echo={url_of_b64}"), &needles);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].cell_id, sec_a.cell_id);

    // Cross-leaf JSON reflection: split across dict values, dict keys, string array, byte array
    let ctx = ResponseSealContext {
        store: &store,
        policy: &policy,
        sink: None,
        used_cells: std::slice::from_ref(&sec_a),
        origin_scope: None,
        owner_agent: DEFAULT_AGENT_ID,
    };

    // Split across sibling dict values (each chunk < 6 chars!)
    let split_dict = json!({
        "a": "sk_li",
        "b": "ve_Un",
        "c": "iqueS",
        "d": "ecret",
        "e": "Alpha",
        "f": "111"
    });
    let sealed_split = seal_response_object(&split_dict, &ctx).unwrap();
    assert!(
        sealed_split
            .as_str()
            .is_some_and(|s| s.starts_with("veil_sec_")),
        "split sibling dict values must be quarantined as veil_sec_*, got {sealed_split:?}"
    );

    // Byte-array reflection [115, 107, ...]
    let byte_arr = Value::Array(
        "sk_live_UniqueSecretAlpha111"
            .as_bytes()
            .iter()
            .map(|&b| json!(b))
            .collect(),
    );
    let sealed_bytes = seal_response_object(&byte_arr, &ctx).unwrap();
    assert!(sealed_bytes
        .as_str()
        .is_some_and(|s| s.starts_with("veil_sec_")));

    // Reflection-first precedence: reflected SECRET inside a sensitive DATA key must stay SECRET!
    let mut sink = SinkSpec::new("api.test:443");
    sink.sensitive_response_keys.insert("notes".to_string());
    let ctx_sink = ResponseSealContext {
        store: &store,
        policy: &policy,
        sink: Some(&sink),
        used_cells: &[],
        origin_scope: None,
        owner_agent: DEFAULT_AGENT_ID,
    };
    let resp_obj = json!({
        "notes": "leaked sk_live_UniqueSecretAlpha111 here",
        "preview": "mirror sk_live_UniqueSecretAlpha111"
    });
    let sealed_obj = seal_response_object(&resp_obj, &ctx_sink).unwrap();
    assert!(sealed_obj["notes"]
        .as_str()
        .unwrap()
        .starts_with("veil_sec_"));
    assert!(sealed_obj["preview"]
        .as_str()
        .unwrap()
        .starts_with("veil_sec_"));

    // Cross-principal reflection -> DEAD capability (ScopePredicate::bottom(), budget=0, max_depth=0)
    let ctx_other_agent = ResponseSealContext {
        store: &store,
        policy: &policy,
        sink: None,
        used_cells: &[],
        origin_scope: None,
        owner_agent: "untrusted_subagent",
    };
    let cross_handle = seal_response_text(
        "echoed sk_live_UniqueSecretBeta222",
        &ctx_other_agent,
        false,
    )
    .unwrap();
    assert!(cross_handle.starts_with("veil_sec_"));
    let dead_cell = store
        .verify_and_get(&cross_handle, "untrusted_subagent")
        .unwrap();
    assert_eq!(dead_cell.scope, ScopePredicate::bottom());
    assert_eq!(dead_cell.oracle_budget_bits, 0);
    assert_eq!(dead_cell.max_depth, Some(0));
    assert!(dead_cell
        .scope
        .matches_http("api.stripe.com", 443, "/v1/charges", "POST", "header:authorization", Some("https"))
        .is_err());

    // Form response sealing
    let form_resp = "status=ok&access_token=tok_fresh_12345&echo=sk_live_UniqueSecretAlpha111";
    let sealed_form = seal_response_form(form_resp, &ctx).unwrap();
    let form_pairs = parse_query_pairs(&sealed_form).unwrap();
    assert_eq!(form_pairs[0], ("status".to_string(), "ok".to_string()));
    assert!(form_pairs[1].1.starts_with("veil_sec_"));
    assert!(form_pairs[2].1.starts_with("veil_sec_"));

    // Conservative taint seal on non-JSON untyped text when confidential input was used
    let data_cell = store
        .seal(
            b"customer_pii_record".to_vec(),
            SealOptions::data(
                Label::new(["pii:customer".to_string()].into(), Integrity::Trusted),
                ScopePredicate::top(),
            ),
        )
        .unwrap();
    let ctx_taint = ResponseSealContext {
        store: &store,
        policy: &policy,
        sink: None,
        used_cells: std::slice::from_ref(&data_cell),
        origin_scope: None,
        owner_agent: DEFAULT_AGENT_ID,
    };
    let t_sealed = seal_response_text("unparseable response body", &ctx_taint, true).unwrap();
    assert!(t_sealed.starts_with("veil_dat_"));
    let _ = sec_b;
}

#[test]
fn streaming_guard_benign_throughput_utf8_safety_and_evasion_blocks() {
    let store = SealedStore::new().unwrap();
    let policy = Policy::default();
    let secret = "sk_prod_StreamingEdgeCase987654321";
    let cell = store
        .register_secret(secret, "secret:prod", ScopePredicate::top())
        .unwrap();
    let ctx = ResponseSealContext {
        store: &store,
        policy: &policy,
        sink: None,
        used_cells: std::slice::from_ref(&cell),
        origin_scope: None,
        owner_agent: DEFAULT_AGENT_ID,
    };

    // 1. Benign 4 KiB multi-byte UTF-8 stream passes with zero loss & zero false positives
    let mut benign_guard = StreamingReflectionGuard::new(&ctx, false, 64);
    let benign_unit = "Hello VeilCap — café 日本語 🚀 safe chunk text! ";
    let benign_full = benign_unit.repeat(80);
    let mut emitted = String::new();
    for ch in benign_full.chars() {
        let mut buf = [0u8; 4];
        let s = ch.encode_utf8(&mut buf);
        emitted.push_str(&benign_guard.feed_str(s).unwrap());
    }
    emitted.push_str(&benign_guard.finish().unwrap());
    assert!(!benign_guard.quarantined);
    assert_eq!(emitted, benign_full);

    // 2. 1-byte chunked reversed hex reflection MUST be quarantined before any secret leaks
    let mut hex_guard = StreamingReflectionGuard::new(&ctx, false, 64);
    let hex_secret = hex::encode(secret);
    let payload = format!("start|{}|end", hex_secret);
    let mut out = String::new();
    for b in payload.as_bytes().chunks(1) {
        out.push_str(&hex_guard.feed(b).unwrap());
    }
    out.push_str(&hex_guard.finish().unwrap());
    assert!(hex_guard.quarantined);
    assert!(!out.contains(&hex_secret));
    assert!(out.contains("veil_sec_"));

    // 3. Base64 mod-3 offset split across SSE data frames
    let mut sse_guard = StreamingReflectionGuard::new(&ctx, true, 64);
    let b64_offset = B64_STANDARD.encode(format!("AB{secret}CD"));
    let mut sse_out = String::new();
    for piece in b64_offset.as_bytes().chunks(2) {
        let ev = format!("data: {}\n\n", std::str::from_utf8(piece).unwrap());
        sse_out.push_str(&sse_guard.feed_str(&ev).unwrap());
    }
    sse_out.push_str(&sse_guard.finish().unwrap());
    assert!(sse_guard.quarantined);
    assert!(!sse_out.contains(&b64_offset));
    assert!(sse_out.contains("event: veilcap_quarantine"));
}

#[test]
fn audit_ledger_tamper_detection_and_cli_verify_receipt() {
    let dir = unique_temp_dir("audit-tamper");
    let store = SealedStore::new().unwrap();
    let secret = "sk_live_NeverLogThisRawSecret4242";
    let cell = store
        .register_secret(secret, "secret:stripe", ScopePredicate::top())
        .unwrap();

    let store_ref = Arc::new(store);
    let provider_store = Arc::clone(&store_ref);
    let provider: SecretValuesProvider = Arc::new(move || provider_store.all_secret_values());

    let ledger = AuditLedger::new("sess-audit-99", Some(provider)).unwrap();

    // Populate diverse event types (including hostile attempts to inject raw/encoded secret & XSS)
    let mut m_seal = Map::new();
    m_seal.insert("kind".into(), json!("sec"));
    m_seal.insert("cell_id".into(), json!(cell.cell_id));
    m_seal.insert(
        "commitment".into(),
        json!(ledger.secret_commitment(&cell.cell_id, secret.as_bytes())),
    );
    m_seal.insert("raw_attempt".into(), json!(secret));
    ledger
        .append(
            AuditEventInput::new("SEAL", "env", format!("STRIPE_KEY={secret}"), "SEAL", "I1_SEALED")
                .with_detail(format!("hex={} rev={}", hex::encode(secret), secret.chars().rev().collect::<String>()))
                .with_meta(m_seal),
        )
        .unwrap();

    ledger
        .append(
            AuditEventInput::new("UNSEAL", "http", "api.stripe.com:443", "UNSEAL", "I2_AUTHORIZED_UNSEAL")
                .with_detail("unsealed 1 handle"),
        )
        .unwrap();

    ledger
        .append(
            AuditEventInput::new(
                "DENY",
                "http",
                "evil.attacker.test:443/<script>alert(1)</script>",
                "DENY",
                "I2_SCOPE_DENIED",
            )
            .with_detail("blocked exfil"),
        )
        .unwrap();

    let mut m_pin = Map::new();
    m_pin.insert("server_id".into(), json!("github-mcp"));
    m_pin.insert("manifest_sha256".into(), json!("a".repeat(64)));
    ledger
        .append(
            AuditEventInput::new("MCP_PIN", "mcp", "github-mcp", "ALLOW", "I6_PINNED")
                .with_meta(m_pin),
        )
        .unwrap();

    let bundle = ledger
        .export_receipt_bundle(
            dir.join("out.json"),
            "strict",
            "TRUSTED",
            None,
            None,
            None,
        )
        .unwrap();

    // Check Unix 0o600 permissions on key file
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&bundle.key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "signing key file must have 0o600 permissions");
    }

    // Zero raw/encoded secrets in ALL exported artifacts + XSS escaped in HTML
    for artifact in [&bundle.receipt, &bundle.ledger, &bundle.html] {
        let content = fs::read_to_string(artifact).unwrap();
        assert!(!content.contains(secret), "raw secret leaked in {artifact:?}");
        assert!(
            !content.contains(&hex::encode(secret)),
            "hex secret leaked in {artifact:?}"
        );
        let rev: String = secret.chars().rev().collect();
        assert!(!content.contains(&rev), "reversed secret leaked in {artifact:?}");
    }
    let html_content = fs::read_to_string(&bundle.html).unwrap();
    assert!(!html_content.contains("<script>alert(1)</script>"));
    assert!(html_content.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    // Baseline verification: VALID
    let valid = verify_receipt_files(&bundle.receipt, None, None, None);
    assert!(valid.ok, "expected valid bundle, got: {:?}", valid.errors);
    assert_eq!(valid.verified_events, 4);
    assert_eq!(valid.summary["secrets_sealed"], 1);
    assert_eq!(valid.summary["authorized_unseals"], 1);
    assert_eq!(valid.summary["attacks_blocked"], 1);
    assert_eq!(valid.summary["plaintext_secret_exposures"], 0);

    // Real CLI binary verification on valid receipt (human + --json)
    let bin = env!("CARGO_BIN_EXE_sorka");
    let cli_ok = Command::new(bin)
        .args(["verify-receipt", bundle.receipt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(cli_ok.status.success(), "CLI should exit 0 on valid receipt");
    let stdout_ok = String::from_utf8_lossy(&cli_ok.stdout);
    assert!(stdout_ok.contains("[VALID]"));

    let cli_json = Command::new(bin)
        .args(["verify-receipt", bundle.receipt.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(cli_json.status.success());
    let parsed_cli: Value = serde_json::from_slice(&cli_json.stdout).unwrap();
    assert_eq!(parsed_cli["ok"], true);
    assert_eq!(parsed_cli["verified_events"], 4);

    // --- Tamper Case 1: Flip 1 byte in ledger line 1 ---
    let orig_ledger = fs::read_to_string(&bundle.ledger).unwrap();
    let tampered_ledger = orig_ledger.replacen("unsealed 1 handle", "unsealed 9 handle", 1);
    let t1_ledger = dir.join("t1.ledger.jsonl");
    fs::write(&t1_ledger, &tampered_ledger).unwrap();
    let r1 = verify_receipt_files(&bundle.receipt, Some(&t1_ledger), Some(&bundle.key), None);
    assert!(!r1.ok);
    assert!(r1.errors.iter().any(|e| e.contains("LEDGER_SHA256_MISMATCH")));
    assert!(r1.errors.iter().any(|e| e.contains("LEDGER_LINE_1_HASH_TAMPERED")));
    assert!(r1.errors.iter().any(|e| e.contains("LEDGER_LINE_1_SIG_INVALID")));
    assert!(r1.errors.iter().any(|e| e.contains("LEDGER_LINE_2_CHAIN_BROKEN")));

    // Real CLI binary MUST exit 1 on tampered ledger
    let cli_bad = Command::new(bin)
        .args([
            "verify-receipt",
            bundle.receipt.to_str().unwrap(),
            "--ledger",
            t1_ledger.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(cli_bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&cli_bad.stderr).contains("[TAMPER DETECTED]"));

    // --- Tamper Case 2: Delete line 2 ---
    let lines: Vec<&str> = orig_ledger.lines().collect();
    let deleted = format!("{}\n{}\n{}\n", lines[0], lines[1], lines[3]);
    let t2_ledger = dir.join("t2.ledger.jsonl");
    fs::write(&t2_ledger, deleted).unwrap();
    let r2 = verify_receipt_files(&bundle.receipt, Some(&t2_ledger), Some(&bundle.key), None);
    assert!(!r2.ok);
    assert!(r2.errors.iter().any(|e| e.contains("SEQ_MISMATCH")));
    assert!(r2.errors.iter().any(|e| e.contains("SUMMARY_COUNT_MISMATCH")));

    // --- Tamper Case 3: Reorder lines 1 & 2 ---
    let reordered = format!("{}\n{}\n{}\n{}\n", lines[0], lines[2], lines[1], lines[3]);
    let t3_ledger = dir.join("t3.ledger.jsonl");
    fs::write(&t3_ledger, reordered).unwrap();
    let r3 = verify_receipt_files(&bundle.receipt, Some(&t3_ledger), Some(&bundle.key), None);
    assert!(!r3.ok);
    assert!(r3.errors.iter().any(|e| e.contains("CHAIN_BROKEN")));

    // --- Tamper Case 4: Truncate trailing newline ---
    let t4_ledger = dir.join("t4.ledger.jsonl");
    fs::write(&t4_ledger, orig_ledger.trim_end_matches('\n')).unwrap();
    let r4 = verify_receipt_files(&bundle.receipt, Some(&t4_ledger), Some(&bundle.key), None);
    assert!(!r4.ok);
    assert!(r4.errors.iter().any(|e| e.contains("LEDGER_FORMAT_ERROR")));

    // --- Tamper Case 5: Wrong signing key substitution ---
    let wrong_key = vec![0xABu8; 32];
    assert_ne!(compute_key_id(&wrong_key), ledger.key_id());
    let r5 = verify_receipt_files(&bundle.receipt, None, None, Some(&wrong_key));
    assert!(!r5.ok);
    assert!(r5.errors.iter().any(|e| e.contains("KEY_ID_MISMATCH")));
    assert!(r5.errors.iter().any(|e| e.contains("RECEIPT_SIG_INVALID")));

    // --- Tamper Case 6: Duplicate JSON key smuggling in receipt ---
    let orig_receipt = fs::read_to_string(&bundle.receipt).unwrap();
    let dup_receipt = orig_receipt.replacen(
        "\"attacks_blocked\": 1",
        "\"attacks_blocked\": 1, \"attacks_blocked\": 0",
        1,
    );
    let t6_receipt = dir.join("t6.json");
    fs::write(&t6_receipt, dup_receipt).unwrap();
    let r6 = verify_receipt_files(&t6_receipt, Some(&bundle.ledger), Some(&bundle.key), None);
    assert!(!r6.ok);
    assert!(r6.errors.iter().any(|e| e.contains("RECEIPT_CANONICAL_ERROR")));

    // --- Tamper Case 7: Summary count mutation in receipt ---
    let mutated_receipt = orig_receipt.replacen("\"attacks_blocked\": 1", "\"attacks_blocked\": 0", 1);
    let t7_receipt = dir.join("t7.json");
    fs::write(&t7_receipt, mutated_receipt).unwrap();
    let r7 = verify_receipt_files(&t7_receipt, Some(&bundle.ledger), Some(&bundle.key), None);
    assert!(!r7.ok);
    assert!(r7.errors.iter().any(|e| e.contains("RECEIPT_HASH_TAMPERED")));
    assert!(r7.errors.iter().any(|e| e.contains("RECEIPT_SIG_INVALID")));
    assert!(r7.errors.iter().any(|e| e.contains("SUMMARY_ATTACKS_BLOCKED_MISMATCH")));

    let _ = fs::remove_dir_all(&dir);
}
