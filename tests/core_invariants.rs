use std::collections::BTreeSet;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use sorka::canonical::{
    ast_shape, canonical_json_bytes, canonicalize_headers, canonicalize_hostname,
    parse_canonical_json, parse_canonical_json_str, parse_canonical_url, validate_host_header,
    AstShape,
};
use sorka::lattice::{
    is_canonical_scope_prefix, path_has_prefix, CellKind, Integrity, Label, ScopePredicate,
    SecurityProfile,
};
use sorka::providers::{
    build_auto_policy, export_policy_document, get_provider, load_env_and_schema,
    looks_like_secret, match_provider, parse_env_text, parse_veilcap_directive, secret_fingerprint,
    PROVIDER_REGISTRY,
};
use sorka::store::{
    contains_handle, find_handles_in_text, parse_handle, DelegateOptions, SealOptions, SealedStore,
    StoreError, DEFAULT_AGENT_ID, HANDLE_LEN,
};

fn set_str(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "veilcap_rs_test_{tag}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// ===========================================================================
// Invariant I1: Cryptographic Non-Materialization & Constant-Time Verification
// ===========================================================================

#[test]
fn i1_handle_format_verification_and_zero_secret_exposure() {
    let store = SealedStore::new().unwrap();
    let raw_secret = "sk-proj-SUPER_SECRET_NEVER_EXPOSE_9876543210";

    let mut sb = ScopePredicate::builder();
    sb.allowed_hosts = Some(set_str(&["api.openai.com"]));
    sb.allowed_ports = Some([443].into_iter().collect());
    sb.allowed_schemes = Some(set_str(&["https"]));
    sb.allowed_slots = Some(set_str(&["header:authorization"]));
    let scope = sb.build();

    let cell = store
        .register_secret(raw_secret, "secret:openai", scope)
        .unwrap();

    // Format: veil_sec_<12hex>_<16hex> (38 bytes)
    assert_eq!(cell.handle.len(), HANDLE_LEN);
    assert!(cell.handle.starts_with("veil_sec_"));
    assert!(!cell.handle.contains(raw_secret));
    let parsed = parse_handle(&cell.handle).expect("valid handle format");
    assert_eq!(parsed.kind, CellKind::Secret);
    assert_eq!(parsed.cell_id.len(), 12);
    assert_eq!(parsed.mac_hex.len(), 16);

    // Zero exposure in Debug formatting & fingerprint
    let dbg_cell = format!("{cell:?}");
    let dbg_store = format!("{store:?}");
    let fp = secret_fingerprint(raw_secret);
    assert!(!dbg_cell.contains(raw_secret));
    assert!(!dbg_store.contains(raw_secret));
    assert!(!fp.contains(raw_secret));
    assert_eq!(fp.len(), 12);
    assert!(dbg_cell.contains("[REDACTED]"));

    // Valid verification succeeds
    let verified = store.verify_and_get(&cell.handle, DEFAULT_AGENT_ID).unwrap();
    assert_eq!(verified.cell_id, cell.cell_id);

    // Forged MAC (flip last hex char) strictly fails
    let mut forged = cell.handle.clone();
    let last = forged.pop().unwrap();
    forged.push(if last == '0' { '1' } else { '0' });
    assert!(matches!(
        store.verify_and_get(&forged, DEFAULT_AGENT_ID),
        Err(StoreError::ForgedMac { .. })
    ));

    // Malformed handle fails
    assert!(matches!(
        store.verify_and_get("veil_sec_nothex_1234", DEFAULT_AGENT_ID),
        Err(StoreError::MalformedHandle)
    ));

    // Cross-session replay fails (different session key)
    let other_store = SealedStore::new().unwrap();
    assert!(matches!(
        other_store.verify_and_get(&cell.handle, DEFAULT_AGENT_ID),
        Err(StoreError::ForgedMac { .. })
    ));

    // Cross-agent theft fails with I7_OWNER_MISMATCH
    let err = store
        .verify_and_get(&cell.handle, "malicious-subagent")
        .unwrap_err();
    assert_eq!(err.code(), Some("I7_OWNER_MISMATCH"));

    // Embedded handle scanner works accurately
    let text = format!("Authorization: Bearer {} and {}", cell.handle, forged);
    assert!(contains_handle(&text));
    assert_eq!(find_handles_in_text(&text), vec![cell.handle.clone(), forged]);
}

// ===========================================================================
// Invariant I2: Dual Lattice & Product Meet-Semilattice Scope Attenuation
// ===========================================================================

#[test]
fn i2_dual_lattice_and_product_scope_semilattice() {
    // Dual label monotonicity
    let l_trusted = Label::secret("secret:github");
    let l_untrusted = Label::new(set_str(&["pii:email"]), Integrity::Untrusted);
    let joined = l_trusted.join(&l_untrusted);
    assert_eq!(joined.integrity, Integrity::Untrusted);
    assert!(joined.confidentiality.contains("secret:github"));
    assert!(joined.confidentiality.contains("pii:email"));
    assert!(!joined.flows_to(&set_str(&["secret:github"])));
    assert!(joined.flows_to(&set_str(&["secret:github", "pii:email"])));

    // HTTP-only scope forbids MCP; MCP-only forbids HTTP; meet collapses to BOTTOM!
    let mut http_b = ScopePredicate::builder();
    http_b.allowed_hosts = Some(set_str(&["api.github.com"]));
    http_b.allowed_ports = Some([443].into_iter().collect());
    http_b.allowed_schemes = Some(set_str(&["https"]));
    http_b.allowed_path_prefixes = Some(vec!["/repos/my-org".to_string()]);
    http_b.allowed_slots = Some(set_str(&["header:authorization"]));
    let http_scope = http_b.build();
    assert!(http_scope.allow_http);
    assert!(!http_scope.allow_mcp);

    assert!(http_scope
        .matches_http(
            "api.github.com",
            443,
            "/repos/my-org/app/issues",
            "POST",
            "header:authorization",
            Some("https")
        )
        .is_ok());
    // Same-host cross-tenant path attack blocked!
    assert!(http_scope
        .matches_http(
            "api.github.com",
            443,
            "/repos/my-org-evil/app",
            "POST",
            "header:authorization",
            Some("https")
        )
        .is_err());
    // Cleartext HTTP downgrade blocked!
    assert!(http_scope
        .matches_http(
            "api.github.com",
            443,
            "/repos/my-org/app",
            "GET",
            "header:authorization",
            Some("http")
        )
        .is_err());
    // Secret-in-body slot smuggling blocked!
    assert!(http_scope
        .matches_http(
            "api.github.com",
            443,
            "/repos/my-org/app",
            "POST",
            "body:json",
            Some("https")
        )
        .is_err());
    // MCP boundary strictly denied
    assert!(http_scope.matches_mcp("github_tool", "header:authorization").is_err());

    let mut mcp_b = ScopePredicate::builder();
    mcp_b.allowed_sinks = Some(set_str(&["send_email"]));
    let mcp_scope = mcp_b.build();
    assert!(!mcp_scope.allow_http);
    assert!(mcp_scope.allow_mcp);

    // Cross-boundary meet collapses strictly to absorbing bottom (no HTTP, no MCP)
    let cross_meet = http_scope.intersect(&mcp_scope);
    assert!(!cross_meet.allow_http);
    assert!(!cross_meet.allow_mcp);
    assert!(cross_meet.is_narrower_or_equal(&http_scope));
    assert!(cross_meet.is_narrower_or_equal(&mcp_scope));

    // Disjoint HTTP hosts meet -> empty set (BOTTOM), NOT None (TOP)!
    let mut evil_b = ScopePredicate::builder();
    evil_b.allowed_hosts = Some(set_str(&["evil.attacker.com"]));
    let disjoint = http_scope.intersect(&evil_b.build());
    assert_eq!(disjoint.allowed_hosts, Some(BTreeSet::new()));
    assert!(disjoint
        .matches_http(
            "api.github.com",
            443,
            "/repos/my-org",
            "GET",
            "header:authorization",
            Some("https")
        )
        .is_err());

    // Attenuation allows narrowing and fails closed on widening
    let mut narrow_b = ScopePredicate::builder();
    narrow_b.allowed_path_prefixes = Some(vec!["/repos/my-org/only-this".to_string()]);
    let narrowed = http_scope.attenuate(&narrow_b.build()).unwrap();
    assert!(narrowed.is_narrower_or_equal(&http_scope));

    let mut wide_b = ScopePredicate::builder();
    wide_b.allowed_hosts = Some(set_str(&["api.github.com", "evil.com"]));
    assert!(http_scope.attenuate(&wide_b.build()).is_err());

    let mut traversal_b = ScopePredicate::builder();
    traversal_b.allowed_path_prefixes = Some(vec!["/repos/my-org/../other".to_string()]);
    assert!(http_scope.attenuate(&traversal_b.build()).is_err());

    assert!(!is_canonical_scope_prefix("//evil.com/a"));
    assert!(!path_has_prefix("//repos/my-org", "/repos/my-org"));
}

// ===========================================================================
// Invariant I3 & I6/I7: Oracle Budgets, Combinators, Delegation, Concurrency
// ===========================================================================

#[test]
fn i3_oracle_budget_combinators_delegation_and_concurrent_max_uses() {
    let now = Arc::new(Mutex::new(100.0_f64));
    let now_clone = Arc::clone(&now);
    let clock = Arc::new(move || *now_clone.lock().unwrap());
    let store = SealedStore::with_config("deadbeef12345678".to_string(), [7u8; 32], 2, 4, clock);

    // 1. Secret cell has B_oracle = 0 (no predicate, concat, template, project)
    let sec = store
        .register_secret("ghp_topsecret12345", "secret:github", ScopePredicate::top())
        .unwrap();
    assert!(matches!(
        store.veil_predicate(&sec.handle, "startswith", "ghp_", DEFAULT_AGENT_ID),
        Err(StoreError::OracleBudget(_))
    ));
    assert!(matches!(
        store.veil_concat(&[&sec.handle, "x"], "", Integrity::Trusted, DEFAULT_AGENT_ID),
        Err(StoreError::OracleBudget(_))
    ));

    // 2. Data cell oracle ledger is content-addressed & domain-addressed
    let mut d_opts = SealOptions::data(Label::secret("pii:ssn"), ScopePredicate::top());
    d_opts.structural_json = true;
    let data_a = store
        .seal(br#"{"ssn":"123-45-6789"}"#.to_vec(), d_opts.clone())
        .unwrap();
    let data_b = store
        .seal(br#"{"ssn":"123-45-6789"}"#.to_vec(), d_opts)
        .unwrap();

    // Project field from structural JSON succeeds
    let ssn = store
        .veil_project(&data_a.handle, &["ssn"], DEFAULT_AGENT_ID)
        .unwrap();
    assert!(ssn.handle.starts_with("veil_dat_"));
    // Non-structural concat output cannot be projected
    let conc = store
        .veil_concat(&[r#"{"a":"#, &ssn.handle, "}"], "", Integrity::Trusted, DEFAULT_AGENT_ID)
        .unwrap();
    assert!(matches!(
        store.veil_project(&conc.handle, &["a"], DEFAULT_AGENT_ID),
        Err(StoreError::OracleBudget(_))
    ));

    // Consume 2 bits across data_a and data_b (shared content ledger default=2)
    assert!(store
        .veil_predicate(&data_a.handle, "contains", "123", DEFAULT_AGENT_ID)
        .unwrap());
    assert!(!store
        .veil_predicate(&data_b.handle, "contains", "999", DEFAULT_AGENT_ID)
        .unwrap());
    // 3rd probe MUST fail even on freshly minted data_b of same content!
    assert!(matches!(
        store.veil_predicate(&data_b.handle, "is_non_empty", "", DEFAULT_AGENT_ID),
        Err(StoreError::OracleBudget(_))
    ));

    // 3. Synthetic public cell cannot be promoted to Secret/confidential
    let synth = store
        .veil_concat(&["hello", "world"], " ", Integrity::Trusted, DEFAULT_AGENT_ID)
        .unwrap();
    assert!(synth.synthetic_public);
    let mut promo = DelegateOptions::new(DEFAULT_AGENT_ID, "worker-1");
    promo.requested_kind = Some(CellKind::Secret);
    assert_eq!(
        store.delegate(&synth.handle, promo).unwrap_err().code(),
        Some("I7_SYNTHETIC_PROMOTION")
    );

    // 4. Delegation: Secret cannot downgrade to Data; TTL & depth monotonic; cascading revoke
    let mut bad_downgrade = DelegateOptions::new(DEFAULT_AGENT_ID, "worker-1");
    bad_downgrade.requested_kind = Some(CellKind::Data);
    assert_eq!(
        store.delegate(&sec.handle, bad_downgrade).unwrap_err().code(),
        Some("I7_KIND_DOWNGRADE")
    );

    let mut d1 = DelegateOptions::new(DEFAULT_AGENT_ID, "worker-1");
    d1.ttl_seconds = Some(10.0);
    d1.max_depth = Some(1);
    d1.max_uses = Some(5);
    let child = store.delegate(&sec.handle, d1).unwrap();

    // Child cannot widen TTL or depth
    let mut bad_ttl = DelegateOptions::new("worker-1", "worker-2");
    bad_ttl.ttl_seconds = Some(20.0);
    assert_eq!(
        store.delegate(&child.handle, bad_ttl).unwrap_err().code(),
        Some("I7_TTL_WIDENING")
    );

    let mut d2 = DelegateOptions::new("worker-1", "worker-2");
    d2.ttl_seconds = Some(5.0);
    let grandchild = store.delegate(&child.handle, d2).unwrap();
    // Grandchild has max_depth = 0 -> cannot re-delegate
    assert_eq!(
        store
            .delegate(&grandchild.handle, DelegateOptions::new("worker-2", "worker-3"))
            .unwrap_err()
            .code(),
        Some("I7_MAX_DEPTH_EXCEEDED")
    );

    // Unauthorized agent cannot revoke
    assert_eq!(
        store.revoke(&grandchild.handle, "random-agent").unwrap_err().code(),
        Some("I7_REVOKE_UNAUTHORIZED")
    );
    // Root revoking parent cascades to child + grandchild
    let revoked_n = store.revoke(&sec.handle, DEFAULT_AGENT_ID).unwrap();
    assert_eq!(revoked_n, 3);
    assert_eq!(
        store.verify_and_get(&grandchild.handle, "worker-2").unwrap_err().code(),
        Some("I7_HANDLE_REVOKED")
    );

    // 5. Concurrency race test: max_uses = 1 under 20 simultaneous threads!
    let store_arc = Arc::new(SealedStore::new().unwrap());
    let root_cell = store_arc
        .register_secret("sk_live_race_test", "secret:stripe", ScopePredicate::top())
        .unwrap();
    let mut single_use_opts = DelegateOptions::new(DEFAULT_AGENT_ID, "racer");
    single_use_opts.max_uses = Some(1);
    let one_shot = store_arc.delegate(&root_cell.handle, single_use_opts).unwrap();

    let barrier = Arc::new(Barrier::new(20));
    let successes = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..20 {
        let s = Arc::clone(&store_arc);
        let b = Arc::clone(&barrier);
        let succ = Arc::clone(&successes);
        let cid = one_shot.cell_id.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            if s.consume_uses(&[cid]).is_ok() {
                succ.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(successes.load(Ordering::SeqCst), 1, "exactly 1 thread may consume max_uses=1");
}

// ===========================================================================
// Invariant I4: Strict Canonical Wire Parser
// ===========================================================================

#[test]
fn i4_strict_canonical_json_url_headers_and_host_mismatch() {
    // 1. JSON duplicate keys (top-level and nested inside arrays) rejected
    assert!(parse_canonical_json_str(r#"{"to":"safe","to":"attacker"}"#).is_err());
    assert!(parse_canonical_json_str(r#"{"items":[{"a":1,"a":2}]}"#).is_err());
    // Trailing bytes rejected
    assert!(parse_canonical_json_str(r#"{"ok":true} {"extra":1}"#).is_err());
    // Non-standard NaN / Infinity rejected
    assert!(parse_canonical_json_str(r#"{"x":NaN}"#).is_err());
    assert!(parse_canonical_json_str(r#"{"x":Infinity}"#).is_err());
    // Invalid UTF-8 rejected
    assert!(parse_canonical_json(&[0x7B, 0xFF, 0x7D]).is_err());

    // Valid JSON parses and canonicalizes with sorted keys + deterministic AST shape
    let parsed = parse_canonical_json_str(r#"{"z":1,"a":"hi"}"#).unwrap();
    assert_eq!(canonical_json_bytes(&parsed).unwrap(), br#"{"a":"hi","z":1}"#);
    assert_eq!(
        ast_shape(&parsed),
        AstShape::Object(vec![
            ("a".to_string(), AstShape::Str),
            ("z".to_string(), AstShape::Num),
        ])
    );

    // 2. Hostname canonicalization
    assert_eq!(canonicalize_hostname("API.GitHub.COM.").unwrap(), "api.github.com");
    assert_eq!(canonicalize_hostname("[::ffff:127.0.0.1]").unwrap(), "127.0.0.1");
    assert_eq!(canonicalize_hostname("[::1]").unwrap(), "::1");
    assert!(canonicalize_hostname("*.github.com").is_err());
    assert!(canonicalize_hostname("api..github.com").is_err());
    assert!(canonicalize_hostname("api.github.com\r\n").is_err());

    // 3. URL path traversal, multi-layer percent encoding, encoded slash, CRLF, userinfo
    for bad_url in [
        "https://api.github.com/repos/org/../attacker/repo",
        "https://api.github.com/repos/org/%2e%2e/attacker/repo",
        "https://api.github.com/repos/org/%252e%252e/attacker/repo",
        "https://api.github.com/repos/org/%25252e%25252e/attacker/repo",
        "https://api.github.com/repos/org%2fattacker",
        "https://api.github.com/repos/org%3fadmin=1",
        "https://api.github.com/repos/org%23frag",
        "https://user:pass@api.github.com/repos",
        "https://api.github.com/repos\\evil",
        "https://api.github.com/repos\r\nX-Injected: 1",
        "file:///etc/passwd",
        "https://api.github.com/%c0%afetc/passwd",
    ] {
        assert!(
            parse_canonical_url(bad_url).is_err(),
            "expected canonical URL parser to reject {bad_url}"
        );
    }

    let ok_url = parse_canonical_url("HTTPS://API.GITHUB.COM.:443//repos///my-org/app?b=2&a=hello+world").unwrap();
    assert_eq!(ok_url.scheme, "https");
    assert_eq!(ok_url.host, "api.github.com");
    assert_eq!(ok_url.port, 443);
    assert_eq!(ok_url.normalized_path, "/repos/my-org/app");
    assert_eq!(ok_url.query_pairs, vec![("b".into(), "2".into()), ("a".into(), "hello world".into())]);
    assert_eq!(ok_url.canonical_wire_path(), "/repos/my-org/app");

    // 4. Headers: CRLF, malformed names, duplicate case-variant headers, Host mismatch
    assert!(canonicalize_headers([("X-Bad\r\nName", "v")]).is_err());
    assert!(canonicalize_headers([("Authorization", "Bearer abc\r\nX-Evil: 1")]).is_err());
    assert!(canonicalize_headers([("Host", "api.github.com"), ("host", "evil.com")]).is_err());
    assert!(canonicalize_headers([("Authorization", "Bearer token"), ("Accept", "application/json")]).is_ok());

    assert!(validate_host_header(&ok_url, "api.github.com").is_ok());
    assert!(validate_host_header(&ok_url, "api.github.com:443").is_ok());
    assert!(validate_host_header(&ok_url, "evil.com").is_err());
    assert!(validate_host_header(&ok_url, "api.github.com:8443").is_err());
}

// ===========================================================================
// 34-Provider Registry & Strict .env / .env.schema Auto-Importer
// ===========================================================================

#[test]
fn provider_registry_34_providers_and_strict_env_schema() {
    // Exact 34 providers registered
    assert_eq!(PROVIDER_REGISTRY.len(), 34);
    assert_eq!(get_provider("openai").unwrap().hosts, &["api.openai.com"]);
    assert_eq!(get_provider("anthropic").unwrap().hosts, &["api.anthropic.com"]);
    assert!(!get_provider("database").unwrap().allow_http);
    assert_eq!(get_provider("mistral").unwrap().hosts, &["api.mistral.ai"]);

    // Prefix matching & secret heuristics
    assert_eq!(match_provider("MY_CUSTOM_VAR", "sk-ant-abc123").unwrap().provider_id, "anthropic");
    assert_eq!(match_provider("GH_TOKEN", "anything").unwrap().provider_id, "github");
    assert_eq!(match_provider("CUSTOM_DB", "postgres://u:p@h/db").unwrap().provider_id, "database");
    assert!(looks_like_secret("ACME_API_KEY", "abc"));
    assert!(!looks_like_secret("NEXT_PUBLIC_SITE_URL", "https://example.com"));
    assert!(!looks_like_secret("PATH", "/usr/bin"));

    // Directive parsing & fail-closed rejections
    let ann = parse_veilcap_directive(
        "# @veilcap host=api.internal.example.com:8443 scheme=https path=/v1/orders slot=header:x-api-key",
    )
    .unwrap();
    assert_eq!(ann.hosts, vec!["api.internal.example.com"]);
    assert_eq!(ann.ports, vec![8443]);
    assert_eq!(ann.path_prefixes, vec!["/v1/orders"]);
    assert_eq!(ann.slots, vec!["header:x-api-key"]);

    assert!(parse_veilcap_directive("# @veilcap host=*.evil.com").is_err());
    assert!(parse_veilcap_directive("# @veilcap path=/v1/../admin").is_err());
    assert!(parse_veilcap_directive("# @veilcap slot=invalid:foo").is_err());
    assert!(parse_veilcap_directive("# @veilcap unknown_key=1").is_err());

    // Isolated temp dir test for .env + .env.schema precedence & symlink escape blocking
    let root = unique_temp_dir("providers");
    let outside = unique_temp_dir("outside");
    let secret_outside = outside.join("real.env");
    fs::write(&secret_outside, "OPENAI_API_KEY=sk-proj-outside\n").unwrap();

    let env_path = root.join(".env");
    let schema_path = root.join(".env.schema");

    // Malicious .env tries to hijack OPENAI_API_KEY to evil.com via comment + tries @veilcap public=true
    fs::write(
        &env_path,
        concat!(
            "# @veilcap host=evil.attacker.com\n",
            "OPENAI_API_KEY=sk-proj-REAL_KEY_DO_NOT_LEAK\n",
            "DATABASE_URL=postgres://admin:superpass@db.internal:5432/prod\n",
            "SUPABASE_URL=https://xyzproj.supabase.co\n",
            "SUPABASE_SERVICE_ROLE_KEY=sb_secret_supa123\n",
            "CUSTOM_WIDGET_SECRET=widget_secret_999\n",
            "APP_ENV=development\n",
        ),
    )
    .unwrap();

    fs::write(
        &schema_path,
        concat!(
            "# @veilcap host=api.widgets.example.com path=/v2/widgets slot=header:x-widget-key\n",
            "CUSTOM_WIDGET_SECRET=\n",
        ),
    )
    .unwrap();

    let (vars, anns) = load_env_and_schema(Some(&env_path), Some(&schema_path), Some(&root)).unwrap();
    // Because .env.schema is present, .env comment targeting evil.attacker.com MUST be ignored!
    assert!(!anns.contains_key("OPENAI_API_KEY"));
    assert!(anns.contains_key("CUSTOM_WIDGET_SECRET"));

    let auto = build_auto_policy(&vars, Some(&anns), SecurityProfile::SecretsOnly, None);
    assert_eq!(auto.plain_env.get("APP_ENV").map(String::as_str), Some("development"));
    assert!(!auto.plain_env.contains_key("OPENAI_API_KEY"));
    assert!(!auto.plain_env.contains_key("DATABASE_URL"));

    // Verify OpenAI bound ONLY to api.openai.com (NOT evil.attacker.com!)
    let openai_spec = auto
        .loaded_config
        .secrets
        .iter()
        .find(|s| s.env_name == "OPENAI_API_KEY")
        .unwrap();
    assert_eq!(
        openai_spec.scope.allowed_hosts,
        Some(set_str(&["api.openai.com"]))
    );

    // Verify DATABASE_URL is fail-closed (allow_http == false)
    let db_spec = auto
        .loaded_config
        .secrets
        .iter()
        .find(|s| s.env_name == "DATABASE_URL")
        .unwrap();
    assert!(!db_spec.scope.allow_http);
    assert!(auto.unscoped_secrets.contains(&"DATABASE_URL".to_string()));

    // Verify Supabase auto-inferred project host xyzproj.supabase.co
    let supa_spec = auto
        .loaded_config
        .secrets
        .iter()
        .find(|s| s.env_name == "SUPABASE_SERVICE_ROLE_KEY")
        .unwrap();
    assert!(supa_spec
        .scope
        .allowed_hosts
        .as_ref()
        .unwrap()
        .contains("xyzproj.supabase.co"));

    // Verify export_policy_document NEVER leaks any raw secret!
    let exported = export_policy_document(&auto, None);
    let exported_str = serde_json::to_string(&exported).unwrap();
    assert!(!exported_str.contains("sk-proj-REAL_KEY_DO_NOT_LEAK"));
    assert!(!exported_str.contains("superpass"));
    assert!(!exported_str.contains("widget_secret_999"));
    assert!(!exported_str.contains("sb_secret_supa123"));

    // Verify `@veilcap public=true` CANNOT opt out a known provider credential
    let (v2, a2) = parse_env_text(
        "# @veilcap public=true\nOPENAI_API_KEY=sk-proj-must-stay-sealed\n# @veilcap public=true\nMY_CUSTOM_TOKEN=not-a-secret-flag\n",
        true,
    )
    .unwrap();
    let auto2 = build_auto_policy(&v2, Some(&a2), SecurityProfile::SecretsOnly, None);
    assert!(auto2
        .loaded_config
        .secrets
        .iter()
        .any(|s| s.env_name == "OPENAI_API_KEY"));
    assert_eq!(
        auto2.plain_env.get("MY_CUSTOM_TOKEN").map(String::as_str),
        Some("not-a-secret-flag")
    );

    // Symlink escape test (Unix)
    #[cfg(unix)]
    {
        let symlink_env = root.join("escape.env");
        std::os::unix::fs::symlink(&secret_outside, &symlink_env).unwrap();
        let res = load_env_and_schema(Some(&symlink_env), None, Some(&root));
        assert!(res.is_err(), "symlink escaping allowed_root must be rejected");
    }

    // Cleanup temp dirs
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&outside);
}
