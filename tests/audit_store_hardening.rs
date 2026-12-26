//! Focused security regression suite for offline receipt verification (`src/audit.rs`)
//! and oracle-budget / predicate combinator hardening (`src/store.rs`).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use sorka::audit::{
    load_signing_key_file, verify_receipt_files, verify_receipt_files_with_options,
    AuditEventInput, AuditLedger, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES,
    MAX_LEDGER_LINE_BYTES, MAX_RECEIPT_FILE_BYTES,
};
use sorka::broker::VeilCapBroker;
use sorka::lattice::{Integrity, Label, Policy, ScopePredicate, SecurityProfile};
use sorka::store::{DelegateOptions, SealOptions, SealedStore, StoreError, DEFAULT_AGENT_ID};

#[test]
fn load_signing_key_and_verify_receipt_reject_oversized_inputs_and_preserve_valid_bundles() {
    let tmp = tempfile::tempdir().unwrap();
    let ledger = AuditLedger::new("sess-hardening-1", None).unwrap();
    ledger
        .append(AuditEventInput::new(
            "ALLOW",
            "http",
            "api.example.test",
            "ALLOW",
            "I2_ALLOW",
        ))
        .unwrap();
    ledger
        .append(AuditEventInput::new(
            "DENY",
            "http",
            "evil.example.test",
            "DENY",
            "I2_SCOPE_DENIED",
        ))
        .unwrap();

    let bundle = ledger
        .export_receipt_bundle(
            tmp.path().join("valid.json"),
            "strict",
            "TRUSTED",
            None,
            None,
            None,
        )
        .unwrap();

    // Valid bundle verifies cleanly (both default and require_clean_lineage with explicit key).
    let ok_default = verify_receipt_files(&bundle.receipt, None, None, None);
    assert!(ok_default.ok, "unexpected errors: {:?}", ok_default.errors);
    assert_eq!(ok_default.verified_events, 2);

    let ok_clean = verify_receipt_files_with_options(
        &bundle.receipt,
        Some(&bundle.ledger),
        Some(&bundle.key),
        None,
        true,
    );
    assert!(ok_clean.ok, "unexpected errors: {:?}", ok_clean.errors);
    assert_eq!(ok_clean.verified_events, 2);

    let loaded_key = load_signing_key_file(&bundle.key).unwrap();
    assert_eq!(loaded_key.len(), 32);

    // 1. Oversized key file (> MAX_KEY_FILE_BYTES) rejected immediately.
    let big_key = tmp.path().join("oversized.key");
    fs::write(&big_key, vec![b'a'; (MAX_KEY_FILE_BYTES as usize) + 1]).unwrap();
    assert!(
        load_signing_key_file(&big_key).is_err(),
        "load_signing_key_file must reject key file exceeding MAX_KEY_FILE_BYTES"
    );
    let r_big_key = verify_receipt_files_with_options(
        &bundle.receipt,
        Some(&bundle.ledger),
        Some(&big_key),
        None,
        false,
    );
    assert!(!r_big_key.ok);
    assert!(
        r_big_key.errors.iter().any(|e| e.contains("KEY_INVALID")),
        "got: {:?}",
        r_big_key.errors
    );

    // 2. Oversized receipt file (> MAX_RECEIPT_FILE_BYTES, sparse file -> zero OOM) rejected immediately.
    let big_receipt = tmp.path().join("oversized.receipt.json");
    {
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&big_receipt)
            .unwrap();
        f.set_len(MAX_RECEIPT_FILE_BYTES + 1).unwrap();
    }
    let r_big_receipt = verify_receipt_files_with_options(
        &big_receipt,
        Some(&bundle.ledger),
        Some(&bundle.key),
        None,
        false,
    );
    assert!(!r_big_receipt.ok);
    assert!(
        r_big_receipt
            .errors
            .iter()
            .any(|e| e.contains("RECEIPT_READ_ERROR")),
        "got: {:?}",
        r_big_receipt.errors
    );

    // 3. Oversized single ledger line (> MAX_LEDGER_LINE_BYTES) rejected without unbounded allocation.
    let big_line_ledger = tmp.path().join("oversized_line.ledger.jsonl");
    fs::write(&big_line_ledger, vec![b'x'; MAX_LEDGER_LINE_BYTES + 16]).unwrap();
    let r_big_line = verify_receipt_files_with_options(
        &bundle.receipt,
        Some(&big_line_ledger),
        Some(&bundle.key),
        None,
        false,
    );
    assert!(!r_big_line.ok);
    assert!(
        r_big_line
            .errors
            .iter()
            .any(|e| e.contains("LEDGER_LINE_0_TOO_LARGE")),
        "got: {:?}",
        r_big_line.errors
    );

    // 4. Oversized total ledger file (> MAX_LEDGER_FILE_BYTES, sparse file) rejected immediately.
    let big_total_ledger = tmp.path().join("oversized_total.ledger.jsonl");
    {
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&big_total_ledger)
            .unwrap();
        f.set_len(MAX_LEDGER_FILE_BYTES + 1).unwrap();
    }
    let r_big_total = verify_receipt_files_with_options(
        &bundle.receipt,
        Some(&big_total_ledger),
        Some(&bundle.key),
        None,
        false,
    );
    assert!(!r_big_total.ok);
    assert!(
        r_big_total
            .errors
            .iter()
            .any(|e| e.contains("LEDGER_READ_ERROR")),
        "got: {:?}",
        r_big_total.errors
    );

    // 5. Flood of empty lines aborts cleanly at error cap instead of accumulating millions of errors.
    let newline_flood = tmp.path().join("flood.ledger.jsonl");
    fs::write(&newline_flood, vec![b'\n'; 4096]).unwrap();
    let r_flood = verify_receipt_files_with_options(
        &bundle.receipt,
        Some(&newline_flood),
        Some(&bundle.key),
        None,
        false,
    );
    assert!(!r_flood.ok);
    assert!(
        r_flood
            .errors
            .iter()
            .any(|e| e.contains("LEDGER_ERROR_LIMIT_EXCEEDED")),
        "got: {:?}",
        r_flood.errors
    );

    // 6. Directory paths (non-regular files) rejected cleanly across key, receipt, and ledger.
    let sub_dir = tmp.path().join("not_a_regular_file");
    fs::create_dir(&sub_dir).unwrap();
    assert!(load_signing_key_file(&sub_dir).is_err());

    let r_dir_key =
        verify_receipt_files_with_options(&bundle.receipt, Some(&bundle.ledger), Some(&sub_dir), None, false);
    assert!(!r_dir_key.ok);
    assert!(r_dir_key.errors.iter().any(|e| e.contains("KEY_INVALID")));

    let r_dir_receipt =
        verify_receipt_files_with_options(&sub_dir, Some(&bundle.ledger), Some(&bundle.key), None, false);
    assert!(!r_dir_receipt.ok);
    assert!(r_dir_receipt.errors.iter().any(|e| e.contains("RECEIPT_READ_ERROR")));

    let r_dir_ledger =
        verify_receipt_files_with_options(&bundle.receipt, Some(&sub_dir), Some(&bundle.key), None, false);
    assert!(!r_dir_ledger.ok);
    assert!(r_dir_ledger.errors.iter().any(|e| e.contains("LEDGER_READ_ERROR")));

    // 7. Missing files still report exact *_MISSING codes.
    let missing = tmp.path().join("does_not_exist");
    let r_miss_key =
        verify_receipt_files_with_options(&bundle.receipt, Some(&bundle.ledger), Some(&missing), None, false);
    assert!(r_miss_key.errors.iter().any(|e| e.contains("KEY_MISSING")));
    let r_miss_rec =
        verify_receipt_files_with_options(&missing, Some(&bundle.ledger), Some(&bundle.key), None, false);
    assert!(r_miss_rec.errors.iter().any(|e| e.contains("RECEIPT_MISSING")));
    let r_miss_led =
        verify_receipt_files_with_options(&bundle.receipt, Some(&missing), Some(&bundle.key), None, false);
    assert!(r_miss_led.errors.iter().any(|e| e.contains("LEDGER_MISSING")));
}

#[cfg(unix)]
#[test]
fn nonblocking_regular_file_checks_reject_unix_fifos_without_hanging_and_allow_valid_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let ledger = AuditLedger::new("sess-fifo-hardening", None).unwrap();
    ledger
        .append(AuditEventInput::new(
            "ALLOW",
            "http",
            "api.example.test",
            "ALLOW",
            "I2_ALLOW",
        ))
        .unwrap();
    let bundle = ledger
        .export_receipt_bundle(
            tmp.path().join("ok.json"),
            "strict",
            "TRUSTED",
            None,
            None,
            None,
        )
        .unwrap();

    let fifo_path = tmp.path().join("attacker.fifo");
    let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

    // Also test a symlink pointing to a FIFO (defeating naive path metadata checks).
    let symlink_to_fifo = tmp.path().join("link_to_fifo");
    std::os::unix::fs::symlink(&fifo_path, &symlink_to_fifo).unwrap();

    let t0 = Instant::now();
    for bad_path in [&fifo_path, &symlink_to_fifo] {
        assert!(
            load_signing_key_file(bad_path).is_err(),
            "load_signing_key_file must reject FIFO {}",
            bad_path.display()
        );

        let r_receipt = verify_receipt_files_with_options(
            bad_path,
            Some(&bundle.ledger),
            Some(&bundle.key),
            None,
            false,
        );
        assert!(!r_receipt.ok);
        assert!(
            r_receipt
                .errors
                .iter()
                .any(|e| e.contains("RECEIPT_READ_ERROR")),
            "got: {:?}",
            r_receipt.errors
        );

        let r_key = verify_receipt_files_with_options(
            &bundle.receipt,
            Some(&bundle.ledger),
            Some(bad_path),
            None,
            false,
        );
        assert!(!r_key.ok);
        assert!(
            r_key.errors.iter().any(|e| e.contains("KEY_INVALID")),
            "got: {:?}",
            r_key.errors
        );

        let r_ledger = verify_receipt_files_with_options(
            &bundle.receipt,
            Some(bad_path),
            Some(&bundle.key),
            None,
            false,
        );
        assert!(!r_ledger.ok);
        assert!(
            r_ledger
                .errors
                .iter()
                .any(|e| e.contains("LEDGER_READ_ERROR")),
            "got: {:?}",
            r_ledger.errors
        );
    }
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "O_NONBLOCK FIFO checks must fail immediately without blocking"
    );

    // Legitimate symlinks to regular receipt/ledger/key files must still verify cleanly.
    let link_receipt = tmp.path().join("symlink_receipt.json");
    let link_ledger = tmp.path().join("symlink_ledger.jsonl");
    let link_key = tmp.path().join("symlink_key.key");
    std::os::unix::fs::symlink(&bundle.receipt, &link_receipt).unwrap();
    std::os::unix::fs::symlink(&bundle.ledger, &link_ledger).unwrap();
    std::os::unix::fs::symlink(&bundle.key, &link_key).unwrap();

    let res_links = verify_receipt_files_with_options(
        &link_receipt,
        Some(&link_ledger),
        Some(&link_key),
        None,
        true,
    );
    assert!(
        res_links.ok,
        "symlinked regular files must verify cleanly: {:?}",
        res_links.errors
    );
    assert_eq!(res_links.verified_events, 1);
}

#[test]
fn veil_project_blocks_one_bit_key_existence_oracle_when_budget_exhausted() {
    let clock: Arc<dyn Fn() -> f64 + Send + Sync> = Arc::new(|| 100.0);
    let store = SealedStore::with_config("deadbeef12345678".to_string(), [9u8; 32], 1, 4, clock);

    // Case A: Data cell initialized with B_oracle = 1, then exhausted via veil_predicate.
    let mut opts = SealOptions::data(Label::secret("pii:record"), ScopePredicate::top());
    opts.structural_json = true;
    opts.oracle_budget_bits = Some(1);
    let cell = store
        .seal(
            br#"{"ssn":"123-45-6789","nested":{"role":"admin"}}"#.to_vec(),
            opts,
        )
        .unwrap();

    // While B_oracle == 1, projecting an existing key succeeds without leaking negative probe bits.
    let projected_ok = store
        .veil_project(&cell.handle, &["ssn"], DEFAULT_AGENT_ID)
        .unwrap();
    assert!(projected_ok.handle.starts_with("veil_dat_"));

    // Consume the 1 oracle bit on the lineage/content ledger.
    assert!(store
        .veil_predicate(&cell.handle, "contains", "123", DEFAULT_AGENT_ID)
        .unwrap());

    // Once B_oracle == 0, BOTH existing-key and missing-key queries MUST return the identical
    // OracleBudget error (zero 1-bit key-existence oracle!).
    let err_existing = store
        .veil_project(&cell.handle, &["ssn"], DEFAULT_AGENT_ID)
        .unwrap_err();
    let err_nested_existing = store
        .veil_project(&cell.handle, &["nested", "role"], DEFAULT_AGENT_ID)
        .unwrap_err();
    let err_missing = store
        .veil_project(&cell.handle, &["nonexistent_key"], DEFAULT_AGENT_ID)
        .unwrap_err();
    let err_empty_path = store
        .veil_project(&cell.handle, &[], DEFAULT_AGENT_ID)
        .unwrap_err();

    assert!(
        matches!(err_existing, StoreError::OracleBudget(_)),
        "expected OracleBudget on existing key, got {err_existing:?}"
    );
    assert_eq!(err_existing, err_missing);
    assert_eq!(err_existing, err_nested_existing);
    assert_eq!(err_existing, err_empty_path);

    // Delegated child & previously projected child sharing the exhausted lineage/content budget
    // MUST also fail identically on existing vs missing keys!
    let delegated = store
        .delegate(&cell.handle, DelegateOptions::new(DEFAULT_AGENT_ID, "sub-1"))
        .unwrap();
    let err_del_existing = store
        .veil_project(&delegated.handle, &["ssn"], "sub-1")
        .unwrap_err();
    let err_del_missing = store
        .veil_project(&delegated.handle, &["missing"], "sub-1")
        .unwrap_err();
    assert!(matches!(err_del_existing, StoreError::OracleBudget(_)));
    assert_eq!(err_del_existing, err_del_missing);

    // Case B: Explicitly sealed structural JSON Data cell with oracle_budget_bits = Some(0)
    // via VeilCapBroker JSON-RPC interface returns identical denial for existing and missing keys.
    let broker = VeilCapBroker::new(Policy::new(SecurityProfile::Strict), None).unwrap();
    let zero_handle = broker
        .register_data(
            br#"{"secret_field":"present"}"#,
            BTreeSet::from(["corp:zero".to_string()]),
            Integrity::Trusted,
            ScopePredicate::top(),
            0,
            DEFAULT_AGENT_ID,
            true,
        )
        .unwrap();

    let call_project = |key: &str| {
        let req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "veil_project",
                "arguments": { "handle": zero_handle, "path": [key] }
            }
        }))
        .unwrap();
        broker.handle_mcp_jsonrpc(&req, DEFAULT_AGENT_ID)
    };
    let deny_existing = call_project("secret_field").unwrap_err();
    let deny_missing = call_project("no_such_field").unwrap_err();
    assert_eq!(deny_existing.code, deny_missing.code);
    assert_eq!(deny_existing.message, deny_missing.message);
}

#[test]
fn veil_predicate_validates_op_before_consuming_budget_and_rejects_secret_cells() {
    let store = SealedStore::new().unwrap();

    // 1. CellKind::Secret must ALWAYS fail with OracleBudget, even if op is unsupported!
    let sec = store
        .register_secret("sk_live_SecretPredCheck99", "secret:stripe", ScopePredicate::top())
        .unwrap();
    assert!(matches!(
        store.veil_predicate(&sec.handle, "startswith", "sk_", DEFAULT_AGENT_ID),
        Err(StoreError::OracleBudget(_))
    ));
    assert!(matches!(
        store.veil_predicate(&sec.handle, "regex_match", "sk_", DEFAULT_AGENT_ID),
        Err(StoreError::OracleBudget(_))
    ));

    // 2. Unsupported ops on a 1-bit Data cell must return Combinator error WITHOUT burning B_oracle.
    let mut opts = SealOptions::data(Label::secret("pii:phone"), ScopePredicate::top());
    opts.oracle_budget_bits = Some(1);
    let data = store.seal(b"555-0199".to_vec(), opts).unwrap();

    for bad_op in ["regex_match", "matches", "", "STARTSWITH", "unknown_op"] {
        let err = store
            .veil_predicate(&data.handle, bad_op, "555", DEFAULT_AGENT_ID)
            .unwrap_err();
        assert!(
            matches!(err, StoreError::Combinator(_)),
            "expected Combinator error for unsupported op {bad_op:?}, got {err:?}"
        );
    }

    // The 1-bit oracle budget must still be intact for a valid predicate call!
    assert!(store
        .veil_predicate(&data.handle, "startswith", "555", DEFAULT_AGENT_ID)
        .unwrap());

    // Now the 1-bit budget is exhausted, so a second valid predicate fails with OracleBudget.
    assert!(matches!(
        store.veil_predicate(&data.handle, "is_non_empty", "", DEFAULT_AGENT_ID),
        Err(StoreError::OracleBudget(_))
    ));
}
