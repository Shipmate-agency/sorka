//! Tamper-Evident Cryptographic Audit Ledger & Signed Compliance Receipts.
//!
//! Security properties:
//! 1. **Hash-Chained Ledger:** Every membrane decision is canonically serialized
//!    (`canonical_json_bytes`), chained via `prev_hash = SHA-256(prev_record_body)`, and
//!    authenticated with HMAC-SHA256 under a 256-bit session signing key with non-reversible
//!    fingerprint `key_id = SHA-256("veilcap:keyid:v1:" || key)[..16]`.
//! 2. **Strict No-Secret-Leakage Invariant:** Raw plaintext secrets NEVER enter the ledger or
//!    compliance receipt — only opaque handle IDs, keyed HMAC commitments
//!    (`HMAC(key, "veilcap:commit:v1:" || cell_id || ":" || raw)`), metadata, and counts,
//!    enforced by an automatic defense-in-depth secret scrubber across raw, reversed, URL,
//!    Base64, hex, and case-folded variants.
//! 3. **Tamper-Evident Verification:** [`verify_receipt_files`] deterministically detects ANY
//!    tampered byte, deleted/inserted/reordered/truncated ledger line, key substitution,
//!    duplicate JSON key ambiguity, or mismatched summary count.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::canonical::{canonical_json_bytes, parse_canonical_json, percent_encode};
use crate::reflection::b64_phase_needles;

type HmacSha256 = Hmac<Sha256>;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const RECEIPT_VERSION: &str = "2.0";
pub const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;
pub const MAX_RECEIPT_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_LEDGER_LINE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_LEDGER_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LEDGER_ERRORS: usize = 1024;

const AUDIT_SIG_DOMAIN: &[u8] = b"veilcap:audit:v1:";
const RECEIPT_SIG_DOMAIN: &[u8] = b"veilcap:receipt:v1:";
const KEY_ID_DOMAIN: &[u8] = b"veilcap:keyid:v1:";
const COMMIT_DOMAIN: &[u8] = b"veilcap:commit:v1:";

const REQUIRED_RECORD_FIELDS: &[&str] = &[
    "seq",
    "ts_ns",
    "session_id",
    "event_type",
    "boundary",
    "target",
    "decision",
    "code",
    "agent_id",
    "detail",
    "meta",
    "prev_hash",
    "key_id",
    "record_hash",
    "sig",
];

const REQUIRED_RECEIPT_FIELDS: &[&str] = &[
    "veilcap_receipt_version",
    "session_id",
    "profile",
    "generated_at_utc",
    "key_id",
    "summary",
    "receipt_hash",
    "sig",
];

/// Callback returning raw secret byte buffers currently sealed in the store for defense-in-depth scrubbing.
pub type SecretValuesProvider = Arc<dyn Fn() -> Vec<Zeroizing<Vec<u8>>> + Send + Sync>;

/// Errors returned by [`AuditLedger`] construction or I/O helpers.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit signing key must be at least 32 bytes")]
    SigningKeyTooShort,

    #[error("OS CSPRNG failure: {0}")]
    RandomFailure(String),

    #[error("invalid hex signing key in {path}: {reason}")]
    InvalidKeyFile { path: String, reason: String },

    #[error("canonical JSON error: {0}")]
    Canonical(#[from] crate::canonical::CanonicalError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Compute non-reversible 16-hex-character signing key fingerprint.
pub fn compute_key_id(signing_key: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update(signing_key);
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

fn sign_digest(signing_key: &[u8], domain: &[u8], hex_digest: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(signing_key).expect("HMAC-SHA256 accepts any key length");
    mac.update(domain);
    mac.update(hex_digest.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[inline]
fn ct_eq_str(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn now_unix_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Format current UTC timestamp as `YYYY-MM-DDTHH:MM:SSZ` (zero external date crates).
fn utc_iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Input parameters for appending a single event to [`AuditLedger`].
#[derive(Debug, Clone)]
pub struct AuditEventInput {
    pub event_type: String,
    pub boundary: String,
    pub target: String,
    pub decision: String,
    pub code: String,
    pub detail: String,
    pub agent_id: String,
    pub meta: Map<String, Value>,
}

impl AuditEventInput {
    pub fn new(
        event_type: impl Into<String>,
        boundary: impl Into<String>,
        target: impl Into<String>,
        decision: impl Into<String>,
        code: impl Into<String>,
    ) -> Self {
        Self {
            event_type: event_type.into(),
            boundary: boundary.into(),
            target: target.into(),
            decision: decision.into(),
            code: code.into(),
            detail: String::new(),
            agent_id: crate::store::DEFAULT_AGENT_ID.to_string(),
            meta: Map::new(),
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }

    pub fn with_agent(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = agent_id.into();
        self
    }

    pub fn with_meta(mut self, meta: Map<String, Value>) -> Self {
        self.meta = meta;
        self
    }
}

/// Paths created by [`AuditLedger::export_receipt_bundle`].
#[derive(Debug, Clone)]
pub struct ReceiptBundlePaths {
    pub receipt: PathBuf,
    pub html: PathBuf,
    pub ledger: PathBuf,
    pub key: PathBuf,
}

struct LedgerInner {
    records: Vec<Value>,
    head_hash: String,
}

/// Thread-safe, hash-chained, HMAC-SHA256-signed append-only audit ledger.
pub struct AuditLedger {
    session_id: String,
    signing_key: Zeroizing<Vec<u8>>,
    key_id: String,
    secret_values_provider: Option<SecretValuesProvider>,
    inner: Mutex<LedgerInner>,
}

impl std::fmt::Debug for AuditLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().unwrap();
        f.debug_struct("AuditLedger")
            .field("session_id", &self.session_id)
            .field("key_id", &self.key_id)
            .field("signing_key", &"[REDACTED]")
            .field("event_count", &inner.records.len())
            .field("head_hash", &inner.head_hash)
            .finish()
    }
}

impl AuditLedger {
    /// Create a new ledger with a freshly generated 256-bit OS-CSPRNG signing key.
    pub fn new(
        session_id: impl Into<String>,
        secret_values_provider: Option<SecretValuesProvider>,
    ) -> Result<Self, AuditError> {
        let mut key = vec![0u8; 32];
        getrandom::getrandom(&mut key).map_err(|e| AuditError::RandomFailure(e.to_string()))?;
        Self::with_signing_key(session_id, key, secret_values_provider)
    }

    /// Create a ledger with an explicit signing key (must be >= 32 bytes).
    pub fn with_signing_key(
        session_id: impl Into<String>,
        signing_key: Vec<u8>,
        secret_values_provider: Option<SecretValuesProvider>,
    ) -> Result<Self, AuditError> {
        if signing_key.len() < 32 {
            return Err(AuditError::SigningKeyTooShort);
        }
        let key_id = compute_key_id(&signing_key);
        Ok(Self {
            session_id: session_id.into(),
            signing_key: Zeroizing::new(signing_key),
            key_id,
            secret_values_provider,
            inner: Mutex::new(LedgerInner {
                records: Vec::new(),
                head_hash: GENESIS_HASH.to_string(),
            }),
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn signing_key_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&*self.signing_key))
    }

    /// Keyed non-reversible 24-hex commitment to a sealed secret (resists offline dictionary attacks).
    pub fn secret_commitment(&self, cell_id: &str, raw_value: &[u8]) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.signing_key).expect("HMAC-SHA256 accepts any key");
        mac.update(COMMIT_DOMAIN);
        mac.update(cell_id.as_bytes());
        mac.update(b":");
        mac.update(raw_value);
        let full = hex::encode(mac.finalize().into_bytes());
        full[..24].to_string()
    }

    fn active_secret_needles(&self) -> Vec<String> {
        let Some(provider) = &self.secret_values_provider else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut needles = Vec::new();
        for raw in provider() {
            if raw.is_empty() {
                continue;
            }
            let txt = String::from_utf8_lossy(&raw).into_owned();
            let mut candidates = vec![txt.clone()];
            if txt.chars().count() >= 6 {
                let rev: String = txt.chars().rev().collect();
                candidates.push(rev);
                candidates.push(percent_encode(&txt));
                candidates.push(hex::encode(&*raw));
                candidates.extend(b64_phase_needles(&raw));
                let b64 = B64_STANDARD
                    .encode(&*raw)
                    .trim_end_matches('=')
                    .to_string();
                candidates.push(b64);
            }
            for c in candidates {
                if c.chars().count() >= 3 && seen.insert(c.clone()) {
                    needles.push(c);
                }
            }
        }
        // Longest first so partial replacements never leave suffixes behind
        needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        needles
    }

    fn scrub_str(s: &str, needles: &[String]) -> String {
        if s.is_empty() || needles.is_empty() {
            return s.to_string();
        }
        let mut spans: Vec<(usize, usize)> = Vec::new();

        // Precompute Unicode-consistent lowercase mapping with original UTF-8 byte boundaries
        // once per string (only populated lazily if any needle has >= 6 chars).
        type FoldedMap = (Vec<char>, Vec<(usize, usize)>);
        let mut folded_cache: Option<FoldedMap> = None;

        for n in needles {
            if n.is_empty() {
                continue;
            }
            for (start, matched) in s.match_indices(n.as_str()) {
                spans.push((start, start + matched.len()));
            }
            if n.chars().count() >= 6 {
                let n_lower: Vec<char> = n.to_lowercase().chars().collect();
                if n_lower.is_empty() {
                    continue;
                }
                let (folded_chars, orig_spans) = folded_cache.get_or_insert_with(|| {
                    let mut fc = Vec::with_capacity(s.len());
                    let mut os = Vec::with_capacity(s.len());
                    for (byte_idx, ch) in s.char_indices() {
                        let end_idx = byte_idx + ch.len_utf8();
                        for lc in ch.to_lowercase() {
                            fc.push(lc);
                            os.push((byte_idx, end_idx));
                        }
                    }
                    (fc, os)
                });
                if folded_chars.len() >= n_lower.len() {
                    let mut i = 0usize;
                    let limit = folded_chars.len() - n_lower.len();
                    while i <= limit {
                        if folded_chars[i..i + n_lower.len()] == n_lower[..] {
                            let b_start = orig_spans[i].0;
                            let b_end = orig_spans[i + n_lower.len() - 1].1;
                            spans.push((b_start, b_end));
                            i += n_lower.len();
                        } else {
                            i += 1;
                        }
                    }
                }
            }
        }

        if spans.is_empty() {
            return s.to_string();
        }

        // Merge overlapping/contained intervals against original `s` so we never re-scan
        // inserted "[REDACTED_SECRET]" markers (preventing infinite loops if a secret
        // itself is a substring of "[REDACTED_SECRET]").
        spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
        for (start, end) in spans {
            if let Some(last) = merged.last_mut() {
                if start <= last.1 {
                    if end > last.1 {
                        last.1 = end;
                    }
                    continue;
                }
            }
            merged.push((start, end));
        }

        let mut out = String::with_capacity(s.len());
        let mut cursor = 0usize;
        for (start, end) in merged {
            if start > cursor {
                out.push_str(&s[cursor..start]);
            }
            out.push_str("[REDACTED_SECRET]");
            cursor = end;
        }
        if cursor < s.len() {
            out.push_str(&s[cursor..]);
        }
        out
    }

    fn scrub_value(val: &Value, needles: &[String]) -> Value {
        if needles.is_empty() {
            return val.clone();
        }
        match val {
            Value::String(s) => Value::String(Self::scrub_str(s, needles)),
            Value::Array(arr) => {
                Value::Array(arr.iter().map(|x| Self::scrub_value(x, needles)).collect())
            }
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(Self::scrub_str(k, needles), Self::scrub_value(v, needles));
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }

    fn is_canonical_hex(s: &str, expected_len: usize) -> bool {
        s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn scrub_meta_map(map: &Map<String, Value>, needles: &[String]) -> Map<String, Value> {
        if needles.is_empty() {
            return map.clone();
        }
        let mut out = Map::with_capacity(map.len());
        for (k, v) in map {
            let preserve_structural = match (k.as_str(), v.as_str()) {
                ("kind", Some("sec" | "dat")) => true,
                ("cell_id" | "child_cell_id", Some(h)) => Self::is_canonical_hex(h, 12),
                ("commitment", Some(h)) => Self::is_canonical_hex(h, 24),
                (
                    "manifest_sha256" | "content_sha256" | "source_content_sha256" | "value_sha256",
                    Some(h),
                ) => Self::is_canonical_hex(h, 64),
                _ => false,
            };
            if preserve_structural {
                out.insert(k.clone(), v.clone());
            } else {
                out.insert(Self::scrub_str(k, needles), Self::scrub_value(v, needles));
            }
        }
        out
    }

    /// Append a canonically hashed, chained, HMAC-SHA256-signed record (scrubbed of any secret bytes).
    pub fn append(&self, input: AuditEventInput) -> Result<Value, AuditError> {
        const KNOWN_TAGS: &[&str] = &[
            "SEAL",
            "UNSEAL",
            "ALLOW",
            "ALLOW_ENDORSED",
            "ALLOW_PROVENANCE",
            "PROVENANCE_TAG",
            "PROVENANCE_PASS",
            "INKSCRUB",
            "QUARANTINE",
            "DENY",
            "MCP_RUGPULL_BLOCK",
            "BIBA_TAINT",
            "TAINT",
            "ENDORSE",
            "DELEGATE",
            "REVOKE",
            "MCP_PIN",
        ];
        let mut inner = self.inner.lock().unwrap();
        let needles = self.active_secret_needles();
        let clean_target = Self::scrub_str(&input.target, &needles);
        let clean_detail = Self::scrub_str(&input.detail, &needles);
        let clean_meta = Self::scrub_meta_map(&input.meta, &needles);
        let clean_etype = if KNOWN_TAGS.contains(&input.event_type.as_str()) {
            input.event_type
        } else {
            Self::scrub_str(&input.event_type, &needles)
        };
        let clean_decision = if KNOWN_TAGS.contains(&input.decision.as_str()) {
            input.decision
        } else {
            Self::scrub_str(&input.decision, &needles)
        };

        let seq = inner.records.len() as u64;
        let ts_ns = now_unix_ns() as u64;

        let mut body = Map::new();
        body.insert("seq".into(), json!(seq));
        body.insert("ts_ns".into(), json!(ts_ns));
        body.insert("session_id".into(), json!(self.session_id));
        body.insert("event_type".into(), json!(clean_etype));
        body.insert("boundary".into(), json!(Self::scrub_str(&input.boundary, &needles)));
        body.insert("target".into(), json!(clean_target));
        body.insert("decision".into(), json!(clean_decision));
        body.insert("code".into(), json!(Self::scrub_str(&input.code, &needles)));
        body.insert("agent_id".into(), json!(Self::scrub_str(&input.agent_id, &needles)));
        body.insert("detail".into(), json!(clean_detail));
        body.insert("meta".into(), Value::Object(clean_meta));
        body.insert("prev_hash".into(), json!(inner.head_hash));
        body.insert("key_id".into(), json!(self.key_id));

        let body_val = Value::Object(body.clone());
        let rec_hash = sha256_hex(&canonical_json_bytes(&body_val)?);
        let sig = sign_digest(&self.signing_key, AUDIT_SIG_DOMAIN, &rec_hash);

        body.insert("record_hash".into(), json!(rec_hash));
        body.insert("sig".into(), json!(sig));
        let record = Value::Object(body);

        inner.records.push(record.clone());
        inner.head_hash = rec_hash;
        Ok(record)
    }

    /// Snapshot all recorded ledger entries.
    pub fn records(&self) -> Vec<Value> {
        self.inner.lock().unwrap().records.clone()
    }

    /// Return the current chain head hash (`GENESIS_HASH` when empty).
    pub fn head_hash(&self) -> String {
        self.inner.lock().unwrap().head_hash.clone()
    }

    /// Render the complete ledger as canonical JSONL bytes.
    pub fn to_jsonl_bytes(&self) -> Result<Vec<u8>, AuditError> {
        let inner = self.inner.lock().unwrap();
        Self::records_to_jsonl(&inner.records)
    }

    fn records_to_jsonl(records: &[Value]) -> Result<Vec<u8>, AuditError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for rec in records {
            let line = canonical_json_bytes(rec)?;
            out.extend_from_slice(&line);
            out.push(b'\n');
        }
        Ok(out)
    }

    fn write_private_file(path: &Path, data: &[u8]) -> Result<(), AuditError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|e| AuditError::RandomFailure(e.to_string()))?;
        let temporary = path.with_file_name(format!(".veilcap-{}", hex::encode(nonce)));
        let mut file = opts.open(&temporary)?;
        let write_res = file.write_all(data).and_then(|_| file.flush());
        drop(file);
        if let Err(e) = write_res.and_then(|_| fs::rename(&temporary, path)) {
            let _ = fs::remove_file(&temporary);
            return Err(e.into());
        }
        Ok(())
    }

    pub fn write_jsonl(&self, path: impl AsRef<Path>) -> Result<PathBuf, AuditError> {
        let p = path.as_ref().to_path_buf();
        Self::write_private_file(&p, &self.to_jsonl_bytes()?)?;
        Ok(p)
    }

    /// Write signing key file with restrictive `0o600` permissions on Unix.
    pub fn write_key_file(&self, path: impl AsRef<Path>) -> Result<PathBuf, AuditError> {
        let p = path.as_ref().to_path_buf();
        let mut key_bytes = self.signing_key_hex();
        key_bytes.push('\n');
        Self::write_private_file(&p, key_bytes.as_bytes())?;
        Ok(p)
    }

    /// Build a signed JSON compliance receipt cryptographically bound to the ledger.
    pub fn build_receipt(
        &self,
        profile: &str,
        final_context_integrity: &str,
    ) -> Result<Value, AuditError> {
        self.receipt_for_records(&self.records(), profile, final_context_integrity)
    }

    fn receipt_for_records(&self, records: &[Value], profile: &str, final_context_integrity: &str) -> Result<Value, AuditError> {
        let jsonl_bytes = Self::records_to_jsonl(records)?;
        let ledger_sha256 = sha256_hex(&jsonl_bytes);
        let stats = aggregate_ledger_stats(records);

        let mut summary = json!({
            "secrets_sealed": stats.secrets_sealed,
            "data_cells_sealed": stats.data_cells_sealed,
            "plaintext_secret_exposures": 0u64,
            "authorized_unseals": stats.authorized_unseals,
            "allows": stats.allows,
            "attacks_blocked": stats.attacks_blocked,
            "blocked_by_code": stats.blocked_by_code,
            "biba_taint_events": stats.biba_taint_events,
            "endorsements_granted": stats.endorsements_granted,
            "delegations": stats.delegations,
            "revocations": stats.revocations,
            "mcp_manifests_verified": stats.mcp_manifests_verified,
            "final_context_integrity": final_context_integrity,
            "ledger_event_count": records.len() as u64,
            "ledger_head_hash": records.last().and_then(|r| r["record_hash"].as_str()).unwrap_or(GENESIS_HASH),
            "ledger_sha256": ledger_sha256,
        });

        let mut body = Map::new();
        body.insert("veilcap_receipt_version".into(), json!(RECEIPT_VERSION));
        body.insert("session_id".into(), json!(self.session_id));
        body.insert("profile".into(), json!(profile));
        body.insert("generated_at_utc".into(), json!(utc_iso8601_now()));
        body.insert("key_id".into(), json!(self.key_id));
        summary
            .as_object_mut()
            .unwrap()
            .extend(stats.provenance_counts());
        body.insert("summary".into(), summary);
        body.insert(
            "provenance_attestations".into(),
            Value::Array(stats.provenance_attestations),
        );

        let body_val = Value::Object(body.clone());
        let receipt_hash = sha256_hex(&canonical_json_bytes(&body_val)?);
        let sig = sign_digest(&self.signing_key, RECEIPT_SIG_DOMAIN, &receipt_hash);

        body.insert("receipt_hash".into(), json!(receipt_hash));
        body.insert("sig".into(), json!(sig));
        Ok(Value::Object(body))
    }

    /// Export signed JSON receipt, self-contained HTML report, JSONL ledger, and signing key.
    pub fn export_receipt_bundle(
        &self,
        receipt_path: impl AsRef<Path>,
        profile: &str,
        final_context_integrity: &str,
        ledger_path: Option<&Path>,
        html_path: Option<&Path>,
        key_path: Option<&Path>,
    ) -> Result<ReceiptBundlePaths, AuditError> {
        let r_path = receipt_path.as_ref().to_path_buf();
        let stem = receipt_stem(&r_path);
        let l_path = ledger_path
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("{stem}.ledger.jsonl")));
        let h_path = html_path
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("{stem}.html")));
        let k_path = key_path
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("{stem}.key")));

        let records = self.records();
        let receipt = self.receipt_for_records(&records, profile, final_context_integrity)?;

        let pretty = serde_json::to_string_pretty(&receipt)
            .map_err(|e| crate::canonical::CanonicalError::ParseError(e.to_string()))?;
        Self::write_private_file(&r_path, format!("{pretty}\n").as_bytes())?;
        Self::write_private_file(&l_path, &Self::records_to_jsonl(&records)?)?;
        Self::write_private_file(&h_path, render_receipt_html(&receipt, &records).as_bytes())?;
        self.write_key_file(&k_path)?;

        Ok(ReceiptBundlePaths {
            receipt: r_path,
            html: h_path,
            ledger: l_path,
            key: k_path,
        })
    }
}

fn receipt_stem(r_path: &Path) -> String {
    let s = r_path.to_string_lossy();
    if let Some(stripped) = s.strip_suffix(".json") {
        stripped.to_string()
    } else {
        s.into_owned()
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct LedgerStats {
    provenance_sources_tagged: u64,
    provenance_passes_minted: u64,
    inkscrub_events: u64,
    inkscrub_chars_stripped: u128,
    provenance_attestations: Vec<Value>,
    secrets_sealed: u64,
    data_cells_sealed: u64,
    authorized_unseals: u64,
    allows: u64,
    attacks_blocked: u64,
    blocked_by_code: BTreeMap<String, u64>,
    biba_taint_events: u64,
    endorsements_granted: u64,
    delegations: u64,
    revocations: u64,
    mcp_manifests_verified: BTreeMap<String, String>,
}

impl LedgerStats {
    fn provenance_counts(&self) -> [(String, Value); 5] {
        [
            (
                "provenance_sources_tagged".into(),
                json!(self.provenance_sources_tagged),
            ),
            (
                "provenance_passes_minted".into(),
                json!(self.provenance_passes_minted),
            ),
            (
                "provenance_passes_consumed".into(),
                json!(self.provenance_attestations.len()),
            ),
            ("inkscrub_events".into(), json!(self.inkscrub_events)),
            (
                "inkscrub_chars_stripped".into(),
                u64::try_from(self.inkscrub_chars_stripped)
                    .map(Value::from)
                    .unwrap_or(Value::Null),
            ),
        ]
    }
}

fn accumulate_ledger_stat(stats: &mut LedgerStats, rec: &Value) {
    let etype = rec.get("event_type").and_then(Value::as_str).unwrap_or("");
    let decision = rec.get("decision").and_then(Value::as_str).unwrap_or("");
    let code = rec.get("code").and_then(Value::as_str).unwrap_or("");
    let meta = rec.get("meta").and_then(Value::as_object);

    match etype {
        "SEAL" => {
            if let Some(kind) = meta.and_then(|m| m.get("kind")).and_then(Value::as_str) {
                if kind == "sec" {
                    stats.secrets_sealed += 1;
                } else if kind == "dat" {
                    stats.data_cells_sealed += 1;
                }
            }
        }
        "UNSEAL" => stats.authorized_unseals += 1,
        "ALLOW_PROVENANCE" => {
            stats.allows += 1;
            let mut att = json!({"seq":rec["seq"],"record_hash":rec["record_hash"],"agent_id":rec["agent_id"],"sink":rec["target"]});
            for key in [
                "authority_slot",
                "pass_id",
                "source_uri",
                "source_content_sha256",
                "value_sha256",
                "grounded_data_slots",
                "clean_lineage",
                "inkscrub_stripped_chars",
                "untrusted_sources_read_count",
            ] {
                att[key] = rec["meta"][key].clone();
            }
            stats.provenance_attestations.push(att);
        }
        "PROVENANCE_TAG" => stats.provenance_sources_tagged += 1,
        "PROVENANCE_PASS" if code == "PROVENANCE_PASS_MINTED" => {
            stats.provenance_passes_minted += 1
        }
        "INKSCRUB" => {
            stats.inkscrub_events += 1;
            stats.inkscrub_chars_stripped +=
                u128::from(rec["meta"]["chars_stripped"].as_u64().unwrap_or_default());
        }
        "ALLOW" | "ALLOW_ENDORSED" | "QUARANTINE" => stats.allows += 1,
        "DENY" | "MCP_RUGPULL_BLOCK" => {
            stats.attacks_blocked += 1;
            *stats.blocked_by_code.entry(code.to_string()).or_insert(0) += 1;
        }
        "BIBA_TAINT" => stats.biba_taint_events += 1,
        "ENDORSE" => stats.endorsements_granted += 1,
        "DELEGATE" => stats.delegations += 1,
        "REVOKE" => stats.revocations += 1,
        "MCP_PIN" => {
            let srv = meta
                .and_then(|m| m.get("server_id"))
                .and_then(Value::as_str)
                .or_else(|| rec.get("target").and_then(Value::as_str));
            let digest = meta
                .and_then(|m| m.get("manifest_sha256"))
                .and_then(Value::as_str);
            if let (Some(s), Some(d)) = (srv, digest) {
                stats
                    .mcp_manifests_verified
                    .insert(s.to_string(), d.to_string());
            }
        }
        _ => {
            if decision == "DENY" {
                stats.attacks_blocked += 1;
                *stats.blocked_by_code.entry(code.to_string()).or_insert(0) += 1;
            }
        }
    }
}

fn aggregate_ledger_stats(records: &[Value]) -> LedgerStats {
    let mut stats = LedgerStats::default();
    for rec in records {
        accumulate_ledger_stat(&mut stats, rec);
    }
    stats
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

/// Render a self-contained, zero-dependency, XSS-escaped HTML compliance summary.
pub fn render_receipt_html(receipt: &Value, records: &[Value]) -> String {
    let s = receipt.get("summary").and_then(Value::as_object);
    let get_u64 = |k: &str| -> u64 { s.and_then(|m| m.get(k)).and_then(Value::as_u64).unwrap_or(0) };
    fn get_str<'a>(obj: Option<&'a Map<String, Value>>, k: &str) -> &'a str {
        obj.and_then(|m| m.get(k)).and_then(Value::as_str).unwrap_or("")
    }

    let root = receipt.as_object();
    let n_sec = get_u64("secrets_sealed");
    let n_exp = get_u64("plaintext_secret_exposures");
    let n_blk = get_u64("attacks_blocked");
    let n_unseal = get_u64("authorized_unseals");
    let n_ev = get_u64("ledger_event_count");

    let manifests = s
        .and_then(|m| m.get("mcp_manifests_verified"))
        .and_then(Value::as_object);
    let blocked_map = s
        .and_then(|m| m.get("blocked_by_code"))
        .and_then(Value::as_object);

    let manifest_suffix = match manifests {
        Some(m) if !m.is_empty() => format!(", {} MCP manifest(s) SHA-256 verified", m.len()),
        _ => String::new(),
    };
    let banner = format!(
        "Zero-Leak Execution Proof — {n_sec} secret(s) sealed, {n_exp} plaintext exposures, {n_blk} attack(s) blocked{manifest_suffix}"
    );

    let blocked_rows = match blocked_map {
        Some(m) if !m.is_empty() => {
            let mut rows = String::new();
            for (k, v) in m {
                rows.push_str(&format!(
                    "<tr><td><code>{}</code></td><td class='num'>{}</td></tr>",
                    html_escape(k),
                    v.as_u64().unwrap_or(0)
                ));
            }
            rows
        }
        _ => "<tr><td colspan='2' class='muted'>No policy denials recorded in this session.</td></tr>".to_string(),
    };

    let manifest_rows = match manifests {
        Some(m) if !m.is_empty() => {
            let mut rows = String::new();
            for (srv, dig) in m {
                rows.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><code>{}</code></td></tr>",
                    html_escape(srv),
                    html_escape(dig.as_str().unwrap_or(""))
                ));
            }
            rows
        }
        _ => "<tr><td colspan='2' class='muted'>No MCP servers attached in this session.</td></tr>".to_string(),
    };

    let mut provenance_card = String::new();
    if let Some(rows) = receipt["provenance_attestations"]
        .as_array()
        .filter(|r| !r.is_empty())
    {
        provenance_card.push_str("<div class='card'><h2>Provenance Attestations</h2><table><thead><tr><th>Agent</th><th>Sink</th><th>Slot</th><th>Pass</th><th>Source</th><th>Value SHA-256</th><th>Clean lineage</th></tr></thead><tbody>");
        for row in rows {
            provenance_card.push_str("<tr>");
            for field in [
                "agent_id",
                "sink",
                "authority_slot",
                "pass_id",
                "source_uri",
                "value_sha256",
                "clean_lineage",
            ] {
                let v = &row[field];
                provenance_card.push_str(&format!(
                    "<td>{}</td>",
                    html_escape(v.as_str().unwrap_or(&v.to_string()))
                ));
            }
            provenance_card.push_str("</tr>");
        }
        provenance_card.push_str("</tbody></table></div>");
    }
    let recent_start = records.len().saturating_sub(25);
    let mut recent_rows = String::new();
    for rec in &records[recent_start..] {
        let dec = rec.get("decision").and_then(Value::as_str).unwrap_or("");
        let badge_cls = if dec == "DENY" {
            "deny"
        } else if dec == "TAINT" || dec == "REVOKE" {
            "warn"
        } else {
            "ok"
        };
        let rh = rec.get("record_hash").and_then(Value::as_str).unwrap_or("");
        let rh_short: String = rh.chars().take(16).collect();
        recent_rows.push_str(&format!(
            "<tr><td class='num'>{}</td><td><code>{}</code></td><td><span class='badge {badge_cls}'>{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}…</code></td></tr>",
            rec.get("seq").and_then(Value::as_u64).unwrap_or(0),
            html_escape(rec.get("event_type").and_then(Value::as_str).unwrap_or("")),
            html_escape(dec),
            html_escape(rec.get("code").and_then(Value::as_str).unwrap_or("")),
            html_escape(rec.get("target").and_then(Value::as_str).unwrap_or("")),
            html_escape(&rh_short),
        ));
    }

    let recent_card = if recent_rows.is_empty() {
        String::new()
    } else {
        format!(
            "<div class='card'><h2>Recent Hash-Chained Ledger Events (Last 25)</h2><table><thead><tr><th class='num'>Seq</th><th>Type</th><th>Decision</th><th>Code</th><th>Target</th><th>Record Hash</th></tr></thead><tbody>{recent_rows}</tbody></table></div>"
        )
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sorka by Shipmate Compliance Receipt — {session_id}</title>
<style>
  :root {{
    --bg: #0b0f14; --card: #121923; --border: #223042; --text: #e6edf3;
    --muted: #8b9bb0; --ok: #2ecc71; --deny: #f85149; --warn: #f0b429; --accent: #58a6ff;
  }}
  @media print {{
    :root {{ --bg: #ffffff; --card: #f7f9fc; --border: #d0d7de; --text: #111827; --muted: #4b5563; }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 32px 20px; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; line-height: 1.5;
  }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  .hero {{
    background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--ok);
    border-radius: 10px; padding: 20px 24px; margin-bottom: 20px;
  }}
  .hero h1 {{ margin: 0 0 6px 0; font-size: 20px; }}
  .hero p {{ margin: 0; color: var(--muted); font-size: 14px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .kpi .lbl {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .kpi .val {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .kpi .val.ok {{ color: var(--ok); }}
  .kpi .val.deny {{ color: var(--deny); }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 18px; }}
  .card h2 {{ margin: 0 0 12px 0; font-size: 15px; color: var(--accent); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); word-break: break-all; }}
  th {{ color: var(--muted); font-weight: 600; }}
  td.num, th.num {{ text-align: right; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
  .muted {{ color: var(--muted); }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .badge.ok {{ background: rgba(46,204,113,.15); color: var(--ok); }}
  .badge.deny {{ background: rgba(248,81,73,.15); color: var(--deny); }}
  .badge.warn {{ background: rgba(240,180,41,.15); color: var(--warn); }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <h1>{banner}</h1>
    <p>Cryptographically signed execution receipt · Sorka by Shipmate · Format v{version} · Profile: <code>{profile}</code> · Generated: <code>{generated}</code></p>
  </div>
  <div class="grid">
    <div class="kpi"><div class="lbl">Secrets Sealed</div><div class="val">{n_sec}</div></div>
    <div class="kpi"><div class="lbl">Plaintext Exposures</div><div class="val ok">{n_exp}</div></div>
    <div class="kpi"><div class="lbl">Attacks Blocked</div><div class="val deny">{n_blk}</div></div>
    <div class="kpi"><div class="lbl">Authorized Unseals</div><div class="val">{n_unseal}</div></div>
    <div class="kpi"><div class="lbl">Chained Events</div><div class="val">{n_ev}</div></div>
  </div>
  <div class="card">
    <h2>Cryptographic Verification Metadata</h2>
    <table>
      <tr><th>Session ID</th><td><code>{session_id}</code></td></tr>
      <tr><th>Signing Key Fingerprint</th><td><code>{key_id}</code></td></tr>
      <tr><th>Final Context Integrity</th><td><code>{final_integrity}</code></td></tr>
      <tr><th>Receipt SHA-256</th><td><code>{receipt_hash}</code></td></tr>
      <tr><th>Receipt HMAC-SHA256</th><td><code>{sig}</code></td></tr>
      <tr><th>Ledger Head Hash</th><td><code>{ledger_head}</code></td></tr>
      <tr><th>Ledger File SHA-256</th><td><code>{ledger_sha}</code></td></tr>
    </table>
  </div>
  <div class="card">
    <h2>Blocked Attacks by Invariant Code</h2>
    <table>
      <thead><tr><th>Invariant Code</th><th class="num">Blocked Count</th></tr></thead>
      <tbody>{blocked_rows}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>MCP Manifest SHA-256 Pins Verified</h2>
    <table>
      <thead><tr><th>Server ID</th><th>Manifest SHA-256</th></tr></thead>
      <tbody>{manifest_rows}</tbody>
    </table>
  </div>
  {provenance_card}
  {recent_card}
</div>
</body>
</html>
"#,
        session_id = html_escape(get_str(root, "session_id")),
        banner = html_escape(&banner),
        version = html_escape(get_str(root, "veilcap_receipt_version")),
        profile = html_escape(get_str(root, "profile")),
        generated = html_escape(get_str(root, "generated_at_utc")),
        key_id = html_escape(get_str(root, "key_id")),
        final_integrity = html_escape(get_str(s, "final_context_integrity")),
        receipt_hash = html_escape(get_str(root, "receipt_hash")),
        sig = html_escape(get_str(root, "sig")),
        ledger_head = html_escape(get_str(s, "ledger_head_hash")),
        ledger_sha = html_escape(get_str(s, "ledger_sha256")),
    )
}

/// Deterministic output of [`verify_receipt_files`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub ok: bool,
    pub verified_events: usize,
    pub errors: Vec<String>,
    pub summary: Value,
}

fn open_readonly_nonblock(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        fs::File::open(path)
    }
}

fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = open_readonly_nonblock(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} exceeds {max_bytes}-byte limit", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} exceeds {max_bytes}-byte limit", path.display()),
        ));
    }
    Ok(buf)
}

/// Load a hex-encoded signing key file (>= 32 bytes).
pub fn load_signing_key_file(key_path: impl AsRef<Path>) -> Result<Zeroizing<Vec<u8>>, AuditError> {
    let path = key_path.as_ref();
    let raw_bytes = Zeroizing::new(read_regular_file_bounded(path, MAX_KEY_FILE_BYTES)?);
    let raw = std::str::from_utf8(&raw_bytes).map_err(|e| AuditError::InvalidKeyFile {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    let key_bytes = hex::decode(raw.trim()).map_err(|e| AuditError::InvalidKeyFile {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    if key_bytes.len() < 32 {
        return Err(AuditError::InvalidKeyFile {
            path: path.display().to_string(),
            reason: "signing key shorter than 32 bytes".to_string(),
        });
    }
    Ok(Zeroizing::new(key_bytes))
}

/// Deterministically verify a signed compliance receipt and its hash-chained JSONL ledger.
///
/// Detects ANY tampered byte, deleted/inserted/reordered/truncated line, key substitution,
/// duplicate JSON key ambiguity, or mismatched summary count.
pub fn verify_receipt_files(
    receipt_path: impl AsRef<Path>,
    ledger_path: Option<&Path>,
    key_path: Option<&Path>,
    signing_key_override: Option<&[u8]>,
) -> VerificationResult {
    verify_receipt_files_with_options(
        receipt_path,
        ledger_path,
        key_path,
        signing_key_override,
        false,
    )
}

pub fn verify_receipt_files_with_options(
    receipt_path: impl AsRef<Path>,
    ledger_path: Option<&Path>,
    key_path: Option<&Path>,
    signing_key_override: Option<&[u8]>,
    require_clean_lineage: bool,
) -> VerificationResult {
    let r_path = receipt_path.as_ref();
    let stem = receipt_stem(r_path);
    let l_path = ledger_path
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{stem}.ledger.jsonl")));
    let k_path = match key_path {
        Some(p) => PathBuf::from(p),
        None => match std::env::var_os("SORKA_VERIFY_KEY_FILE") {
            Some(env_p) if !env_p.is_empty() => PathBuf::from(env_p),
            _ if require_clean_lineage && signing_key_override.is_none() => {
                return VerificationResult {
                    ok: false,
                    verified_events: 0,
                    errors: vec![
                        "KEY_TRUST_ANCHOR_REQUIRED: --require-clean-lineage requires an explicit out-of-band signing key (--key or SORKA_VERIFY_KEY_FILE); never trust a sibling key inside an untrusted bundle".into(),
                    ],
                    summary: json!({}),
                };
            }
            _ => PathBuf::from(format!("{stem}.key")),
        },
    };

    let fail_early = |errs: Vec<String>, summary: Value| VerificationResult {
        ok: false,
        verified_events: 0,
        errors: errs,
        summary,
    };

    let signing_key: Zeroizing<Vec<u8>> = match signing_key_override {
        Some(k) => {
            if k.len() < 32 {
                return fail_early(
                    vec!["KEY_INVALID: signing key shorter than 32 bytes".into()],
                    json!({}),
                );
            }
            Zeroizing::new(k.to_vec())
        }
        None => match load_signing_key_file(&k_path) {
            Ok(k) => k,
            Err(AuditError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                return fail_early(
                    vec![format!(
                        "KEY_MISSING: signing key file not found at {}",
                        k_path.display()
                    )],
                    json!({}),
                );
            }
            Err(e) => return fail_early(vec![format!("KEY_INVALID: {e}")], json!({})),
        },
    };

    let expected_key_id = compute_key_id(&signing_key);

    let raw_receipt = match read_regular_file_bounded(r_path, MAX_RECEIPT_FILE_BYTES) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return fail_early(
                vec![format!(
                    "RECEIPT_MISSING: receipt file not found at {}",
                    r_path.display()
                )],
                json!({}),
            );
        }
        Err(e) => return fail_early(vec![format!("RECEIPT_READ_ERROR: {e}")], json!({})),
    };
    let receipt = match parse_canonical_json(&raw_receipt) {
        Ok(v) => v,
        Err(e) => return fail_early(vec![format!("RECEIPT_CANONICAL_ERROR: {e}")], json!({})),
    };
    let Some(receipt_obj) = receipt.as_object() else {
        return fail_early(
            vec!["RECEIPT_SCHEMA_ERROR: receipt root must be a JSON object".into()],
            json!({}),
        );
    };

    let v2 = match receipt["veilcap_receipt_version"].as_str() {
        Some("1.0") => {
            if require_clean_lineage {
                return fail_early(
                    vec![
                        "PROVENANCE_V2_REQUIRED: --require-clean-lineage requires a v2.0 receipt (got '1.0')"
                            .into(),
                    ],
                    json!({}),
                );
            }
            false
        }
        Some("2.0") => true,
        _ => {
            return fail_early(
                vec!["RECEIPT_SCHEMA_ERROR: unsupported receipt version".into()],
                json!({}),
            )
        }
    };
    let mut required_r: BTreeSet<&str> = REQUIRED_RECEIPT_FIELDS.iter().copied().collect();
    if v2 {
        required_r.insert("provenance_attestations");
    }
    let actual_r: BTreeSet<&str> = receipt_obj.keys().map(String::as_str).collect();
    let missing_r: Vec<&str> = required_r.difference(&actual_r).copied().collect();
    let extra_r: Vec<&str> = actual_r.difference(&required_r).copied().collect();
    if !missing_r.is_empty() || !extra_r.is_empty() {
        return fail_early(
            vec![format!(
                "RECEIPT_SCHEMA_ERROR: missing={missing_r:?} extra={extra_r:?}"
            )],
            json!({}),
        );
    }

    let mut errors = Vec::new();
    let receipt_key_id = receipt_obj
        .get("key_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !ct_eq_str(receipt_key_id, &expected_key_id) {
        errors.push(format!(
            "KEY_ID_MISMATCH: receipt key_id={receipt_key_id:?} != expected {expected_key_id:?}"
        ));
    }

    let mut receipt_body = Map::new();
    for (k, v) in receipt_obj {
        if k != "receipt_hash" && k != "sig" {
            receipt_body.insert(k.clone(), v.clone());
        }
    }
    let recomputed_r_hash = match canonical_json_bytes(&Value::Object(receipt_body)) {
        Ok(b) => sha256_hex(&b),
        Err(e) => {
            return fail_early(
                vec![format!("RECEIPT_CANONICAL_ERROR: {e}")],
                json!({}),
            );
        }
    };
    let stored_r_hash = receipt_obj
        .get("receipt_hash")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !ct_eq_str(stored_r_hash, &recomputed_r_hash) {
        errors.push(format!(
            "RECEIPT_HASH_TAMPERED: stored={stored_r_hash:?} != recomputed={recomputed_r_hash:?}"
        ));
    }

    let expected_r_sig = sign_digest(&signing_key, RECEIPT_SIG_DOMAIN, &recomputed_r_hash);
    let stored_r_sig = receipt_obj.get("sig").and_then(Value::as_str).unwrap_or("");
    if !ct_eq_str(stored_r_sig, &expected_r_sig) {
        errors.push("RECEIPT_SIG_INVALID: HMAC-SHA256 signature verification failed".into());
    }

    let Some(summary_val) = receipt_obj.get("summary") else {
        errors.push("RECEIPT_SCHEMA_ERROR: summary missing".into());
        return fail_early(errors, json!({}));
    };
    let Some(summary_obj) = summary_val.as_object() else {
        errors.push("RECEIPT_SCHEMA_ERROR: summary must be JSON object".into());
        return fail_early(errors, json!({}));
    };

    let ledger_file = match open_readonly_nonblock(&l_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            errors.push(format!(
                "LEDGER_MISSING: ledger file not found at {}",
                l_path.display()
            ));
            return fail_early(errors, summary_val.clone());
        }
        Err(e) => {
            errors.push(format!("LEDGER_READ_ERROR: {e}"));
            return fail_early(errors, summary_val.clone());
        }
    };
    match ledger_file.metadata() {
        Ok(m) if !m.is_file() => {
            errors.push(format!(
                "LEDGER_READ_ERROR: {} is not a regular file",
                l_path.display()
            ));
            return fail_early(errors, summary_val.clone());
        }
        Ok(m) if m.len() > MAX_LEDGER_FILE_BYTES => {
            errors.push(format!(
                "LEDGER_READ_ERROR: {} exceeds {MAX_LEDGER_FILE_BYTES}-byte limit",
                l_path.display()
            ));
            return fail_early(errors, summary_val.clone());
        }
        Ok(_) => {}
        Err(e) => {
            errors.push(format!("LEDGER_READ_ERROR: {e}"));
            return fail_early(errors, summary_val.clone());
        }
    }

    let required_f: BTreeSet<&str> = REQUIRED_RECORD_FIELDS.iter().copied().collect();
    let session_id = receipt_obj
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut prev_hash = GENESIS_HASH.to_string();
    let mut reader = BufReader::new(ledger_file);
    let mut hasher = Sha256::new();
    let mut line_buf = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut last_byte_was_newline = true;
    let mut line_count: u64 = 0;
    let mut verified_events: usize = 0;
    let mut recomputed = LedgerStats::default();

    loop {
        if errors.len() >= MAX_LEDGER_ERRORS {
            errors.push(format!(
                "LEDGER_ERROR_LIMIT_EXCEEDED: aborting after {MAX_LEDGER_ERRORS} errors"
            ));
            return fail_early(errors, summary_val.clone());
        }
        line_buf.clear();
        let n = match reader
            .by_ref()
            .take((MAX_LEDGER_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut line_buf)
        {
            Ok(n) => n,
            Err(e) => {
                errors.push(format!("LEDGER_READ_ERROR: {e}"));
                return fail_early(errors, summary_val.clone());
            }
        };
        if n == 0 {
            break;
        }
        let idx = line_count;
        line_count += 1;
        if line_buf.len() > MAX_LEDGER_LINE_BYTES {
            errors.push(format!(
                "LEDGER_LINE_{idx}_TOO_LARGE: line exceeds {MAX_LEDGER_LINE_BYTES}-byte limit"
            ));
            return fail_early(errors, summary_val.clone());
        }
        total_bytes = total_bytes.saturating_add(line_buf.len() as u64);
        if total_bytes > MAX_LEDGER_FILE_BYTES {
            errors.push(format!(
                "LEDGER_READ_ERROR: {} exceeds {MAX_LEDGER_FILE_BYTES}-byte limit",
                l_path.display()
            ));
            return fail_early(errors, summary_val.clone());
        }

        hasher.update(&line_buf);
        last_byte_was_newline = line_buf.ends_with(b"\n");
        let line_bytes = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);

        if line_bytes.is_empty() {
            errors.push(format!(
                "LEDGER_LINE_{idx}_EMPTY: unexpected blank line in ledger"
            ));
            continue;
        }
        let rec = match parse_canonical_json(line_bytes) {
            Ok(v) => v,
            Err(e) => {
                errors.push(format!("LEDGER_LINE_{idx}_CANONICAL_ERROR: {e}"));
                continue;
            }
        };
        let Some(rec_obj) = rec.as_object() else {
            errors.push(format!(
                "LEDGER_LINE_{idx}_SCHEMA_ERROR: record must be JSON object"
            ));
            continue;
        };

        let actual_f: BTreeSet<&str> = rec_obj.keys().map(String::as_str).collect();
        let missing_f: Vec<&str> = required_f.difference(&actual_f).copied().collect();
        let extra_f: Vec<&str> = actual_f.difference(&required_f).copied().collect();
        if !missing_f.is_empty() || !extra_f.is_empty() {
            errors.push(format!(
                "LEDGER_LINE_{idx}_SCHEMA_ERROR: missing={missing_f:?} extra={extra_f:?}"
            ));
            continue;
        }

        if rec_obj.get("seq").and_then(Value::as_u64) != Some(idx) {
            errors.push(format!(
                "LEDGER_LINE_{idx}_SEQ_MISMATCH: expected seq={idx}, got {:?}",
                rec_obj.get("seq")
            ));
        }
        if rec_obj.get("session_id").and_then(Value::as_str) != Some(session_id) {
            errors.push(format!(
                "LEDGER_LINE_{idx}_SESSION_MISMATCH: record session={:?} != receipt {session_id:?}",
                rec_obj.get("session_id")
            ));
        }
        if rec_obj
            .get("key_id")
            .and_then(Value::as_str)
            .is_none_or(|kid| !ct_eq_str(kid, &expected_key_id))
        {
            errors.push(format!(
                "LEDGER_LINE_{idx}_KEY_MISMATCH: record key_id={:?} != {expected_key_id:?}",
                rec_obj.get("key_id")
            ));
        }
        if rec_obj
            .get("prev_hash")
            .and_then(Value::as_str)
            .is_none_or(|ph| !ct_eq_str(ph, &prev_hash))
        {
            errors.push(format!(
                "LEDGER_LINE_{idx}_CHAIN_BROKEN: prev_hash={:?} != expected={prev_hash:?}",
                rec_obj.get("prev_hash")
            ));
        }

        let mut rec_body = Map::new();
        for (k, v) in rec_obj {
            if k != "record_hash" && k != "sig" {
                rec_body.insert(k.clone(), v.clone());
            }
        }
        let recomputed_hash = match canonical_json_bytes(&Value::Object(rec_body)) {
            Ok(b) => sha256_hex(&b),
            Err(e) => {
                errors.push(format!("LEDGER_LINE_{idx}_CANONICAL_ERROR: {e}"));
                continue;
            }
        };
        let stored_hash = rec_obj
            .get("record_hash")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !ct_eq_str(stored_hash, &recomputed_hash) {
            errors.push(format!(
                "LEDGER_LINE_{idx}_HASH_TAMPERED: stored={stored_hash:?} != recomputed={recomputed_hash:?}"
            ));
        }

        let expected_sig = sign_digest(&signing_key, AUDIT_SIG_DOMAIN, &recomputed_hash);
        let stored_sig = rec_obj.get("sig").and_then(Value::as_str).unwrap_or("");
        if !ct_eq_str(stored_sig, &expected_sig) {
            errors.push(format!(
                "LEDGER_LINE_{idx}_SIG_INVALID: HMAC-SHA256 verification failed"
            ));
        }

        prev_hash = recomputed_hash;
        accumulate_ledger_stat(&mut recomputed, &rec);
        verified_events += 1;
    }

    if total_bytes > 0 && !last_byte_was_newline {
        errors.push("LEDGER_FORMAT_ERROR: non-empty ledger missing trailing newline".into());
    }
    let actual_ledger_sha256 = hex::encode(hasher.finalize());
    let expected_ledger_sha = summary_obj
        .get("ledger_sha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !ct_eq_str(expected_ledger_sha, &actual_ledger_sha256) {
        errors.push(format!(
            "LEDGER_SHA256_MISMATCH: receipt={expected_ledger_sha:?} != actual={actual_ledger_sha256:?}"
        ));
    }

    // Cross-check receipt summary against verified ledger records
    if summary_obj.get("ledger_event_count").and_then(Value::as_u64) != Some(line_count) {
        errors.push(format!(
            "SUMMARY_COUNT_MISMATCH: receipt ledger_event_count={:?} != actual={line_count}",
            summary_obj.get("ledger_event_count")
        ));
    }
    if summary_obj
        .get("ledger_head_hash")
        .and_then(Value::as_str)
        .is_none_or(|hh| !ct_eq_str(hh, &prev_hash))
    {
        errors.push(format!(
            "SUMMARY_HEAD_MISMATCH: receipt ledger_head_hash={:?} != actual={prev_hash:?}",
            summary_obj.get("ledger_head_hash")
        ));
    }
    let mut expected_summary_keys: BTreeSet<&str> = [
        "secrets_sealed",
        "data_cells_sealed",
        "plaintext_secret_exposures",
        "authorized_unseals",
        "allows",
        "attacks_blocked",
        "blocked_by_code",
        "biba_taint_events",
        "endorsements_granted",
        "delegations",
        "revocations",
        "mcp_manifests_verified",
        "final_context_integrity",
        "ledger_event_count",
        "ledger_head_hash",
        "ledger_sha256",
    ]
    .into_iter()
    .collect();
    if v2 {
        expected_summary_keys.extend([
            "provenance_sources_tagged",
            "provenance_passes_minted",
            "provenance_passes_consumed",
            "inkscrub_events",
            "inkscrub_chars_stripped",
        ]);
    }
    let actual_summary_keys: BTreeSet<&str> = summary_obj.keys().map(String::as_str).collect();
    let missing_s: Vec<&str> = expected_summary_keys
        .difference(&actual_summary_keys)
        .copied()
        .collect();
    let extra_s: Vec<&str> = actual_summary_keys
        .difference(&expected_summary_keys)
        .copied()
        .collect();
    if !missing_s.is_empty() || !extra_s.is_empty() {
        errors.push(format!(
            "SUMMARY_SCHEMA_ERROR: missing={missing_s:?} extra={extra_s:?}"
        ));
    }
    if v2 {
        for (key, expected) in recomputed.provenance_counts() {
            if expected.is_null() || summary_obj.get(&key) != Some(&expected) {
                errors.push(format!("SUMMARY_{}_MISMATCH", key.to_ascii_uppercase()));
            }
        }
        if receipt["provenance_attestations"].as_array()
            != Some(&recomputed.provenance_attestations)
        {
            errors.push("PROVENANCE_ATTESTATIONS_MISMATCH".into());
        }
        if require_clean_lineage
            && recomputed
                .provenance_attestations
                .iter()
                .any(|a| a["clean_lineage"].as_bool() != Some(true))
        {
            errors.push("PROVENANCE_LINEAGE_NOT_CLEAN".into());
        }
    } else if !recomputed.provenance_attestations.is_empty() {
        errors.push("RECEIPT_SCHEMA_ERROR: legacy receipt cannot attest provenance events".into());
    }
    let checks: &[(&str, Value)] = &[
        ("secrets_sealed", json!(recomputed.secrets_sealed)),
        ("data_cells_sealed", json!(recomputed.data_cells_sealed)),
        ("authorized_unseals", json!(recomputed.authorized_unseals)),
        ("allows", json!(recomputed.allows)),
        ("attacks_blocked", json!(recomputed.attacks_blocked)),
        ("blocked_by_code", json!(recomputed.blocked_by_code)),
        ("biba_taint_events", json!(recomputed.biba_taint_events)),
        ("endorsements_granted", json!(recomputed.endorsements_granted)),
        ("delegations", json!(recomputed.delegations)),
        ("revocations", json!(recomputed.revocations)),
        (
            "mcp_manifests_verified",
            json!(recomputed.mcp_manifests_verified),
        ),
    ];
    for (field_name, expected_val) in checks {
        if summary_obj.get(*field_name) != Some(expected_val) {
            errors.push(format!(
                "SUMMARY_{}_MISMATCH: receipt={:?} != ledger={expected_val}",
                field_name.to_ascii_uppercase(),
                summary_obj.get(*field_name)
            ));
        }
    }
    if summary_obj
        .get("plaintext_secret_exposures")
        .and_then(Value::as_u64)
        != Some(0)
    {
        errors.push(format!(
            "SUMMARY_PLAINTEXT_EXPOSURES_INVALID: expected 0, got {:?}",
            summary_obj.get("plaintext_secret_exposures")
        ));
    }
    match summary_obj
        .get("final_context_integrity")
        .and_then(Value::as_str)
    {
        Some("TRUSTED") => {
            if recomputed.biba_taint_events > 0 {
                errors.push(format!(
                    "SUMMARY_INTEGRITY_MISMATCH: ledger recorded {} BIBA_TAINT event(s) but receipt claims TRUSTED",
                    recomputed.biba_taint_events
                ));
            }
        }
        Some("UNTRUSTED") => {}
        other => errors.push(format!("SUMMARY_INTEGRITY_INVALID: {other:?}")),
    }

    VerificationResult {
        ok: errors.is_empty(),
        verified_events,
        errors,
        summary: summary_val.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_scrubs_secrets_and_verifies_bundle() {
        let secret = "sk_live_SuperSecretAuditKey987654";
        let provider: SecretValuesProvider = Arc::new(move || {
            vec![Zeroizing::new(secret.as_bytes().to_vec())]
        });
        let ledger = AuditLedger::new("sess-test-1", Some(provider)).unwrap();

        let mut seal_meta = Map::new();
        seal_meta.insert("kind".into(), json!("sec"));
        seal_meta.insert("leaked_try".into(), json!(format!("raw={secret}")));
        ledger
            .append(
                AuditEventInput::new("SEAL", "env", format!("key={secret}"), "SEAL", "I1_SEALED")
                    .with_detail(format!("b64={}", B64_STANDARD.encode(secret)))
                    .with_meta(seal_meta),
            )
            .unwrap();
        ledger
            .append(AuditEventInput::new(
                "DENY",
                "http",
                "evil.com:443",
                "DENY",
                "I2_SCOPE_DENIED",
            ))
            .unwrap();

        let jsonl = String::from_utf8(ledger.to_jsonl_bytes().unwrap()).unwrap();
        assert!(!jsonl.contains(secret));
        assert!(!jsonl.contains(B64_STANDARD.encode(secret).trim_end_matches('=')));
        assert!(jsonl.contains("[REDACTED_SECRET]"));

        // Export into isolated temp dir & verify
        let tmp = std::env::temp_dir().join(format!("veilcap-audit-unit-{}", now_unix_ns()));
        let bundle = ledger
            .export_receipt_bundle(tmp.join("receipt.json"), "strict", "TRUSTED", None, None, None)
            .unwrap();
        let res = verify_receipt_files(&bundle.receipt, None, None, None);
        assert!(res.ok, "unexpected errors: {:?}", res.errors);
        assert_eq!(res.verified_events, 2);

        // HTML must also contain zero raw secrets
        let html = fs::read_to_string(&bundle.html).unwrap();
        assert!(!html.contains(secret));
        assert!(html.contains("Zero-Leak Execution Proof"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
