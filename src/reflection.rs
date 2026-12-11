//! Invariant I5: Transitive Response Leaf Re-Sealing, Multi-Encoding Reflection Quarantine,
//! and Bounded-Memory Streaming Sliding-Window Chunk Guard.
//!
//! Defends against secret/confidential reflection across:
//! - Raw plaintext, reversed, case-folded, and delimiter-interleaved (`alnum` skeleton) echoes
//! - All 3 algebraic Base64 mod-3 alignment phases (both standard and URL-safe)
//! - URL percent-encoded (`quote` & `quote_plus`), lowercase/uppercase hex, and JSON-escaped echoes
//! - Depth-2 wire-transform decoding (URL -> Base64 / hex embeddings)
//! - Cross-leaf JSON splitting (sibling keys, sibling values, string arrays, byte arrays, mirror fields)
//! - Split-boundary chunked HTTP & SSE `data:` frame reflection via [`StreamingReflectionGuard`]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use base64::engine::general_purpose::{STANDARD as B64_STANDARD, URL_SAFE as B64_URL_SAFE};
use base64::Engine;
use serde_json::{Map, Value};

use crate::canonical::{
    canonical_json_bytes, encode_query_pairs, parse_query_pairs, percent_encode,
};
use crate::lattice::{CellKind, Integrity, Label, Policy, ScopePredicate, SinkSpec};
use crate::store::{parse_handle, SealOptions, SealedCell, SealedStore, StoreError};

/// Keys that are always treated as credential leaves when sealing responses.
pub const CREDENTIAL_KEYS: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "api_token",
    "secret",
    "client_secret",
    "private_key",
    "password",
    "token",
    "authorization",
];

#[inline]
fn is_credential_key(key_lower: &str) -> bool {
    CREDENTIAL_KEYS.contains(&key_lower)
}

#[inline]
fn alnum_skeleton(s_lower: &str) -> String {
    s_lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

#[inline]
fn reverse_chars(s: &str) -> String {
    s.chars().rev().collect()
}

/// Percent-encode with spaces mapped to `+` (mirrors Python `urllib.parse.quote_plus`).
fn quote_plus(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b == b' ' {
            out.push('+');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Lenient URL percent-unquoting (never fails on stray `%`, matches `urllib.parse.unquote`).
fn lenient_percent_unquote(input: &str) -> String {
    #[inline]
    fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Algebraically cover all 3 Base64 mod-3 alignment equivalence classes (both standard & URL-safe).
///
/// Because Base64 maps every 3 input bytes to 4 output chars, any embedding `b64(P || S || Q)`
/// is guaranteed to contain the interior aligned 4-char blocks of `b64(0^r || S)` for `r = |P| mod 3`.
pub fn b64_phase_needles(secret_bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let n = secret_bytes.len();
    if n < 6 {
        return out;
    }

    for is_url_safe in [false, true] {
        let encode = |data: &[u8]| -> String {
            if is_url_safe {
                B64_URL_SAFE.encode(data)
            } else {
                B64_STANDARD.encode(data)
            }
        };

        let full0 = encode(secret_bytes).trim_end_matches('=').to_string();
        if full0.len() >= 8 {
            out.push(full0);
        }

        for r in 0..3usize {
            let mut buf = Vec::with_capacity(r + n);
            buf.resize(r, 0u8);
            buf.extend_from_slice(secret_bytes);
            let enc = encode(&buf);
            let start = if r > 0 { 4 } else { 0 };
            let rem = (r + n) % 3;
            let end = if rem != 0 {
                enc.len().saturating_sub(4)
            } else {
                enc.len()
            };
            if end >= start + 8 {
                out.push(enc[start..end].to_string());
            }
        }
    }
    out
}

/// Generate deterministic full-value wire-encoding needles and optional sliding-window partial chunks.
pub fn reflection_needles(
    secret_bytes: &[u8],
    min_chunk: usize,
    include_chunks: bool,
) -> (Vec<String>, Vec<String>) {
    let text = String::from_utf8_lossy(secret_bytes);
    let chars: Vec<char> = text.chars().collect();
    if chars.len() < 6 {
        return (Vec::new(), Vec::new());
    }

    let hex_lower = hex::encode(secret_bytes);
    let hex_upper = hex_lower.to_ascii_uppercase();
    let json_interior = serde_json::to_string(text.as_ref())
        .map(|s| s[1..s.len() - 1].to_string())
        .unwrap_or_default();

    let mut full_needles = vec![
        text.as_ref().to_string(),
        reverse_chars(&text),
        percent_encode(&text),
        quote_plus(&text),
        hex_lower,
        hex_upper,
        json_interior,
    ];
    full_needles.extend(b64_phase_needles(secret_bytes));

    let alnum: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if alnum.len() >= 8 && alnum != text.as_ref() {
        full_needles.push(alnum);
    }

    let mut partial_chunks = Vec::new();
    let eff_min_chunk = min_chunk.max(6);
    if include_chunks && chars.len() >= eff_min_chunk + 4 {
        let step = (eff_min_chunk / 2).max(4);
        let mut i = 0;
        while i + eff_min_chunk <= chars.len() {
            partial_chunks.push(chars[i..i + eff_min_chunk].iter().collect());
            i += step;
        }
        partial_chunks.push(chars[chars.len() - eff_min_chunk..].iter().collect());
    }

    let dedup = |items: Vec<String>| -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for item in items {
            if item.chars().count() >= 6 && seen.insert(item.clone()) {
                out.push(item);
            }
        }
        out
    };

    (dedup(full_needles), dedup(partial_chunks))
}

#[inline]
fn is_b64_body_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Extract contiguous Base64-like tokens `[A-Za-z0-9+/_-]{12,}={0,2}` without regex/ReDoS.
fn extract_b64_tokens(src: &str) -> Vec<&str> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if is_b64_body_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_b64_body_byte(bytes[i]) {
                i += 1;
            }
            let body_len = i - start;
            let mut pad = 0;
            while i < bytes.len() && bytes[i] == b'=' && pad < 2 {
                i += 1;
                pad += 1;
            }
            if body_len >= 12 {
                out.push(&src[start..i]);
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Extract word-bounded hex tokens `\b[0-9a-fA-F]{12,}\b` without regex/ReDoS.
fn extract_hex_tokens(src: &str) -> Vec<&str> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() && (i == 0 || !is_word_byte(bytes[i - 1])) {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            let valid_end = i == bytes.len() || !is_word_byte(bytes[i]);
            if valid_end && (i - start) >= 12 {
                out.push(&src[start..i]);
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Decode candidate URL / Base64 / hex wire segments inside a response string (depth 2).
pub fn decode_candidate_transforms(text: &str) -> Vec<String> {
    let mut decoded_views = Vec::new();
    if text.contains('%') {
        let unq = lenient_percent_unquote(text);
        if unq != text {
            decoded_views.push(unq);
        }
    }

    let mut sources = Vec::with_capacity(1 + decoded_views.len());
    sources.push(text.to_string());
    sources.extend(decoded_views.iter().cloned());

    let mut extra = Vec::new();
    for src in &sources {
        for tok in extract_b64_tokens(src) {
            if parse_handle(tok).is_some() {
                continue;
            }
            let pad_len = (4 - (tok.len() % 4)) % 4;
            let mut padded = String::with_capacity(tok.len() + pad_len);
            padded.push_str(tok);
            for _ in 0..pad_len {
                padded.push('=');
            }

            if !padded.contains('-') && !padded.contains('_') {
                if let Ok(raw) = B64_STANDARD.decode(padded.as_bytes()) {
                    let dec = String::from_utf8_lossy(&raw);
                    if dec.chars().count() >= 6 {
                        extra.push(dec.into_owned());
                    }
                }
            }
            if !padded.contains('+') && !padded.contains('/') {
                if let Ok(raw) = B64_URL_SAFE.decode(padded.as_bytes()) {
                    let dec = String::from_utf8_lossy(&raw);
                    if dec.chars().count() >= 6 {
                        extra.push(dec.into_owned());
                    }
                }
            }
        }

        for hx in extract_hex_tokens(src) {
            if hx.len() % 2 != 0 {
                continue;
            }
            if let Ok(raw) = hex::decode(hx) {
                let dec = String::from_utf8_lossy(&raw);
                if dec.chars().count() >= 6 {
                    extra.push(dec.into_owned());
                }
            }
        }
    }

    decoded_views.extend(extra);
    decoded_views
}

/// Precomputed reflection-matching entry for a single guarded [`SealedCell`].
#[derive(Clone, Debug)]
pub struct NeedleEntry {
    pub cell: SealedCell,
    pub needles: Vec<String>,
    pub raw_text: String,
    pub raw_lower: String,
    pub raw_lower_rev: String,
    pub raw_alnum: String,
    pub raw_alnum_rev: String,
    pub is_short_active_secret: bool,
}

/// Build session-wide reflection guard over ALL confidential cells (both `Secret` and `Data`)
/// plus non-synthetic `Untrusted` payloads (`len >= reflection_min_chunk`, fixing R3-05b).
///
/// Partial sliding-window chunks that collide across distinct confidentiality domains
/// (e.g., shared vendor prefixes like `sk_live_`) are deduplicated out so unrelated secrets
/// never cause cross-domain false-positive taint contamination.
pub fn build_needle_map(
    store: &SealedStore,
    policy: &Policy,
    used_cells: &[SealedCell],
) -> Vec<NeedleEntry> {
    let used_ids: HashSet<String> = used_cells.iter().map(|c| c.cell_id.clone()).collect();
    let mut cells_to_guard: BTreeMap<String, SealedCell> = BTreeMap::new();
    for c in used_cells {
        cells_to_guard.insert(c.cell_id.clone(), c.clone());
    }
    for c in store.all_cells() {
        let is_untrusted_payload = c.label.integrity == Integrity::Untrusted
            && !c.synthetic_public
            && c.raw_bytes().len() >= policy.reflection_min_chunk;
        if !c.label.confidentiality.is_empty() || is_untrusted_payload {
            cells_to_guard.insert(c.cell_id.clone(), c);
        }
    }

    struct Staged {
        cell: SealedCell,
        full_needles: Vec<String>,
        partial_chunks: Vec<String>,
        raw_text: String,
        raw_lower: String,
        raw_alnum: String,
        is_short_active_secret: bool,
    }

    let mut staged = Vec::new();
    let mut chunk_domains: HashMap<String, HashSet<BTreeSet<String>>> = HashMap::new();

    for cell in cells_to_guard.into_values() {
        let guarded_untrusted = cell.label.integrity == Integrity::Untrusted
            && (used_ids.contains(&cell.cell_id)
                || (!cell.synthetic_public
                    && cell.raw_bytes().len() >= policy.reflection_min_chunk));
        if cell.label.confidentiality.is_empty() && !guarded_untrusted {
            continue;
        }

        let raw_text = String::from_utf8_lossy(cell.raw_bytes()).into_owned();
        let is_root = cell.kind == CellKind::Secret
            || (cell.root_ids.len() == 1 && cell.root_ids.contains(&cell.cell_id));
        let (full_needles, partial_chunks) =
            reflection_needles(cell.raw_bytes(), policy.reflection_min_chunk, is_root);
        for ch in &partial_chunks {
            chunk_domains
                .entry(ch.clone())
                .or_default()
                .insert(cell.label.confidentiality.clone());
        }
        let raw_lower = raw_text.to_lowercase();
        let raw_alnum = alnum_skeleton(&raw_lower);
        let char_len = raw_text.chars().count();
        let is_short_active_secret = cell.kind == CellKind::Secret
            && used_ids.contains(&cell.cell_id)
            && (3..6).contains(&char_len);

        staged.push(Staged {
            cell,
            full_needles,
            partial_chunks,
            raw_text,
            raw_lower,
            raw_alnum,
            is_short_active_secret,
        });
    }

    let mut out = Vec::new();
    for s in staged {
        let mut seen = HashSet::new();
        let mut needles = Vec::new();
        for n in s.full_needles {
            if seen.insert(n.clone()) {
                needles.push(n);
            }
        }
        for ch in s.partial_chunks {
            if chunk_domains.get(&ch).map_or(0, HashSet::len) <= 1 && seen.insert(ch.clone()) {
                needles.push(ch);
            }
        }
        if !needles.is_empty() || s.is_short_active_secret {
            let raw_lower_rev = reverse_chars(&s.raw_lower);
            let raw_alnum_rev = reverse_chars(&s.raw_alnum);
            out.push(NeedleEntry {
                cell: s.cell,
                needles,
                raw_text: s.raw_text,
                raw_lower: s.raw_lower,
                raw_lower_rev,
                raw_alnum: s.raw_alnum,
                raw_alnum_rev,
                is_short_active_secret: s.is_short_active_secret,
            });
        }
    }
    out
}

/// Detect raw, mod-3 Base64, decoded wire-transform, case-folded, reversed, or
/// delimiter-interleaved reflections against `needle_map`.
pub fn contains_reflection(text: &str, needle_map: &[NeedleEntry]) -> Vec<SealedCell> {
    if text.is_empty() || needle_map.is_empty() {
        return Vec::new();
    }

    let mut matched_ids = HashSet::new();
    let mut matched = Vec::new();

    let text_lower = text.to_lowercase();
    let text_alnum = alnum_skeleton(&text_lower);

    // Pass 1: Direct, algebraic mod-3 Base64, case-folded, reversed, and alnum-skeleton scan
    for entry in needle_map {
        let mut hit = false;
        if entry.is_short_active_secret
            && entry.raw_text.chars().count() >= 3
            && text.contains(&entry.raw_text)
        {
            hit = true;
        }
        if !hit && entry.needles.iter().any(|n| text.contains(n.as_str())) {
            hit = true;
        }
        if !hit
            && entry.raw_lower.chars().count() >= 6
            && (text_lower.contains(&entry.raw_lower) || text_lower.contains(&entry.raw_lower_rev))
        {
            hit = true;
        }
        if !hit
            && entry.raw_alnum.len() >= 8
            && (text_alnum.contains(&entry.raw_alnum) || text_alnum.contains(&entry.raw_alnum_rev))
        {
            hit = true;
        }

        if hit {
            matched_ids.insert(entry.cell.cell_id.clone());
            matched.push(entry.cell.clone());
        }
    }

    // Pass 2: Wire-decoding pass (arbitrary prefix/suffix Base64, URL+Base64, hex embeddings)
    if matched.len() < needle_map.len() {
        let decoded_views = decode_candidate_transforms(text);
        if !decoded_views.is_empty() {
            for entry in needle_map {
                if matched_ids.contains(&entry.cell.cell_id)
                    || entry.raw_text.chars().count() < 6
                {
                    continue;
                }
                let raw_rev = reverse_chars(&entry.raw_text);
                for view in &decoded_views {
                    let view_lower = view.to_lowercase();
                    let hit = view.contains(&entry.raw_text)
                        || view.contains(&raw_rev)
                        || view_lower.contains(&entry.raw_lower)
                        || view_lower.contains(&entry.raw_lower_rev)
                        || (entry.raw_alnum.len() >= 8
                            && alnum_skeleton(&view_lower).contains(&entry.raw_alnum));
                    if hit {
                        matched_ids.insert(entry.cell.cell_id.clone());
                        matched.push(entry.cell.clone());
                        break;
                    }
                }
            }
        }
    }

    matched
}

fn merge_cell_scope(cells: &[SealedCell], default_scope: Option<&ScopePredicate>) -> ScopePredicate {
    if cells.is_empty() {
        return default_scope.cloned().unwrap_or_else(ScopePredicate::top);
    }
    let secret_cells: Vec<&SealedCell> = cells
        .iter()
        .filter(|c| c.kind == CellKind::Secret)
        .collect();
    let candidates: Vec<&SealedCell> = if secret_cells.is_empty() {
        cells.iter().collect()
    } else {
        secret_cells
    };
    let mut scope = candidates[0].scope.clone();
    for c in &candidates[1..] {
        scope = scope.intersect(&c.scope);
    }
    scope
}

fn merge_lineage(
    cells: &[SealedCell],
) -> (Option<BTreeSet<String>>, Option<BTreeSet<String>>, Option<u32>) {
    if cells.is_empty() {
        return (None, None, None);
    }
    let mut roots = BTreeSet::new();
    let mut cks = BTreeSet::new();
    let mut min_budget = u32::MAX;
    for c in cells {
        roots.extend(c.root_ids.iter().cloned());
        cks.extend(c.content_keys.iter().cloned());
        min_budget = min_budget.min(c.oracle_budget_bits);
    }
    (Some(roots), Some(cks), Some(min_budget))
}

fn is_json_object_str(text: &str) -> bool {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('{') {
        return false;
    }
    matches!(serde_json::from_str::<Value>(trimmed), Ok(Value::Object(_)))
}

fn quarantine_reflected(
    payload: &str,
    reflected: &[SealedCell],
    store: &SealedStore,
    src_integrity: Integrity,
    default_scope: Option<&ScopePredicate>,
    owner_agent: &str,
) -> Result<String, StoreError> {
    let mut refl_c = BTreeSet::new();
    let mut refl_i = src_integrity;
    let mut has_secret = false;
    for c in reflected {
        refl_c.extend(c.label.confidentiality.iter().cloned());
        refl_i = refl_i.meet(c.label.integrity);
        if c.kind == CellKind::Secret {
            has_secret = true;
        }
    }

    let (roots, cks, min_budget) = merge_lineage(reflected);
    let (ancestors, min_exp, min_depth, max_del_depth) = store.merged_input_lineage(reflected);

    // Fixes R3-07: If ANY reflected cell belongs to a DIFFERENT principal (or is revoked/expired),
    // quarantine as a DEAD capability so an unprivileged reader neither sees plaintext nor gains
    // authority over another agent's or revoked secret!
    let cross_principal_or_inactive = reflected
        .iter()
        .any(|c| c.owner_agent != owner_agent || !store.is_cell_active(c));

    let (out_scope, out_budget, out_max_depth) = if cross_principal_or_inactive {
        (ScopePredicate::bottom(), Some(0), Some(0))
    } else {
        (
            merge_cell_scope(reflected, default_scope),
            if has_secret { Some(0) } else { min_budget },
            min_depth,
        )
    };

    let opts = SealOptions {
        label: Label::new(refl_c, refl_i),
        kind: if has_secret {
            CellKind::Secret
        } else {
            CellKind::Data
        },
        scope: out_scope,
        oracle_budget_bits: out_budget,
        root_ids: roots,
        content_keys: cks,
        structural_json: false,
        synthetic_public: false,
        owner_agent: owner_agent.to_string(),
        parent_id: None,
        ancestor_ids: Some(ancestors),
        delegation_depth: max_del_depth,
        max_depth: out_max_depth,
        max_uses: None,
        expires_at: min_exp,
    };

    let cell = store.seal(payload.as_bytes().to_vec(), opts)?;
    Ok(cell.handle)
}

fn collect_unsealed_strings(node: &Value, out: &mut Vec<String>) {
    match node {
        Value::Object(map) => {
            for (k, v) in map {
                if parse_handle(k).is_none() {
                    out.push(k.clone());
                }
                collect_unsealed_strings(v, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_unsealed_strings(item, out);
            }
        }
        Value::String(s) if parse_handle(s).is_none() => {
            out.push(s.clone());
        }
        _ => {}
    }
}

fn compact_json(val: &Value) -> String {
    canonical_json_bytes(val)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| val.to_string())
}

/// Context passed to response-sealing entry points.
pub struct ResponseSealContext<'a> {
    pub store: &'a SealedStore,
    pub policy: &'a Policy,
    pub sink: Option<&'a SinkSpec>,
    pub used_cells: &'a [SealedCell],
    pub origin_scope: Option<&'a ScopePredicate>,
    pub owner_agent: &'a str,
}

/// Apply Invariant I5 to a canonicalized JSON response value before returning to Plane U.
pub fn seal_response_object(val: &Value, ctx: &ResponseSealContext<'_>) -> Result<Value, StoreError> {
    let mut c_in = BTreeSet::new();
    for c in ctx.used_cells {
        c_in.extend(c.label.confidentiality.iter().cloned());
    }
    let c_src: BTreeSet<String> = ctx
        .sink
        .map(|s| s.source_confidentiality.clone())
        .unwrap_or_default();
    let src_integrity = ctx
        .sink
        .map(|s| s.source_integrity)
        .unwrap_or(Integrity::Untrusted);
    let mut combined_c = c_in.clone();
    combined_c.extend(c_src.iter().cloned());

    let mut sensitive_keys: BTreeSet<String> = BTreeSet::new();
    if ctx.policy.is_secrets_only() {
        let has_secret_ctx = ctx.used_cells.iter().any(|c| c.kind == CellKind::Secret)
            || c_src.iter().any(|d| d.starts_with("secret:"));
        if has_secret_ctx || ctx.sink.is_some_and(|s| s.reflecting) {
            for &k in CREDENTIAL_KEYS {
                sensitive_keys.insert(k.to_string());
            }
        }
    } else {
        if let Some(s) = ctx.sink {
            sensitive_keys.extend(s.sensitive_response_keys.iter().cloned());
        }
        if !combined_c.is_empty() {
            sensitive_keys.extend(ctx.policy.global_sensitive_keys.iter().cloned());
        }
    }

    let inherited_scope = merge_cell_scope(ctx.used_cells, ctx.origin_scope);
    let needle_map = build_needle_map(ctx.store, ctx.policy, ctx.used_cells);
    let is_reflecting_sink =
        ctx.sink.is_some_and(|s| s.reflecting) && !ctx.used_cells.is_empty() && !c_in.is_empty();
    let mut newly_sealed: Vec<SealedCell> = Vec::new();

    struct Walker<'a> {
        ctx: &'a ResponseSealContext<'a>,
        combined_c: &'a BTreeSet<String>,
        src_integrity: Integrity,
        sensitive_keys: &'a BTreeSet<String>,
        inherited_scope: &'a ScopePredicate,
        needle_map: &'a [NeedleEntry],
        is_reflecting_sink: bool,
        newly_sealed: &'a mut Vec<SealedCell>,
    }

    impl<'a> Walker<'a> {
        fn seal_sensitive_scalar(
            &mut self,
            val_str: &str,
            key_hint: &str,
            is_cred: bool,
        ) -> Result<String, StoreError> {
            let domain_c = if !self.combined_c.is_empty() {
                self.combined_c.clone()
            } else {
                let mut s = BTreeSet::new();
                s.insert(format!("derived:{key_hint}"));
                s
            };
            let has_secret_input = self
                .ctx
                .used_cells
                .iter()
                .any(|c| c.kind == CellKind::Secret);
            let (ancestors, min_exp, min_depth, max_del_depth) = if self.ctx.used_cells.is_empty() {
                (BTreeSet::new(), None, None, 0)
            } else {
                self.ctx.store.merged_input_lineage(self.ctx.used_cells)
            };
            let (roots, cks, min_budget) = merge_lineage(self.ctx.used_cells);

            let is_secret = is_cred || has_secret_input;
            let opts = SealOptions {
                label: Label::new(domain_c, self.src_integrity),
                kind: if is_secret {
                    CellKind::Secret
                } else {
                    CellKind::Data
                },
                scope: if is_secret || !self.ctx.used_cells.is_empty() {
                    self.inherited_scope.clone()
                } else {
                    ScopePredicate::top()
                },
                oracle_budget_bits: if is_secret {
                    Some(0)
                } else if !self.ctx.used_cells.is_empty() {
                    min_budget
                } else {
                    None
                },
                root_ids: if is_secret {
                    if has_secret_input {
                        roots
                    } else {
                        None
                    }
                } else {
                    roots
                },
                content_keys: if is_secret {
                    if has_secret_input {
                        cks
                    } else {
                        None
                    }
                } else {
                    cks
                },
                structural_json: !is_secret && is_json_object_str(val_str),
                synthetic_public: false,
                owner_agent: self.ctx.owner_agent.to_string(),
                parent_id: None,
                ancestor_ids: Some(ancestors),
                delegation_depth: max_del_depth,
                max_depth: min_depth,
                max_uses: None,
                expires_at: min_exp,
            };
            let cell = self.ctx.store.seal(val_str.as_bytes().to_vec(), opts)?;
            let handle = cell.handle.clone();
            self.newly_sealed.push(cell);
            Ok(handle)
        }

        fn walk(
            &mut self,
            node: &Value,
            key_hint: Option<&str>,
            in_sensitive: bool,
            in_cred: bool,
        ) -> Result<Value, StoreError> {
            match node {
                Value::Object(map) => {
                    let mut sealed_map = Map::with_capacity(map.len());
                    for (k, v) in map {
                        let kl = k.to_ascii_lowercase();
                        let child_sens = in_sensitive || self.sensitive_keys.contains(&kl);
                        let child_cred = in_cred
                            || (is_credential_key(&kl)
                                && (child_sens || !self.combined_c.is_empty()));

                        let k_reflected = contains_reflection(k, self.needle_map);
                        let out_k = if !k_reflected.is_empty() {
                            quarantine_reflected(
                                k,
                                &k_reflected,
                                self.ctx.store,
                                self.src_integrity,
                                self.ctx.origin_scope,
                                self.ctx.owner_agent,
                            )?
                        } else if in_sensitive && !k.is_empty() {
                            self.seal_sensitive_scalar(
                                k,
                                key_hint.unwrap_or("sensitive"),
                                in_cred,
                            )?
                        } else {
                            k.clone()
                        };

                        let next_hint =
                            if self.sensitive_keys.contains(&kl) || is_credential_key(&kl) {
                                Some(kl.as_str())
                            } else {
                                key_hint
                            };
                        let out_v = self.walk(v, next_hint, child_sens, child_cred)?;
                        sealed_map.insert(out_k, out_v);
                    }

                    // Cross-leaf sibling dict reflection check across BOTH values and keys
                    let out_val = Value::Object(sealed_map);
                    if let Value::Object(ref map_ref) = out_val {
                        let unsealed_vals: Vec<&str> = map_ref
                            .values()
                            .filter_map(|v| v.as_str())
                            .filter(|s| parse_handle(s).is_none())
                            .collect();
                        let unsealed_keys: Vec<&str> = map_ref
                            .keys()
                            .map(String::as_str)
                            .filter(|k| parse_handle(k).is_none())
                            .collect();

                        for parts in [&unsealed_vals, &unsealed_keys] {
                            if parts.len() >= 2 {
                                let joined = parts.concat();
                                let reflected = contains_reflection(&joined, self.needle_map);
                                if !reflected.is_empty() {
                                    let handle = quarantine_reflected(
                                        &compact_json(&out_val),
                                        &reflected,
                                        self.ctx.store,
                                        self.src_integrity,
                                        self.ctx.origin_scope,
                                        self.ctx.owner_agent,
                                    )?;
                                    return Ok(Value::String(handle));
                                }
                            }
                        }
                    }
                    Ok(out_val)
                }
                Value::Array(items) => {
                    let mut sealed_list = Vec::with_capacity(items.len());
                    for item in items {
                        sealed_list.push(self.walk(item, key_hint, in_sensitive, in_cred)?);
                    }

                    let unsealed_strs: Vec<&str> = sealed_list
                        .iter()
                        .filter_map(|v| v.as_str())
                        .filter(|s| parse_handle(s).is_none())
                        .collect();
                    if unsealed_strs.len() >= 2 {
                        let joined = unsealed_strs.concat();
                        let reflected = contains_reflection(&joined, self.needle_map);
                        if !reflected.is_empty() {
                            let arr_val = Value::Array(sealed_list);
                            let handle = quarantine_reflected(
                                &compact_json(&arr_val),
                                &reflected,
                                self.ctx.store,
                                self.src_integrity,
                                self.ctx.origin_scope,
                                self.ctx.owner_agent,
                            )?;
                            return Ok(Value::String(handle));
                        }
                    }

                    // Check byte-array reflection (e.g., [115, 107, 95, ...])
                    if sealed_list.len() >= 8 {
                        let mut maybe_bytes = Vec::with_capacity(sealed_list.len());
                        let mut all_u8 = true;
                        for item in &sealed_list {
                            if let Some(n) = item.as_u64() {
                                if n <= 255 {
                                    maybe_bytes.push(n as u8);
                                    continue;
                                }
                            }
                            all_u8 = false;
                            break;
                        }
                        if all_u8 {
                            let as_text = String::from_utf8_lossy(&maybe_bytes);
                            let reflected = contains_reflection(&as_text, self.needle_map);
                            if !reflected.is_empty() {
                                let arr_val = Value::Array(sealed_list);
                                let handle = quarantine_reflected(
                                    &compact_json(&arr_val),
                                    &reflected,
                                    self.ctx.store,
                                    self.src_integrity,
                                    self.ctx.origin_scope,
                                    self.ctx.owner_agent,
                                )?;
                                return Ok(Value::String(handle));
                            }
                        }
                    }

                    Ok(Value::Array(sealed_list))
                }
                Value::String(s) => {
                    // Reflection-first precedence (never downgrade reflected SECRET to DATA!)
                    let reflected = contains_reflection(s, self.needle_map);
                    if !reflected.is_empty() {
                        let handle = quarantine_reflected(
                            s,
                            &reflected,
                            self.ctx.store,
                            self.src_integrity,
                            self.ctx.origin_scope,
                            self.ctx.owner_agent,
                        )?;
                        return Ok(Value::String(handle));
                    }
                    if in_sensitive && !s.is_empty() {
                        let handle = self.seal_sensitive_scalar(
                            s,
                            key_hint.unwrap_or("sensitive"),
                            in_cred,
                        )?;
                        return Ok(Value::String(handle));
                    }
                    if self.is_reflecting_sink && !s.is_empty() {
                        let handle = quarantine_reflected(
                            s,
                            self.ctx.used_cells,
                            self.ctx.store,
                            self.src_integrity,
                            self.ctx.origin_scope,
                            self.ctx.owner_agent,
                        )?;
                        return Ok(Value::String(handle));
                    }
                    Ok(Value::String(s.clone()))
                }
                Value::Number(n) if in_sensitive && !self.ctx.policy.is_secrets_only() => {
                    let handle = self.seal_sensitive_scalar(
                        &n.to_string(),
                        key_hint.unwrap_or("sensitive"),
                        in_cred,
                    )?;
                    Ok(Value::String(handle))
                }
                Value::Bool(b) if in_sensitive && !self.ctx.policy.is_secrets_only() => {
                    let handle = self.seal_sensitive_scalar(
                        if *b { "true" } else { "false" },
                        key_hint.unwrap_or("sensitive"),
                        in_cred,
                    )?;
                    Ok(Value::String(handle))
                }
                other => Ok(other.clone()),
            }
        }
    }

    let mut result = {
        let mut walker = Walker {
            ctx,
            combined_c: &combined_c,
            src_integrity,
            sensitive_keys: &sensitive_keys,
            inherited_scope: &inherited_scope,
            needle_map: &needle_map,
            is_reflecting_sink,
            newly_sealed: &mut newly_sealed,
        };
        walker.walk(val, None, false, false)?
    };

    // Post-walk mirror-field guard: scrub any unsealed preview/mirror fields echoing newly sealed leaves
    if !newly_sealed.is_empty() {
        let fresh_needles = build_needle_map(ctx.store, ctx.policy, &newly_sealed);

        fn scrub_mirrors(
            node: &Value,
            fresh: &[NeedleEntry],
            ctx: &ResponseSealContext<'_>,
            src_integrity: Integrity,
        ) -> Result<Value, StoreError> {
            match node {
                Value::Object(map) => {
                    let mut out = Map::with_capacity(map.len());
                    for (k, v) in map {
                        let out_k = if parse_handle(k).is_none() {
                            let kr = contains_reflection(k, fresh);
                            if !kr.is_empty() {
                                quarantine_reflected(
                                    k,
                                    &kr,
                                    ctx.store,
                                    src_integrity,
                                    ctx.origin_scope,
                                    ctx.owner_agent,
                                )?
                            } else {
                                k.clone()
                            }
                        } else {
                            k.clone()
                        };
                        let out_v = scrub_mirrors(v, fresh, ctx, src_integrity)?;
                        out.insert(out_k, out_v);
                    }
                    Ok(Value::Object(out))
                }
                Value::Array(items) => {
                    let mut out = Vec::with_capacity(items.len());
                    for x in items {
                        out.push(scrub_mirrors(x, fresh, ctx, src_integrity)?);
                    }
                    Ok(Value::Array(out))
                }
                Value::String(s) if parse_handle(s).is_none() => {
                    let r = contains_reflection(s, fresh);
                    if !r.is_empty() {
                        let h = quarantine_reflected(
                            s,
                            &r,
                            ctx.store,
                            src_integrity,
                            ctx.origin_scope,
                            ctx.owner_agent,
                        )?;
                        Ok(Value::String(h))
                    } else {
                        Ok(Value::String(s.clone()))
                    }
                }
                other => Ok(other.clone()),
            }
        }

        result = scrub_mirrors(&result, &fresh_needles, ctx, src_integrity)?;
    }

    // Final whole-response cross-leaf aggregate check (keys + values)
    let effective_needles = if !newly_sealed.is_empty() {
        build_needle_map(ctx.store, ctx.policy, ctx.used_cells)
    } else {
        needle_map
    };
    if !effective_needles.is_empty() && (result.is_object() || result.is_array()) {
        let mut all_leaves = Vec::new();
        collect_unsealed_strings(&result, &mut all_leaves);
        if all_leaves.len() >= 2 {
            let joined_all = all_leaves.concat();
            let reflected_all = contains_reflection(&joined_all, &effective_needles);
            if !reflected_all.is_empty() {
                let h = quarantine_reflected(
                    &compact_json(&result),
                    &reflected_all,
                    ctx.store,
                    src_integrity,
                    ctx.origin_scope,
                    ctx.owner_agent,
                )?;
                return Ok(Value::String(h));
            }
        }
    }

    Ok(result)
}

/// Apply Invariant I5 leaf-sealing to `application/x-www-form-urlencoded` responses.
pub fn seal_response_form(
    text: &str,
    ctx: &ResponseSealContext<'_>,
) -> Result<String, StoreError> {
    let mut c_in = BTreeSet::new();
    for c in ctx.used_cells {
        c_in.extend(c.label.confidentiality.iter().cloned());
    }
    let c_src: BTreeSet<String> = ctx
        .sink
        .map(|s| s.source_confidentiality.clone())
        .unwrap_or_default();
    let src_integrity = ctx
        .sink
        .map(|s| s.source_integrity)
        .unwrap_or(Integrity::Untrusted);
    let mut combined_c = c_in.clone();
    combined_c.extend(c_src.iter().cloned());

    let mut sensitive_keys = BTreeSet::new();
    if ctx.policy.is_secrets_only() {
        let has_secret_ctx = ctx.used_cells.iter().any(|c| c.kind == CellKind::Secret)
            || c_src.iter().any(|d| d.starts_with("secret:"));
        if has_secret_ctx || ctx.sink.is_some_and(|s| s.reflecting) {
            for &k in CREDENTIAL_KEYS {
                sensitive_keys.insert(k.to_string());
            }
        }
    } else {
        if let Some(s) = ctx.sink {
            sensitive_keys.extend(s.sensitive_response_keys.iter().cloned());
        }
        if !combined_c.is_empty() {
            sensitive_keys.extend(ctx.policy.global_sensitive_keys.iter().cloned());
        }
    }

    let inherited_scope = merge_cell_scope(ctx.used_cells, ctx.origin_scope);
    let needle_map = build_needle_map(ctx.store, ctx.policy, ctx.used_cells);
    let (ancestors, min_exp, min_depth, max_del_depth) = if ctx.used_cells.is_empty() {
        (BTreeSet::new(), None, None, 0)
    } else {
        ctx.store.merged_input_lineage(ctx.used_cells)
    };

    let pairs = match parse_query_pairs(text) {
        Ok(p) => p,
        Err(_) => {
            // Unparseable form response falls back conservatively to text barrier
            return seal_response_text(text, ctx, true);
        }
    };

    let mut out_pairs = Vec::with_capacity(pairs.len());
    for (k, v) in pairs {
        let kl = k.to_ascii_lowercase();
        let k_refl = contains_reflection(&k, &needle_map);
        let out_k = if !k_refl.is_empty() {
            quarantine_reflected(
                &k,
                &k_refl,
                ctx.store,
                src_integrity,
                ctx.origin_scope,
                ctx.owner_agent,
            )?
        } else {
            k
        };

        let v_refl = contains_reflection(&v, &needle_map);
        let out_v = if !v_refl.is_empty() {
            quarantine_reflected(
                &v,
                &v_refl,
                ctx.store,
                src_integrity,
                ctx.origin_scope,
                ctx.owner_agent,
            )?
        } else if sensitive_keys.contains(&kl) && !v.is_empty() {
            let is_cred = is_credential_key(&kl)
                || ctx.used_cells.iter().any(|c| c.kind == CellKind::Secret);
            let domain_c = if !combined_c.is_empty() {
                combined_c.clone()
            } else {
                let mut s = BTreeSet::new();
                s.insert(format!("derived:{kl}"));
                s
            };
            let (roots_f, cks_f, min_budget_f) = merge_lineage(ctx.used_cells);
            let opts = SealOptions {
                label: Label::new(domain_c, src_integrity),
                kind: if is_cred {
                    CellKind::Secret
                } else {
                    CellKind::Data
                },
                scope: if is_cred || !ctx.used_cells.is_empty() {
                    inherited_scope.clone()
                } else {
                    ScopePredicate::top()
                },
                oracle_budget_bits: if is_cred {
                    Some(0)
                } else if !ctx.used_cells.is_empty() {
                    min_budget_f
                } else {
                    None
                },
                root_ids: if !ctx.used_cells.is_empty() {
                    roots_f
                } else {
                    None
                },
                content_keys: if !ctx.used_cells.is_empty() {
                    cks_f
                } else {
                    None
                },
                structural_json: false,
                synthetic_public: false,
                owner_agent: ctx.owner_agent.to_string(),
                parent_id: None,
                ancestor_ids: Some(ancestors.clone()),
                delegation_depth: max_del_depth,
                max_depth: min_depth,
                max_uses: None,
                expires_at: min_exp,
            };
            ctx.store.seal(v.into_bytes(), opts)?.handle
        } else {
            v
        };
        out_pairs.push((out_k, out_v));
    }

    Ok(encode_query_pairs(&out_pairs))
}

/// Apply Invariant I5 reflection barrier to a non-JSON text response body or HTTP header.
pub fn seal_response_text(
    text: &str,
    ctx: &ResponseSealContext<'_>,
    conservative_taint_seal: bool,
) -> Result<String, StoreError> {
    let src_integrity = ctx
        .sink
        .map(|s| s.source_integrity)
        .unwrap_or(Integrity::Untrusted);
    let needle_map = build_needle_map(ctx.store, ctx.policy, ctx.used_cells);
    let reflected = contains_reflection(text, &needle_map);
    if !reflected.is_empty() {
        return quarantine_reflected(
            text,
            &reflected,
            ctx.store,
            src_integrity,
            ctx.origin_scope,
            ctx.owner_agent,
        );
    }

    let mut c_in = BTreeSet::new();
    for c in ctx.used_cells {
        c_in.extend(c.label.confidentiality.iter().cloned());
    }
    let c_src: BTreeSet<String> = ctx
        .sink
        .map(|s| s.source_confidentiality.clone())
        .unwrap_or_default();
    let mut combined_c = c_in.clone();
    combined_c.extend(c_src.iter().cloned());

    let reflecting = ctx.sink.is_some_and(|s| s.reflecting);
    let should_seal = if ctx.policy.is_secrets_only() {
        let has_secret_src = c_src.iter().any(|d| d.starts_with("secret:"));
        !text.is_empty() && (has_secret_src || (reflecting && !c_in.is_empty()))
    } else {
        !text.is_empty()
            && (!c_src.is_empty()
                || (conservative_taint_seal && !combined_c.is_empty())
                || (reflecting && !c_in.is_empty()))
    };

    if should_seal {
        let has_secret = ctx.used_cells.iter().any(|c| c.kind == CellKind::Secret);
        let inherited_scope = merge_cell_scope(ctx.used_cells, ctx.origin_scope);
        let (roots, cks, min_budget) = merge_lineage(ctx.used_cells);
        let (ancestors, min_exp, min_depth, max_del_depth) = if ctx.used_cells.is_empty() {
            (BTreeSet::new(), None, None, 0)
        } else {
            ctx.store.merged_input_lineage(ctx.used_cells)
        };
        let opts = SealOptions {
            label: Label::new(combined_c, src_integrity),
            kind: if has_secret {
                CellKind::Secret
            } else {
                CellKind::Data
            },
            scope: if has_secret || !ctx.used_cells.is_empty() {
                inherited_scope
            } else {
                ScopePredicate::top()
            },
            oracle_budget_bits: if has_secret {
                Some(0)
            } else if !ctx.used_cells.is_empty() {
                min_budget
            } else {
                None
            },
            root_ids: if !ctx.used_cells.is_empty() {
                roots
            } else {
                None
            },
            content_keys: if !ctx.used_cells.is_empty() {
                cks
            } else {
                None
            },
            structural_json: is_json_object_str(text) && !has_secret,
            synthetic_public: false,
            owner_agent: ctx.owner_agent.to_string(),
            parent_id: None,
            ancestor_ids: Some(ancestors),
            delegation_depth: max_del_depth,
            max_depth: min_depth,
            max_uses: None,
            expires_at: min_exp,
        };
        return Ok(ctx.store.seal(text.as_bytes().to_vec(), opts)?.handle);
    }

    Ok(text.to_string())
}

/// Helper: take the last `max_chars` Unicode scalar values of `s`.
fn tail_chars(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars {
        return s.to_string();
    }
    s.chars().skip(total - max_chars).collect()
}

/// Helper: split `s` into `(first_n_chars, rest)` safely on char boundary.
fn split_at_char(s: &str, n_chars: usize) -> (&str, &str) {
    match s.char_indices().nth(n_chars) {
        Some((byte_idx, _)) => (&s[..byte_idx], &s[byte_idx..]),
        None => (s, ""),
    }
}

/// Bounded-memory sliding-window reflection barrier for chunked HTTP and SSE streams.
///
/// Prevents split-boundary reflection evasion (e.g., echoing a secret 1–4 bytes per HTTP chunk
/// or across separate SSE `data:` frames, including Base64 mod-3 offset, URL-encoded, hex,
/// reversed, case-folded, and delimiter-interleaved encodings).
pub struct StreamingReflectionGuard<'a> {
    store: &'a SealedStore,
    origin_scope: Option<ScopePredicate>,
    owner_agent: String,
    sse: bool,
    src_integrity: Integrity,
    needle_map: Vec<NeedleEntry>,
    pub holdback_chars: usize,

    history_tail: String,
    pending: String,

    sse_line_buf: String,
    sse_pending_events: Vec<(String, String)>, // (raw_event, data_payload)
    sse_payload_tail: String,

    pub quarantined: bool,
    pub quarantine_handle: Option<String>,
    pub matched_cells: Vec<SealedCell>,
    quarantine_emitted: bool,
}

impl<'a> StreamingReflectionGuard<'a> {
    pub fn new(ctx: &ResponseSealContext<'a>, sse: bool, min_holdback: usize) -> Self {
        let src_integrity = ctx
            .sink
            .map(|s| s.source_integrity)
            .unwrap_or(Integrity::Untrusted);
        let needle_map = build_needle_map(ctx.store, ctx.policy, ctx.used_cells);

        let mut max_secret_chars = 0usize;
        for entry in &needle_map {
            max_secret_chars = max_secret_chars.max(entry.raw_text.chars().count());
            for n in &entry.needles {
                max_secret_chars = max_secret_chars.max(n.chars().count());
            }
        }
        // Covers raw, Base64 (4/3x), hex (2x), URL-encoded (3x), and 1-char interleaved (2x+)
        let holdback_chars = min_holdback.max(max_secret_chars * 4 + 64);

        Self {
            store: ctx.store,
            origin_scope: ctx.origin_scope.cloned(),
            owner_agent: ctx.owner_agent.to_string(),
            sse,
            src_integrity,
            needle_map,
            holdback_chars,
            history_tail: String::new(),
            pending: String::new(),
            sse_line_buf: String::new(),
            sse_pending_events: Vec::new(),
            sse_payload_tail: String::new(),
            quarantined: false,
            quarantine_handle: None,
            matched_cells: Vec::new(),
            quarantine_emitted: false,
        }
    }

    fn trigger_quarantine(
        &mut self,
        matched: Vec<SealedCell>,
        sample_text: &str,
    ) -> Result<String, StoreError> {
        self.quarantined = true;
        self.matched_cells = matched.clone();
        self.pending.clear();
        self.sse_pending_events.clear();
        self.sse_line_buf.clear();

        if self.quarantine_handle.is_none() {
            let handle = quarantine_reflected(
                sample_text,
                &matched,
                self.store,
                self.src_integrity,
                self.origin_scope.as_ref(),
                &self.owner_agent,
            )?;
            self.quarantine_handle = Some(handle);
        }

        if !self.quarantine_emitted {
            self.quarantine_emitted = true;
            let h = self.quarantine_handle.as_deref().unwrap_or("");
            if self.sse {
                return Ok(format!("event: veilcap_quarantine\ndata: {h}\n\n"));
            }
            return Ok(h.to_string());
        }
        Ok(String::new())
    }

    fn extract_sse_data_lines(raw_event: &str) -> String {
        let mut data_lines = Vec::new();
        for line in raw_event.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                let val = rest.strip_prefix(' ').unwrap_or(rest);
                data_lines.push(val);
            }
        }
        data_lines.join("\n")
    }

    fn feed_sse(&mut self, chunk: &str) -> Result<String, StoreError> {
        self.sse_line_buf.push_str(chunk);

        loop {
            let nn = self.sse_line_buf.find("\n\n");
            let rnrn = self.sse_line_buf.find("\r\n\r\n");
            let found = match (nn, rnrn) {
                (Some(a), Some(b)) if b < a => Some((b, 4)),
                (Some(a), _) => Some((a, 2)),
                (None, Some(b)) => Some((b, 4)),
                (None, None) => None,
            };
            let Some((sep_idx, sep_len)) = found else {
                break;
            };
            let raw_event = self.sse_line_buf[..sep_idx + sep_len].to_string();
            self.sse_line_buf.drain(..sep_idx + sep_len);
            let payload = Self::extract_sse_data_lines(&raw_event);
            self.sse_pending_events.push((raw_event, payload));
        }

        // Check raw accumulated window + rolling tail
        let mut raw_window = String::from(&self.history_tail);
        for (ev, _) in &self.sse_pending_events {
            raw_window.push_str(ev);
        }
        raw_window.push_str(&self.sse_line_buf);
        let hit = contains_reflection(&raw_window, &self.needle_map);
        if !hit.is_empty() {
            return self.trigger_quarantine(hit, &raw_window);
        }

        // Check de-framed SSE payload concatenation (catches 1-4 byte per-event SSE splitting!)
        let partial_payload = Self::extract_sse_data_lines(&self.sse_line_buf);
        let mut payload_window = String::from(&self.sse_payload_tail);
        for (_, p) in &self.sse_pending_events {
            payload_window.push_str(p);
        }
        payload_window.push_str(&partial_payload);
        let hit_sse = contains_reflection(&payload_window, &self.needle_map);
        if !hit_sse.is_empty() {
            return self.trigger_quarantine(hit_sse, &payload_window);
        }

        // Release oldest SSE events ONLY while remaining buffered de-framed payload >= holdback_chars
        let mut total_pending_payload: usize = self
            .sse_pending_events
            .iter()
            .map(|(_, p)| p.chars().count())
            .sum();
        let mut emitted = String::new();
        while !self.sse_pending_events.is_empty() {
            let first_len = self.sse_pending_events[0].1.chars().count();
            if total_pending_payload.saturating_sub(first_len) < self.holdback_chars {
                break;
            }
            let (raw_ev, pl) = self.sse_pending_events.remove(0);
            total_pending_payload -= first_len;
            emitted.push_str(&raw_ev);
            self.history_tail.push_str(&raw_ev);
            self.history_tail = tail_chars(&self.history_tail, self.holdback_chars);
            self.sse_payload_tail.push_str(&pl);
            self.sse_payload_tail = tail_chars(&self.sse_payload_tail, self.holdback_chars);
        }
        Ok(emitted)
    }

    /// Process a raw byte chunk from an upstream stream.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<String, StoreError> {
        let text = String::from_utf8_lossy(chunk);
        self.feed_str(&text)
    }

    /// Process a UTF-8 string chunk from an upstream stream.
    pub fn feed_str(&mut self, chunk: &str) -> Result<String, StoreError> {
        if chunk.is_empty() || self.quarantined {
            return Ok(String::new());
        }
        if self.needle_map.is_empty() {
            return Ok(chunk.to_string());
        }
        if self.sse {
            return self.feed_sse(chunk);
        }

        self.pending.push_str(chunk);
        let mut window = String::with_capacity(self.history_tail.len() + self.pending.len());
        window.push_str(&self.history_tail);
        window.push_str(&self.pending);

        let hit = contains_reflection(&window, &self.needle_map);
        if !hit.is_empty() {
            return self.trigger_quarantine(hit, &window);
        }

        let pending_chars = self.pending.chars().count();
        if pending_chars <= self.holdback_chars {
            return Ok(String::new());
        }

        let release_chars = pending_chars - self.holdback_chars;
        let (safe_prefix, rest) = split_at_char(&self.pending, release_chars);
        let safe_out = safe_prefix.to_string();
        self.pending = rest.to_string();

        self.history_tail.push_str(&safe_out);
        self.history_tail = tail_chars(&self.history_tail, self.holdback_chars);
        Ok(safe_out)
    }

    /// Flush the remaining buffered holdback at stream EOF after a final boundary scan.
    pub fn finish(&mut self) -> Result<String, StoreError> {
        if self.quarantined {
            return Ok(String::new());
        }
        if self.needle_map.is_empty() {
            return Ok(std::mem::take(&mut self.pending));
        }

        if self.sse {
            let mut raw_window = String::from(&self.history_tail);
            for (ev, _) in &self.sse_pending_events {
                raw_window.push_str(ev);
            }
            raw_window.push_str(&self.sse_line_buf);
            let hit = contains_reflection(&raw_window, &self.needle_map);
            if !hit.is_empty() {
                return self.trigger_quarantine(hit, &raw_window);
            }

            let partial_payload = Self::extract_sse_data_lines(&self.sse_line_buf);
            let mut payload_window = String::from(&self.sse_payload_tail);
            for (_, p) in &self.sse_pending_events {
                payload_window.push_str(p);
            }
            payload_window.push_str(&partial_payload);
            let hit_sse = contains_reflection(&payload_window, &self.needle_map);
            if !hit_sse.is_empty() {
                return self.trigger_quarantine(hit_sse, &payload_window);
            }

            let mut out = String::new();
            for (ev, _) in self.sse_pending_events.drain(..) {
                out.push_str(&ev);
            }
            out.push_str(&std::mem::take(&mut self.sse_line_buf));
            return Ok(out);
        }

        let mut window = String::with_capacity(self.history_tail.len() + self.pending.len());
        window.push_str(&self.history_tail);
        window.push_str(&self.pending);
        let hit = contains_reflection(&window, &self.needle_map);
        if !hit.is_empty() {
            return self.trigger_quarantine(hit, &window);
        }

        Ok(std::mem::take(&mut self.pending))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::DEFAULT_AGENT_ID;

    #[test]
    fn detects_all_three_base64_mod3_phases_and_encodings() {
        let store = SealedStore::new().unwrap();
        let secret_val = "sk_live_AlphaBravoCharlie999";
        let cell = store
            .register_secret(secret_val, "secret:stripe", ScopePredicate::top())
            .unwrap();
        let policy = Policy::default();
        let needles = build_needle_map(&store, &policy, std::slice::from_ref(&cell));

        // Base64 with 0, 1, and 2 prefix bytes (mod-3 alignment phases)
        for prefix in ["", "A", "AB"] {
            let embedded = B64_STANDARD.encode(format!("{prefix}{secret_val}ZZZ"));
            let hits = contains_reflection(&format!("resp={embedded}"), &needles);
            assert_eq!(hits.len(), 1, "missed b64 mod-3 phase for prefix={prefix:?}");
        }
        // Hex, reversed, URL-encoded, delimiter-interleaved
        assert_eq!(
            contains_reflection(&hex::encode(secret_val), &needles).len(),
            1
        );
        assert_eq!(
            contains_reflection(&reverse_chars(secret_val), &needles).len(),
            1
        );
        assert_eq!(
            contains_reflection(&percent_encode(secret_val), &needles).len(),
            1
        );
        let interleaved: String = secret_val
            .chars()
            .map(|c| format!("{c}-"))
            .collect();
        assert_eq!(contains_reflection(&interleaved, &needles).len(), 1);
    }

    #[test]
    fn streaming_guard_blocks_2byte_chunks_and_sse_frames() {
        let store = SealedStore::new().unwrap();
        let secret_val = "ghp_StreamSecretToken1234567890";
        let cell = store
            .register_secret(secret_val, "secret:github", ScopePredicate::top())
            .unwrap();
        let policy = Policy::default();

        let ctx = ResponseSealContext {
            store: &store,
            policy: &policy,
            sink: None,
            used_cells: std::slice::from_ref(&cell),
            origin_scope: None,
            owner_agent: DEFAULT_AGENT_ID,
        };

        // 2-byte chunked HTTP reflection
        let mut guard = StreamingReflectionGuard::new(&ctx, false, 64);
        let stream_data = format!("hello benign prefix ... {secret_val} ... suffix");
        let mut out = String::new();
        for chunk in stream_data.as_bytes().chunks(2) {
            out.push_str(&guard.feed(chunk).unwrap());
        }
        out.push_str(&guard.finish().unwrap());
        assert!(guard.quarantined);
        assert!(!out.contains(secret_val));
        assert!(out.contains("veil_sec_"));

        // 3-byte per-event SSE reflection
        let mut sse_guard = StreamingReflectionGuard::new(&ctx, true, 64);
        let mut sse_out = String::new();
        for chunk in secret_val.as_bytes().chunks(3) {
            let frame = format!("data: {}\n\n", std::str::from_utf8(chunk).unwrap());
            sse_out.push_str(&sse_guard.feed_str(&frame).unwrap());
        }
        sse_out.push_str(&sse_guard.finish().unwrap());
        assert!(sse_guard.quarantined);
        assert!(!sse_out.contains(secret_val));
        assert!(sse_out.contains("event: veilcap_quarantine"));
    }
}
