//! Sealed Capability Store Sigma: non-materializable HMAC handles, constant-time verification,
//! DAG delegation lineage, cascading revocation, atomic use counters, and oracle budget ledger.

use crate::canonical::parse_canonical_json;
use crate::lattice::{CellKind, Integrity, Label, ScopePredicate};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Default root principal agent identifier.
pub const DEFAULT_AGENT_ID: &str = "root";

/// Fixed length of a canonical VeilCap handle: `veil_{sec|dat}_{12hex}_{16hex}` (38 ASCII bytes).
pub const HANDLE_LEN: usize = 38;

/// Store errors (guaranteed to never contain raw secret bytes).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StoreError {
    #[error("malformed handle token")]
    MalformedHandle,
    #[error("forged handle MAC for id={cell_id}")]
    ForgedMac { cell_id: String },
    #[error("unknown or expired handle id={cell_id}")]
    UnknownHandle { cell_id: String },
    #[error("oracle budget error: {0}")]
    OracleBudget(String),
    #[error("[{code}] {message}")]
    Delegation { code: &'static str, message: String },
    #[error("combinator error: {0}")]
    Combinator(String),
    #[error("RNG error: {0}")]
    Rng(String),
}

impl StoreError {
    pub fn delegation(code: &'static str, message: impl Into<String>) -> Self {
        Self::Delegation {
            code,
            message: message.into(),
        }
    }

    pub fn code(&self) -> Option<&'static str> {
        match self {
            StoreError::Delegation { code, .. } => Some(code),
            _ => None,
        }
    }
}

/// Parsed components of a syntactically valid VeilCap handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHandle<'a> {
    pub full: &'a str,
    pub kind: CellKind,
    pub cell_id: &'a str,
    pub mac_hex: &'a str,
}

#[inline]
fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// Strictly match an entire string against `^veil_(sec|dat)_([0-9a-f]{12})_([0-9a-f]{16})$`.
pub fn parse_handle(token: &str) -> Option<ParsedHandle<'_>> {
    let bytes = token.as_bytes();
    if bytes.len() != HANDLE_LEN {
        return None;
    }
    if &bytes[0..5] != b"veil_" {
        return None;
    }
    let kind = match &bytes[5..9] {
        b"sec_" => CellKind::Secret,
        b"dat_" => CellKind::Data,
        _ => return None,
    };
    if bytes[21] != b'_' {
        return None;
    }
    if !bytes[9..21].iter().all(|&b| is_lower_hex(b)) {
        return None;
    }
    if !bytes[22..38].iter().all(|&b| is_lower_hex(b)) {
        return None;
    }
    Some(ParsedHandle {
        full: token,
        kind,
        cell_id: &token[9..21],
        mac_hex: &token[22..38],
    })
}

/// Find all non-overlapping handle-shaped substrings in `text`, returning `(start, end, slice)`.
pub fn find_handle_spans(text: &str) -> Vec<(usize, usize, &str)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + HANDLE_LEN <= bytes.len() {
        if &bytes[i..i + 5] == b"veil_" {
            if let Some(candidate) = text.get(i..i + HANDLE_LEN) {
                if parse_handle(candidate).is_some() {
                    out.push((i, i + HANDLE_LEN, candidate));
                    i += HANDLE_LEN;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// Return all handle-shaped tokens embedded in `text` (preserving order).
pub fn find_handles_in_text(text: &str) -> Vec<String> {
    find_handle_spans(text)
        .into_iter()
        .map(|(_, _, s)| s.to_string())
        .collect()
}

/// Return `true` if `text` contains any handle-shaped token.
#[inline]
pub fn contains_handle(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + HANDLE_LEN <= bytes.len() {
        if &bytes[i..i + 5] == b"veil_" {
            if let Some(candidate) = text.get(i..i + HANDLE_LEN) {
                if parse_handle(candidate).is_some() {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Validate principal agent ID against `^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`.
pub fn validate_agent_id(agent_id: &str) -> Result<&str, StoreError> {
    let bytes = agent_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(StoreError::delegation(
            "I7_INVALID_AGENT_ID",
            format!("invalid agent_id length: {}", bytes.len()),
        ));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(StoreError::delegation(
            "I7_INVALID_AGENT_ID",
            format!("invalid agent_id: {agent_id:?}"),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(StoreError::delegation(
            "I7_INVALID_AGENT_ID",
            format!("invalid agent_id: {agent_id:?}"),
        ));
    }
    Ok(agent_id)
}

/// Internal sealed cell stored exclusively inside the VeilCap Broker TCB.
///
/// Raw bytes are held in [`Zeroizing<Vec<u8>>`] and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct SealedCell {
    pub handle: String,
    pub cell_id: String,
    value: Zeroizing<Vec<u8>>,
    pub label: Label,
    pub kind: CellKind,
    pub scope: ScopePredicate,
    pub oracle_budget_bits: u32,
    pub root_ids: BTreeSet<String>,
    pub content_keys: BTreeSet<String>,
    /// Only Broker-sealed JSON objects/blobs may be projected; concat/template outputs are non-structural.
    pub structural_json: bool,
    /// True for cells synthesized purely from Plane-U public literals (cannot be promoted to Secret/confidential).
    pub synthetic_public: bool,
    // Cross-Agent Delegation & DAG Lineage:
    pub owner_agent: String,
    pub parent_id: Option<String>,
    pub ancestor_ids: BTreeSet<String>,
    ancestor_weights: BTreeMap<String, u64>,
    pub delegation_depth: u32,
    pub max_depth: Option<u32>,
    pub max_uses: Option<u64>,
    pub uses_consumed: u64,
    pub expires_at: Option<f64>,
    pub revoked: bool,
}

impl fmt::Debug for SealedCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedCell")
            .field("handle", &self.handle)
            .field("cell_id", &self.cell_id)
            .field("value", &"[REDACTED]")
            .field("label", &self.label)
            .field("kind", &self.kind)
            .field("scope", &self.scope)
            .field("oracle_budget_bits", &self.oracle_budget_bits)
            .field("owner_agent", &self.owner_agent)
            .field("delegation_depth", &self.delegation_depth)
            .field("max_uses", &self.max_uses)
            .field("uses_consumed", &self.uses_consumed)
            .field("revoked", &self.revoked)
            .finish()
    }
}

impl SealedCell {
    /// Access raw sealed bytes (TCB-internal use only; never return to Plane U).
    #[inline]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.value
    }

    /// Decode raw sealed bytes as strict UTF-8 (TCB-internal use only).
    pub fn as_text(&self) -> Result<&str, StoreError> {
        std::str::from_utf8(&self.value)
            .map_err(|_| StoreError::Combinator("sealed cell bytes are not valid UTF-8".to_string()))
    }
}

/// Parameters for sealing a value into [`SealedStore`].
#[derive(Debug, Clone)]
pub struct SealOptions {
    pub label: Label,
    pub kind: CellKind,
    pub scope: ScopePredicate,
    pub oracle_budget_bits: Option<u32>,
    pub root_ids: Option<BTreeSet<String>>,
    pub content_keys: Option<BTreeSet<String>>,
    pub structural_json: bool,
    pub synthetic_public: bool,
    pub owner_agent: String,
    pub parent_id: Option<String>,
    pub ancestor_ids: Option<BTreeSet<String>>,
    pub delegation_depth: u32,
    pub max_depth: Option<u32>,
    pub max_uses: Option<u64>,
    pub expires_at: Option<f64>,
}

impl SealOptions {
    pub fn secret(domain: impl Into<String>, scope: ScopePredicate) -> Self {
        Self {
            label: Label::secret(domain),
            kind: CellKind::Secret,
            scope,
            oracle_budget_bits: Some(0),
            root_ids: None,
            content_keys: None,
            structural_json: false,
            synthetic_public: false,
            owner_agent: DEFAULT_AGENT_ID.to_string(),
            parent_id: None,
            ancestor_ids: None,
            delegation_depth: 0,
            max_depth: None,
            max_uses: None,
            expires_at: None,
        }
    }

    pub fn data(label: Label, scope: ScopePredicate) -> Self {
        Self {
            label,
            kind: CellKind::Data,
            scope,
            oracle_budget_bits: None,
            root_ids: None,
            content_keys: None,
            structural_json: false,
            synthetic_public: false,
            owner_agent: DEFAULT_AGENT_ID.to_string(),
            parent_id: None,
            ancestor_ids: None,
            delegation_depth: 0,
            max_depth: None,
            max_uses: None,
            expires_at: None,
        }
    }
}

/// Parameters for delegating an attenuated child handle to another agent.
#[derive(Debug, Clone)]
pub struct DelegateOptions {
    pub from_agent: String,
    pub to_agent: String,
    pub requested_scope: Option<ScopePredicate>,
    pub extra_confidentiality: BTreeSet<String>,
    pub requested_confidentiality: Option<BTreeSet<String>>,
    pub requested_kind: Option<CellKind>,
    pub max_uses: Option<u64>,
    pub ttl_seconds: Option<f64>,
    pub max_depth: Option<u32>,
    pub oracle_budget_bits: Option<u32>,
    pub context_integrity: Integrity,
}

impl DelegateOptions {
    pub fn new(from_agent: impl Into<String>, to_agent: impl Into<String>) -> Self {
        Self {
            from_agent: from_agent.into(),
            to_agent: to_agent.into(),
            requested_scope: None,
            extra_confidentiality: BTreeSet::new(),
            requested_confidentiality: None,
            requested_kind: None,
            max_uses: None,
            ttl_seconds: None,
            max_depth: None,
            oracle_budget_bits: None,
            context_integrity: Integrity::Trusted,
        }
    }
}

struct StoreInner {
    cells_by_id: BTreeMap<String, SealedCell>,
    children_by_id: BTreeMap<String, BTreeSet<String>>,
    content_oracle_budget: BTreeMap<String, u32>,
    domain_oracle_budget: BTreeMap<String, u32>,
}

/// Cryptographic session-scoped capability store Sigma with DAG attenuation,
/// constant-time HMAC verification, atomic use counters, and oracle budget ledgers.
pub struct SealedStore {
    session_id: String,
    key: Zeroizing<[u8; 32]>,
    default_data_budget_bits: u32,
    domain_session_budget_bits: u32,
    clock: Arc<dyn Fn() -> f64 + Send + Sync>,
    inner: Mutex<StoreInner>,
}

impl fmt::Debug for SealedStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedStore")
            .field("session_id", &self.session_id)
            .field("key", &"[REDACTED]")
            .field("default_data_budget_bits", &self.default_data_budget_bits)
            .field("domain_session_budget_bits", &self.domain_session_budget_bits)
            .finish()
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], StoreError> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| StoreError::Rng(e.to_string()))?;
    Ok(buf)
}

impl SealedStore {
    /// Create a new store with an OS-CSPRNG 256-bit session key and monotonic clock.
    pub fn new() -> Result<Self, StoreError> {
        let sid_bytes = random_bytes::<8>()?;
        let key = random_bytes::<32>()?;
        let start = Instant::now();
        let clock: Arc<dyn Fn() -> f64 + Send + Sync> =
            Arc::new(move || start.elapsed().as_secs_f64());
        Ok(Self::with_config(hex::encode(sid_bytes), key, 4, 8, clock))
    }

    /// Create a store with explicit session ID, 32-byte key, oracle budgets, and injectable clock.
    pub fn with_config(
        session_id: String,
        session_key: [u8; 32],
        default_data_budget_bits: u32,
        domain_session_budget_bits: u32,
        clock: Arc<dyn Fn() -> f64 + Send + Sync>,
    ) -> Self {
        Self {
            session_id,
            key: Zeroizing::new(session_key),
            default_data_budget_bits,
            domain_session_budget_bits,
            clock,
            inner: Mutex::new(StoreInner {
                cells_by_id: BTreeMap::new(),
                children_by_id: BTreeMap::new(),
                content_oracle_budget: BTreeMap::new(),
                domain_oracle_budget: BTreeMap::new(),
            }),
        }
    }

    pub(crate) fn provenance_ledger(&self) -> crate::provenance::ProvenanceLedger {
        crate::provenance::ProvenanceLedger::new(&self.session_id, *self.key)
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Compute 16-hex-char (64-bit) truncated HMAC-SHA256 bound to `(kind, cell_id, session_id, owner_agent)`.
    fn compute_mac(&self, kind: CellKind, cell_id: &str, owner_agent: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.key[..]).expect("HMAC accepts any key length");
        mac.update(kind.as_str().as_bytes());
        mac.update(b"|");
        mac.update(cell_id.as_bytes());
        mac.update(b"|");
        mac.update(self.session_id.as_bytes());
        mac.update(b"|");
        mac.update(owner_agent.as_bytes());
        let tag = mac.finalize().into_bytes();
        hex::encode(&tag[..8]) // 8 bytes == 16 lowercase hex chars
    }

    /// Constant-time comparison of two 16-hex MAC strings.
    #[inline]
    fn ct_eq_mac(a: &str, b: &str) -> bool {
        a.as_bytes().ct_eq(b.as_bytes()).into()
    }

    fn content_key(&self, raw: &[u8], domains: &BTreeSet<String>) -> String {
        let dom_tag: String = domains.iter().cloned().collect::<Vec<_>>().join(",");
        let mut mac =
            HmacSha256::new_from_slice(&self.key[..]).expect("HMAC accepts any key length");
        mac.update(b"content|");
        mac.update(dom_tag.as_bytes());
        mac.update(b"|");
        mac.update(raw);
        let tag = mac.finalize().into_bytes();
        hex::encode(&tag[..12]) // 24 lowercase hex chars
    }

    fn lineage_weights(cell: &SealedCell) -> BTreeMap<String, u64> {
        let mut weights = BTreeMap::new();
        for aid in &cell.ancestor_ids {
            let w = cell.ancestor_weights.get(aid).copied().unwrap_or(1).max(1);
            weights.insert(aid.clone(), w);
        }
        let self_w = weights.get(&cell.cell_id).copied().unwrap_or(1).max(1);
        weights.insert(cell.cell_id.clone(), self_w);
        weights
    }

    fn check_weights_against_uses(
        inner: &StoreInner,
        weights: &BTreeMap<String, u64>,
    ) -> Result<(), StoreError> {
        for (cid, &weight) in weights {
            if let Some(c) = inner.cells_by_id.get(cid) {
                if let Some(max_u) = c.max_uses {
                    if c.uses_consumed.saturating_add(weight) > max_u {
                        return Err(StoreError::delegation(
                            "I7_USES_EXHAUSTED",
                            format!(
                                "capability {cid} has exhausted max_uses ({}+{weight}/{max_u})",
                                c.uses_consumed
                            ),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn effective_expiry(inner: &StoreInner, cell: &SealedCell) -> Option<f64> {
        let mut min_exp: Option<f64> = None;
        for cid in Self::lineage_weights(cell).into_keys() {
            if let Some(exp) = inner.cells_by_id.get(&cid).and_then(|c| c.expires_at) {
                min_exp = Some(match min_exp {
                    Some(cur) if cur <= exp => cur,
                    _ => exp,
                });
            }
        }
        min_exp
    }

    fn effective_remaining_uses(inner: &StoreInner, cell: &SealedCell) -> Option<u64> {
        let mut min_rem: Option<u64> = None;
        for (cid, weight) in Self::lineage_weights(cell) {
            if let Some(c) = inner.cells_by_id.get(&cid) {
                if let Some(max_u) = c.max_uses {
                    let rem = max_u.saturating_sub(c.uses_consumed) / weight.max(1);
                    min_rem = Some(match min_rem {
                        Some(cur) => cur.min(rem),
                        None => rem,
                    });
                }
            }
        }
        min_rem
    }

    fn effective_oracle_budget(&self, inner: &StoreInner, cell: &SealedCell) -> u32 {
        if cell.kind == CellKind::Secret {
            return 0;
        }
        let mut min_b = cell.oracle_budget_bits;
        for cid in cell.ancestor_ids.union(&cell.root_ids) {
            if let Some(c) = inner.cells_by_id.get(cid) {
                min_b = min_b.min(c.oracle_budget_bits);
            }
        }
        for ck in &cell.content_keys {
            min_b = min_b.min(*inner.content_oracle_budget.get(ck).unwrap_or(&0));
        }
        for dom in &cell.label.confidentiality {
            min_b = min_b.min(
                *inner
                    .domain_oracle_budget
                    .get(dom)
                    .unwrap_or(&self.domain_session_budget_bits),
            );
        }
        min_b
    }

    fn check_lifecycle(&self, inner: &StoreInner, cell: &SealedCell) -> Result<(), StoreError> {
        let now = (self.clock)();
        for (cid, weight) in Self::lineage_weights(cell) {
            let Some(c) = inner.cells_by_id.get(&cid) else {
                continue;
            };
            let who = if cid == cell.cell_id {
                "self".to_string()
            } else {
                format!("ancestor {cid}")
            };
            if c.revoked {
                return Err(StoreError::delegation(
                    "I7_HANDLE_REVOKED",
                    format!("handle {} invalidated by revoked {who}", cell.cell_id),
                ));
            }
            if let Some(exp) = c.expires_at {
                if now >= exp {
                    return Err(StoreError::delegation(
                        "I7_HANDLE_EXPIRED",
                        format!("handle {} expired via {who}", cell.cell_id),
                    ));
                }
            }
            if let Some(max_u) = c.max_uses {
                if c.uses_consumed.saturating_add(weight) > max_u {
                    return Err(StoreError::delegation(
                        "I7_USES_EXHAUSTED",
                        format!(
                            "handle {} exhausted max_uses via {who} ({}/{max_u})",
                            cell.cell_id, c.uses_consumed
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn ensure_ledgers(
        &self,
        inner: &mut StoreInner,
        content_keys: &BTreeSet<String>,
        domains: &BTreeSet<String>,
        initial_budget: u32,
    ) -> u32 {
        if domains.is_empty() {
            return initial_budget;
        }
        for ck in content_keys {
            inner
                .content_oracle_budget
                .entry(ck.clone())
                .or_insert(self.default_data_budget_bits);
        }
        for dom in domains {
            inner
                .domain_oracle_budget
                .entry(dom.clone())
                .or_insert(self.domain_session_budget_bits);
        }
        let mut eff = initial_budget;
        for ck in content_keys {
            eff = eff.min(inner.content_oracle_budget[ck]);
        }
        for dom in domains {
            eff = eff.min(inner.domain_oracle_budget[dom]);
        }
        eff
    }

    fn consume_oracle_bits_locked(
        &self,
        inner: &mut StoreInner,
        cell_id: &str,
        cost_bits: u32,
    ) -> Result<(), StoreError> {
        let cell = inner
            .cells_by_id
            .get(cell_id)
            .cloned()
            .ok_or_else(|| StoreError::UnknownHandle {
                cell_id: cell_id.to_string(),
            })?;
        if cell.kind == CellKind::Secret {
            return Err(StoreError::OracleBudget(
                "oracle inspection strictly forbidden on Secret cells (B_oracle=0)".to_string(),
            ));
        }

        let mut budget_cell_ids = cell.root_ids.clone();
        budget_cell_ids.extend(cell.ancestor_ids.iter().cloned());
        budget_cell_ids.insert(cell.cell_id.clone());

        for cid in &budget_cell_ids {
            if let Some(c) = inner.cells_by_id.get(cid) {
                if c.oracle_budget_bits < cost_bits {
                    return Err(StoreError::OracleBudget(format!(
                        "oracle bit budget exhausted for lineage cell {cid} (remaining={})",
                        c.oracle_budget_bits
                    )));
                }
            }
        }
        for ck in &cell.content_keys {
            let rem = *inner.content_oracle_budget.get(ck).unwrap_or(&0);
            if rem < cost_bits {
                return Err(StoreError::OracleBudget(format!(
                    "content-addressed oracle bit budget exhausted (remaining={rem})"
                )));
            }
        }
        for dom in &cell.label.confidentiality {
            let rem = *inner
                .domain_oracle_budget
                .get(dom)
                .unwrap_or(&self.domain_session_budget_bits);
            if rem < cost_bits {
                return Err(StoreError::OracleBudget(format!(
                    "domain oracle bit budget exhausted for domain {dom:?} (remaining={rem})"
                )));
            }
        }

        // Atomic deduction across full DAG lineage, content ledger, and domain ledger
        for cid in &budget_cell_ids {
            if let Some(c) = inner.cells_by_id.get_mut(cid) {
                c.oracle_budget_bits -= cost_bits;
            }
        }
        for ck in &cell.content_keys {
            if let Some(v) = inner.content_oracle_budget.get_mut(ck) {
                *v -= cost_bits;
            }
        }
        for dom in &cell.label.confidentiality {
            let entry = inner
                .domain_oracle_budget
                .entry(dom.clone())
                .or_insert(self.domain_session_budget_bits);
            *entry -= cost_bits;
        }

        if let Some(updated_cell) = inner.cells_by_id.get(&cell.cell_id).cloned() {
            let eff = self.effective_oracle_budget(inner, &updated_cell);
            if let Some(c) = inner.cells_by_id.get_mut(&cell.cell_id) {
                c.oracle_budget_bits = eff;
            }
        }
        Ok(())
    }

    fn seal_locked(
        &self,
        inner: &mut StoreInner,
        raw: Vec<u8>,
        opts: SealOptions,
    ) -> Result<SealedCell, StoreError> {
        self.seal_locked_with_weights(inner, raw, opts, BTreeMap::new())
    }

    fn seal_locked_with_weights(
        &self,
        inner: &mut StoreInner,
        raw: Vec<u8>,
        opts: SealOptions,
        mut ancestor_weights: BTreeMap<String, u64>,
    ) -> Result<SealedCell, StoreError> {
        let owner = validate_agent_id(&opts.owner_agent)?.to_string();
        let cell_id = loop {
            let id = hex::encode(random_bytes::<6>()?);
            if !inner.cells_by_id.contains_key(&id) {
                break id;
            }
        };
        let mac = self.compute_mac(opts.kind, &cell_id, &owner);
        let handle = format!("veil_{}_{}_{}", opts.kind.as_str(), cell_id, mac);

        let mut cks = opts.content_keys.unwrap_or_default();
        if !opts.label.confidentiality.is_empty() && !opts.synthetic_public {
            let ck_self = self.content_key(&raw, &opts.label.confidentiality);
            cks.insert(ck_self);
        }

        let budget = if opts.kind == CellKind::Secret {
            if opts.parent_id.is_none() && !opts.synthetic_public {
                for ck in &cks {
                    inner.content_oracle_budget.insert(ck.clone(), 0);
                }
            }
            0
        } else {
            let req_budget = opts
                .oracle_budget_bits
                .unwrap_or(self.default_data_budget_bits);
            self.ensure_ledgers(inner, &cks, &opts.label.confidentiality, req_budget)
        };

        let roots = opts.root_ids.filter(|r| !r.is_empty()).unwrap_or_else(|| {
            let mut s = BTreeSet::new();
            s.insert(cell_id.clone());
            s
        });
        let mut ancestors = opts.ancestor_ids.unwrap_or_default();
        if let Some(ref pid) = opts.parent_id {
            ancestors.insert(pid.clone());
        }
        for aid in &ancestors {
            ancestor_weights.entry(aid.clone()).or_insert(1);
        }

        let cell = SealedCell {
            handle: handle.clone(),
            cell_id: cell_id.clone(),
            value: Zeroizing::new(raw),
            label: opts.label,
            kind: opts.kind,
            scope: opts.scope,
            oracle_budget_bits: budget,
            root_ids: roots,
            content_keys: cks,
            structural_json: opts.structural_json,
            synthetic_public: opts.synthetic_public,
            owner_agent: owner,
            parent_id: opts.parent_id,
            ancestor_ids: ancestors.clone(),
            ancestor_weights,
            delegation_depth: opts.delegation_depth,
            max_depth: opts.max_depth,
            max_uses: opts.max_uses,
            uses_consumed: 0,
            expires_at: opts.expires_at,
            revoked: false,
        };

        inner.cells_by_id.insert(cell_id.clone(), cell.clone());
        for aid in ancestors {
            inner
                .children_by_id
                .entry(aid)
                .or_default()
                .insert(cell_id.clone());
        }
        Ok(cell)
    }

    /// Seal raw bytes into the store and return the opaque [`SealedCell`].
    pub fn seal(&self, raw: impl Into<Vec<u8>>, opts: SealOptions) -> Result<SealedCell, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        self.seal_locked(&mut inner, raw.into(), opts)
    }

    /// Convenience helper to seal a UTF-8 secret with a domain and scope.
    pub fn register_secret(
        &self,
        raw_value: &str,
        domain: impl Into<String>,
        scope: ScopePredicate,
    ) -> Result<SealedCell, StoreError> {
        self.seal(raw_value.as_bytes().to_vec(), SealOptions::secret(domain, scope))
    }

    fn verify_and_get_locked(
        &self,
        inner: &StoreInner,
        handle: &str,
        agent_id: &str,
    ) -> Result<SealedCell, StoreError> {
        let parsed = parse_handle(handle).ok_or(StoreError::MalformedHandle)?;

        if let Some(cell) = inner.cells_by_id.get(parsed.cell_id) {
            let owner_expected_mac = self.compute_mac(cell.kind, parsed.cell_id, &cell.owner_agent);
            if !Self::ct_eq_mac(parsed.mac_hex, &owner_expected_mac) || parsed.kind != cell.kind {
                return Err(StoreError::ForgedMac {
                    cell_id: parsed.cell_id.to_string(),
                });
            }
            if cell.owner_agent != agent_id {
                return Err(StoreError::delegation(
                    "I7_OWNER_MISMATCH",
                    format!(
                        "handle {} is bound to agent {:?}, cannot be used by {:?}",
                        parsed.cell_id, cell.owner_agent, agent_id
                    ),
                ));
            }
            self.check_lifecycle(inner, cell)?;
            Ok(cell.clone())
        } else {
            let expected_mac = self.compute_mac(parsed.kind, parsed.cell_id, agent_id);
            if !Self::ct_eq_mac(parsed.mac_hex, &expected_mac) {
                return Err(StoreError::ForgedMac {
                    cell_id: parsed.cell_id.to_string(),
                });
            }
            Err(StoreError::UnknownHandle {
                cell_id: parsed.cell_id.to_string(),
            })
        }
    }

    /// Verify principal-bound constant-time HMAC authenticity, ownership, revocation, TTL, and uses.
    pub fn verify_and_get(&self, handle: &str, agent_id: &str) -> Result<SealedCell, StoreError> {
        let inner = self.inner.lock().unwrap();
        self.verify_and_get_locked(&inner, handle, agent_id)
    }

    /// Atomically verify and consume execution uses across all unsealed cell occurrences and their bounded ancestors.
    ///
    /// Preserves intra-request multiplicity (e.g., passing the same `max_uses=1` handle twice
    /// in one request requires 2 uses and fails closed with `I7_USES_EXHAUSTED`) and is safe
    /// under high thread contention (e.g., `max_uses=1` under 20 concurrent threads).
    pub fn consume_uses(&self, cell_ids: &[String]) -> Result<(), StoreError> {
        if cell_ids.is_empty() {
            return Ok(());
        }
        let mut inner = self.inner.lock().unwrap();
        let mut use_increments: BTreeMap<String, u64> = BTreeMap::new();
        for cid in cell_ids {
            let cell = inner
                .cells_by_id
                .get(cid)
                .cloned()
                .ok_or_else(|| StoreError::UnknownHandle {
                    cell_id: cid.clone(),
                })?;
            self.check_lifecycle(&inner, &cell)?;
            for (lineage_id, weight) in Self::lineage_weights(&cell) {
                let entry = use_increments.entry(lineage_id).or_insert(0);
                *entry = entry.saturating_add(weight);
            }
        }

        // Pre-check every affected node before mutating any counter
        for (cid, inc) in &use_increments {
            if let Some(c) = inner.cells_by_id.get(cid) {
                if let Some(max_u) = c.max_uses {
                    if c.uses_consumed.saturating_add(*inc) > max_u {
                        return Err(StoreError::delegation(
                            "I7_USES_EXHAUSTED",
                            format!(
                                "capability {cid} has exhausted max_uses ({}+{inc}/{max_u})",
                                c.uses_consumed
                            ),
                        ));
                    }
                }
            }
        }

        for (cid, inc) in &use_increments {
            if let Some(c) = inner.cells_by_id.get_mut(cid) {
                c.uses_consumed = c.uses_consumed.saturating_add(*inc);
            }
        }
        Ok(())
    }

    /// Snapshot all cells currently held in the store.
    pub fn all_cells(&self) -> Vec<SealedCell> {
        let inner = self.inner.lock().unwrap();
        inner.cells_by_id.values().cloned().collect()
    }

    /// Snapshot raw bytes of all `CellKind::Secret` cells currently held in the store
    /// (TCB-internal use only, e.g., defense-in-depth audit ledger scrubber).
    pub fn all_secret_values(&self) -> Vec<Zeroizing<Vec<u8>>> {
        let inner = self.inner.lock().unwrap();
        inner
            .cells_by_id
            .values()
            .filter(|c| c.kind == CellKind::Secret)
            .map(|c| Zeroizing::new(c.raw_bytes().to_vec()))
            .collect()
    }

    /// Check whether a cell (and its delegation lineage) is currently active (not revoked, expired, or exhausted).
    pub fn is_cell_active(&self, cell: &SealedCell) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.cells_by_id.get(&cell.cell_id).is_some_and(|current| self.check_lifecycle(&inner, current).is_ok())
    }

    /// Compute merged DAG lineage `(ancestor_ids, min_expires_at, min_max_depth, max_delegation_depth)`
    /// across a slice of input cells (used by response re-sealing & reflection quarantine).
    pub fn merged_input_lineage(
        &self,
        cells: &[SealedCell],
    ) -> (BTreeSet<String>, Option<f64>, Option<u32>, u32) {
        let inner = self.inner.lock().unwrap();
        Self::merge_input_lineage(&inner, cells)
    }

    /// Mint a cryptographically attenuated child handle bound to `opts.to_agent`.
    /// Fails closed on ANY widening or downgrade across scope, confidentiality, integrity, kind, TTL, uses, depth, or budget.
    pub fn delegate(
        &self,
        parent_handle: &str,
        opts: DelegateOptions,
    ) -> Result<SealedCell, StoreError> {
        let from_agent = validate_agent_id(&opts.from_agent)?.to_string();
        let target_agent = validate_agent_id(&opts.to_agent)?.to_string();

        let mut inner = self.inner.lock().unwrap();
        let parent = self.verify_and_get_locked(&inner, parent_handle, &from_agent)?;

        // 1. Delegation depth attenuation
        let child_max_depth = match parent.max_depth {
            Some(0) => {
                return Err(StoreError::delegation(
                    "I7_MAX_DEPTH_EXCEEDED",
                    format!(
                        "handle {} has max_depth=0 and cannot be re-delegated",
                        parent.cell_id
                    ),
                ));
            }
            Some(par_d) => {
                let allowed = par_d - 1;
                match opts.max_depth {
                    Some(req_d) if req_d > allowed => {
                        return Err(StoreError::delegation(
                            "I7_DEPTH_WIDENING",
                            format!(
                                "requested max_depth={req_d} exceeds parent remaining depth {allowed}"
                            ),
                        ));
                    }
                    Some(req_d) => Some(req_d),
                    None => Some(allowed),
                }
            }
            None => opts.max_depth,
        };

        // 2. CellKind non-downgrade (SECRET -> DATA strictly forbidden)
        let child_kind = match opts.requested_kind {
            Some(req_k) => {
                if parent.kind == CellKind::Secret && req_k != CellKind::Secret {
                    return Err(StoreError::delegation(
                        "I7_KIND_DOWNGRADE",
                        "cannot downgrade Secret handle to Data via cross-agent delegation",
                    ));
                }
                req_k
            }
            None => parent.kind,
        };

        // 3. Confidentiality non-downgrade & synthetic provenance guard
        let mut child_conf = if let Some(ref req_conf) = opts.requested_confidentiality {
            if !parent.label.confidentiality.is_subset(req_conf) {
                return Err(StoreError::delegation(
                    "I7_CONFIDENTIALITY_DOWNGRADE",
                    format!(
                        "requested confidentiality {:?} drops parent domains {:?}",
                        req_conf, parent.label.confidentiality
                    ),
                ));
            }
            req_conf.clone()
        } else {
            parent.label.confidentiality.clone()
        };
        child_conf.extend(opts.extra_confidentiality);

        if parent.synthetic_public && (child_kind == CellKind::Secret || !child_conf.is_empty()) {
            return Err(StoreError::delegation(
                "I7_SYNTHETIC_PROMOTION",
                "cannot promote Plane-U synthetic public cell into Secret kind or confidential domain",
            ));
        }

        // 4. Monotonic integrity meet
        let child_integrity = parent.label.integrity.meet(opts.context_integrity);
        let child_label = Label::new(child_conf, child_integrity);

        // 5. Strictly attenuated scope
        let child_scope = match opts.requested_scope {
            None => parent.scope.clone(),
            Some(ref req_scope) => parent
                .scope
                .attenuate(req_scope)
                .map_err(|e| StoreError::delegation("I7_SCOPE_WIDENING", e.to_string()))?,
        };

        // 6. TTL monotonicity
        let now = (self.clock)();
        let parent_exp = Self::effective_expiry(&inner, &parent);
        let child_exp = match opts.ttl_seconds {
            Some(ttl) => {
                if !ttl.is_finite() || ttl <= 0.0 {
                    return Err(StoreError::delegation(
                        "I7_INVALID_TTL",
                        format!("ttl_seconds must be positive, got {ttl}"),
                    ));
                }
                let req_exp = now + ttl;
                if !req_exp.is_finite() {
                    return Err(StoreError::delegation(
                        "I7_INVALID_TTL",
                        format!("ttl_seconds overflowed expiration timestamp: {ttl}"),
                    ));
                }
                if let Some(p_exp) = parent_exp {
                    if req_exp > p_exp + 1e-9 {
                        return Err(StoreError::delegation(
                            "I7_TTL_WIDENING",
                            format!(
                                "requested ttl_seconds={ttl} exceeds parent remaining TTL ({:.3}s)",
                                (p_exp - now).max(0.0)
                            ),
                        ));
                    }
                }
                Some(req_exp)
            }
            None => parent_exp,
        };

        // 7. Max-uses monotonicity
        let parent_rem_uses = Self::effective_remaining_uses(&inner, &parent);
        let child_max_uses = match opts.max_uses {
            Some(0) => {
                return Err(StoreError::delegation(
                    "I7_INVALID_USES",
                    "max_uses must be a positive integer",
                ));
            }
            Some(req_u) => {
                if let Some(rem) = parent_rem_uses {
                    if req_u > rem {
                        return Err(StoreError::delegation(
                            "I7_USES_WIDENING",
                            format!(
                                "requested max_uses={req_u} exceeds parent remaining uses ({rem})"
                            ),
                        ));
                    }
                }
                Some(req_u)
            }
            None => parent_rem_uses,
        };

        // 8. Oracle budget monotonicity
        let parent_eff_budget = self.effective_oracle_budget(&inner, &parent);
        let child_budget = if child_kind == CellKind::Secret {
            if let Some(b) = opts.oracle_budget_bits {
                if b != 0 {
                    return Err(StoreError::delegation(
                        "I7_BUDGET_WIDENING",
                        format!("Secret cells strictly require oracle_budget_bits=0, got {b}"),
                    ));
                }
            }
            0
        } else {
            match opts.oracle_budget_bits {
                Some(b) if b > parent_eff_budget => {
                    return Err(StoreError::delegation(
                        "I7_BUDGET_WIDENING",
                        format!(
                            "requested oracle_budget_bits={b} exceeds parent budget ({parent_eff_budget})"
                        ),
                    ));
                }
                Some(b) => b,
                None => parent_eff_budget,
            }
        };

        let parent_weights = Self::lineage_weights(&parent);
        let mut ancestors = parent.ancestor_ids.clone();
        ancestors.insert(parent.cell_id.clone());

        self.seal_locked_with_weights(
            &mut inner,
            parent.value.to_vec(),
            SealOptions {
                label: child_label,
                kind: child_kind,
                scope: child_scope,
                oracle_budget_bits: Some(child_budget),
                root_ids: Some(parent.root_ids.clone()),
                content_keys: Some(parent.content_keys.clone()),
                structural_json: parent.structural_json,
                synthetic_public: parent.synthetic_public,
                owner_agent: target_agent,
                parent_id: Some(parent.cell_id.clone()),
                ancestor_ids: Some(ancestors),
                delegation_depth: parent.delegation_depth.saturating_add(1),
                max_depth: child_max_depth,
                max_uses: child_max_uses,
                expires_at: child_exp,
            },
            parent_weights,
        )
    }

    /// Revoke a handle and cascade-revoke all transitive descendants in the delegation DAG.
    pub fn revoke(&self, handle: &str, by_agent: &str) -> Result<usize, StoreError> {
        validate_agent_id(by_agent)?;
        let parsed = parse_handle(handle).ok_or(StoreError::MalformedHandle)?;

        let mut inner = self.inner.lock().unwrap();
        let Some(cell) = inner.cells_by_id.get(parsed.cell_id).cloned() else {
            let dummy_mac = self.compute_mac(parsed.kind, parsed.cell_id, by_agent);
            if !Self::ct_eq_mac(parsed.mac_hex, &dummy_mac) {
                return Err(StoreError::ForgedMac {
                    cell_id: parsed.cell_id.to_string(),
                });
            }
            return Err(StoreError::UnknownHandle {
                cell_id: parsed.cell_id.to_string(),
            });
        };
        let expected_mac = self.compute_mac(cell.kind, parsed.cell_id, &cell.owner_agent);
        if !Self::ct_eq_mac(parsed.mac_hex, &expected_mac) || parsed.kind != cell.kind {
            return Err(StoreError::ForgedMac {
                cell_id: parsed.cell_id.to_string(),
            });
        }

        let mut authorized_owners: BTreeSet<String> = BTreeSet::new();
        authorized_owners.insert(cell.owner_agent.clone());
        for aid in &cell.ancestor_ids {
            if let Some(anc) = inner.cells_by_id.get(aid) {
                authorized_owners.insert(anc.owner_agent.clone());
            }
        }
        if !authorized_owners.contains(by_agent) {
            return Err(StoreError::delegation(
                "I7_REVOKE_UNAUTHORIZED",
                format!(
                    "agent {:?} is neither owner nor ancestor owner of handle {}",
                    by_agent, parsed.cell_id
                ),
            ));
        }

        let mut queue = VecDeque::new();
        queue.push_back(cell.cell_id.clone());
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut revoked_count = 0usize;

        while let Some(cur_id) = queue.pop_front() {
            if !visited.insert(cur_id.clone()) {
                continue;
            }
            if let Some(cur_cell) = inner.cells_by_id.get_mut(&cur_id) {
                if !cur_cell.revoked {
                    cur_cell.revoked = true;
                    revoked_count += 1;
                }
            }
            if let Some(children) = inner.children_by_id.get(&cur_id) {
                for child_id in children {
                    if !visited.contains(child_id) {
                        queue.push_back(child_id.clone());
                    }
                }
            }
        }
        Ok(revoked_count)
    }

    // ------------------------------------------------------------------
    // Label-preserving sealed combinators (run inside Broker TCB)
    // ------------------------------------------------------------------

    fn merge_input_lineage(
        inner: &StoreInner,
        cells: &[SealedCell],
    ) -> (BTreeSet<String>, Option<f64>, Option<u32>, u32) {
        let mut ancestors = BTreeSet::new();
        let mut min_exp: Option<f64> = None;
        let mut min_depth: Option<u32> = None;
        let mut max_del_depth = 0u32;

        for c in cells {
            ancestors.insert(c.cell_id.clone());
            ancestors.extend(c.ancestor_ids.iter().cloned());
            if let Some(eff_exp) = Self::effective_expiry(inner, c) {
                min_exp = Some(match min_exp {
                    Some(cur) if cur <= eff_exp => cur,
                    _ => eff_exp,
                });
            }
            if let Some(md) = c.max_depth {
                min_depth = Some(match min_depth {
                    Some(cur) => cur.min(md),
                    None => md,
                });
            }
            if c.delegation_depth > max_del_depth {
                max_del_depth = c.delegation_depth;
            }
        }
        (ancestors, min_exp, min_depth, max_del_depth)
    }

    /// Concatenate handles and/or literal strings into a new non-structural sealed Data cell.
    pub fn veil_concat(
        &self,
        parts: &[&str],
        separator: &str,
        context_integrity: Integrity,
        agent_id: &str,
    ) -> Result<SealedCell, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        let mut resolved_parts: Vec<Vec<u8>> = Vec::with_capacity(parts.len());
        let mut combined_label = Label::public(context_integrity);
        let mut combined_scope = ScopePredicate::top();
        let mut roots: BTreeSet<String> = BTreeSet::new();
        let mut cks: BTreeSet<String> = BTreeSet::new();
        let mut input_cells: Vec<SealedCell> = Vec::new();
        let mut combined_weights: BTreeMap<String, u64> = BTreeMap::new();

        for &part in parts {
            if parse_handle(part).is_some() {
                let cell = self.verify_and_get_locked(&inner, part, agent_id)?;
                if cell.kind == CellKind::Secret {
                    return Err(StoreError::OracleBudget(
                        "veil_concat cannot operate on Secret cells".to_string(),
                    ));
                }
                for (lid, w) in Self::lineage_weights(&cell) {
                    let entry = combined_weights.entry(lid).or_insert(0);
                    *entry = entry.saturating_add(w);
                }
                resolved_parts.push(cell.value.to_vec());
                combined_label = combined_label.join(&cell.label);
                combined_scope = combined_scope.intersect(&cell.scope);
                roots.extend(cell.root_ids.iter().cloned());
                cks.extend(cell.content_keys.iter().cloned());
                input_cells.push(cell);
            } else {
                let spans = find_handle_spans(part);
                if spans.is_empty() {
                    resolved_parts.push(part.as_bytes().to_vec());
                } else {
                    let mut buf = Vec::new();
                    let mut cursor = 0usize;
                    for (start, end, tok) in spans {
                        buf.extend_from_slice(&part.as_bytes()[cursor..start]);
                        let cell = self.verify_and_get_locked(&inner, tok, agent_id)?;
                        if cell.kind == CellKind::Secret {
                            return Err(StoreError::OracleBudget(
                                "veil_concat cannot operate on Secret cells".to_string(),
                            ));
                        }
                        for (lid, w) in Self::lineage_weights(&cell) {
                            let entry = combined_weights.entry(lid).or_insert(0);
                            *entry = entry.saturating_add(w);
                        }
                        buf.extend_from_slice(&cell.value);
                        combined_label = combined_label.join(&cell.label);
                        combined_scope = combined_scope.intersect(&cell.scope);
                        roots.extend(cell.root_ids.iter().cloned());
                        cks.extend(cell.content_keys.iter().cloned());
                        input_cells.push(cell);
                        cursor = end;
                    }
                    buf.extend_from_slice(&part.as_bytes()[cursor..]);
                    resolved_parts.push(buf);
                }
            }
        }

        Self::check_weights_against_uses(&inner, &combined_weights)?;

        let mut joined = Vec::new();
        for (idx, chunk) in resolved_parts.iter().enumerate() {
            if idx > 0 {
                joined.extend_from_slice(separator.as_bytes());
            }
            joined.extend_from_slice(chunk);
        }

        let min_budget = if input_cells.is_empty() {
            0
        } else {
            input_cells
                .iter()
                .map(|c| self.effective_oracle_budget(&inner, c))
                .min()
                .unwrap_or(0)
        };
        let (ancestors, min_exp, min_depth, max_del_depth) =
            Self::merge_input_lineage(&inner, &input_cells);
        let is_synth = (input_cells.is_empty() || input_cells.iter().all(|c| c.synthetic_public))
            && combined_label.confidentiality.is_empty();

        self.seal_locked_with_weights(
            &mut inner,
            joined,
            SealOptions {
                label: combined_label,
                kind: CellKind::Data,
                scope: combined_scope,
                oracle_budget_bits: Some(min_budget),
                root_ids: if roots.is_empty() { None } else { Some(roots) },
                content_keys: if cks.is_empty() { None } else { Some(cks) },
                structural_json: false,
                synthetic_public: is_synth,
                owner_agent: agent_id.to_string(),
                parent_id: None,
                ancestor_ids: Some(ancestors),
                delegation_depth: max_del_depth,
                max_depth: min_depth,
                max_uses: None,
                expires_at: min_exp,
            },
            combined_weights,
        )
    }

    /// Render a `{key}` template into a non-structural sealed Data cell.
    pub fn veil_template(
        &self,
        template: &str,
        bindings: &BTreeMap<String, String>,
        context_integrity: Integrity,
        agent_id: &str,
    ) -> Result<SealedCell, StoreError> {
        if contains_handle(template) {
            return Err(StoreError::MalformedHandle);
        }
        let mut inner = self.inner.lock().unwrap();
        let mut combined_label = Label::public(context_integrity);
        let mut combined_scope = ScopePredicate::top();
        let mut roots: BTreeSet<String> = BTreeSet::new();
        let mut cks: BTreeSet<String> = BTreeSet::new();
        let mut input_cells: Vec<SealedCell> = Vec::new();
        let mut cell_by_key: BTreeMap<String, SealedCell> = BTreeMap::new();
        let mut resolved: BTreeMap<String, String> = BTreeMap::new();

        for (key, val) in bindings {
            if parse_handle(val).is_some() {
                let cell = self.verify_and_get_locked(&inner, val, agent_id)?;
                if cell.kind == CellKind::Secret {
                    return Err(StoreError::OracleBudget(
                        "veil_template cannot operate on Secret cells".to_string(),
                    ));
                }
                resolved.insert(key.clone(), cell.as_text()?.to_string());
                combined_label = combined_label.join(&cell.label);
                combined_scope = combined_scope.intersect(&cell.scope);
                roots.extend(cell.root_ids.iter().cloned());
                cks.extend(cell.content_keys.iter().cloned());
                cell_by_key.insert(key.clone(), cell.clone());
                input_cells.push(cell);
            } else {
                if contains_handle(val) {
                    return Err(StoreError::Combinator(
                        "embedded handles must be passed directly as binding values".to_string(),
                    ));
                }
                resolved.insert(key.clone(), val.clone());
            }
        }

        // Replace `{[a-zA-Z0-9_]+}` placeholders
        let mut binding_use_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut rendered = String::with_capacity(template.len());
        let bytes = template.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                if let Some(close_rel) = bytes[i + 1..].iter().position(|&b| b == b'}') {
                    let key_slice = &template[i + 1..i + 1 + close_rel];
                    if !key_slice.is_empty()
                        && key_slice
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        let val = resolved.get(key_slice).ok_or_else(|| {
                            StoreError::Combinator(format!("unbound template key: {key_slice:?}"))
                        })?;
                        let cnt = binding_use_counts.entry(key_slice.to_string()).or_insert(0);
                        *cnt = cnt.saturating_add(1);
                        rendered.push_str(val);
                        i += close_rel + 2;
                        continue;
                    }
                }
            }
            let ch = template[i..].chars().next().unwrap();
            rendered.push(ch);
            i += ch.len_utf8();
        }

        let mut combined_weights: BTreeMap<String, u64> = BTreeMap::new();
        for (key, cell) in &cell_by_key {
            let mult = binding_use_counts.get(key).copied().unwrap_or(0).max(1);
            for (lid, w) in Self::lineage_weights(cell) {
                let entry = combined_weights.entry(lid).or_insert(0);
                *entry = entry.saturating_add(w.saturating_mul(mult));
            }
        }
        Self::check_weights_against_uses(&inner, &combined_weights)?;

        let min_budget = if input_cells.is_empty() {
            0
        } else {
            input_cells
                .iter()
                .map(|c| self.effective_oracle_budget(&inner, c))
                .min()
                .unwrap_or(0)
        };
        let (ancestors, min_exp, min_depth, max_del_depth) =
            Self::merge_input_lineage(&inner, &input_cells);
        let is_synth = (input_cells.is_empty() || input_cells.iter().all(|c| c.synthetic_public))
            && combined_label.confidentiality.is_empty();

        self.seal_locked_with_weights(
            &mut inner,
            rendered.into_bytes(),
            SealOptions {
                label: combined_label,
                kind: CellKind::Data,
                scope: combined_scope,
                oracle_budget_bits: Some(min_budget),
                root_ids: if roots.is_empty() { None } else { Some(roots) },
                content_keys: if cks.is_empty() { None } else { Some(cks) },
                structural_json: false,
                synthetic_public: is_synth,
                owner_agent: agent_id.to_string(),
                parent_id: None,
                ancestor_ids: Some(ancestors),
                delegation_depth: max_del_depth,
                max_depth: min_depth,
                max_uses: None,
                expires_at: min_exp,
            },
            combined_weights,
        )
    }

    /// Project a nested field from a Broker-sealed structural JSON Data cell.
    pub fn veil_project(
        &self,
        handle: &str,
        json_path: &[&str],
        agent_id: &str,
    ) -> Result<SealedCell, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        let cell = self.verify_and_get_locked(&inner, handle, agent_id)?;
        if cell.kind == CellKind::Secret {
            return Err(StoreError::OracleBudget(
                "veil_project cannot operate on Secret cells".to_string(),
            ));
        }
        if !cell.structural_json {
            return Err(StoreError::OracleBudget(
                "veil_project forbidden on non-structural text cell".to_string(),
            ));
        }
        if self.effective_oracle_budget(&inner, &cell) < 1 {
            return Err(StoreError::OracleBudget(
                "oracle bit budget exhausted for veil_project".to_string(),
            ));
        }

        let mut current = match parse_canonical_json(&cell.value) {
            Ok(v) => v,
            Err(e) => {
                self.consume_oracle_bits_locked(&mut inner, &cell.cell_id, 1)?;
                return Err(StoreError::Combinator(format!("cell is not valid JSON: {e}")));
            }
        };

        for &step in json_path {
            let next = current.as_object().and_then(|m| m.get(step)).cloned();
            match next {
                Some(v) => current = v,
                None => {
                    self.consume_oracle_bits_locked(&mut inner, &cell.cell_id, 1)?;
                    return Err(StoreError::Combinator(format!(
                        "projection key {step:?} not found"
                    )));
                }
            }
        }

        let is_nested_struct = current.is_object();
        let projected = match current {
            Value::String(s) => s,
            other => serde_json::to_string(&other)
                .map_err(|e| StoreError::Combinator(e.to_string()))?,
        };
        let proj_weights = Self::lineage_weights(&cell);
        let eff_budget = self.effective_oracle_budget(&inner, &cell);
        let (ancestors, min_exp, min_depth, max_del_depth) =
            Self::merge_input_lineage(&inner, std::slice::from_ref(&cell));

        self.seal_locked_with_weights(
            &mut inner,
            projected.into_bytes(),
            SealOptions {
                label: cell.label.clone(),
                kind: CellKind::Data,
                scope: cell.scope.clone(),
                oracle_budget_bits: Some(eff_budget),
                root_ids: Some(cell.root_ids.clone()),
                content_keys: Some(cell.content_keys.clone()),
                structural_json: is_nested_struct,
                synthetic_public: cell.synthetic_public,
                owner_agent: agent_id.to_string(),
                parent_id: None,
                ancestor_ids: Some(ancestors),
                delegation_depth: max_del_depth,
                max_depth: min_depth,
                max_uses: None,
                expires_at: min_exp,
            },
            proj_weights,
        )
    }

    /// Policy-bounded 1-bit predicate inspection with hard content/domain/lineage `B_oracle` ledger.
    pub fn veil_predicate(
        &self,
        handle: &str,
        op: &str,
        arg: &str,
        agent_id: &str,
    ) -> Result<bool, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        let cell = self.verify_and_get_locked(&inner, handle, agent_id)?;
        if cell.kind == CellKind::Secret {
            return Err(StoreError::OracleBudget(
                "oracle inspection strictly forbidden on Secret cells (B_oracle=0)".to_string(),
            ));
        }
        if !matches!(
            op,
            "is_non_empty" | "equals" | "startswith" | "contains" | "endswith"
        ) {
            return Err(StoreError::Combinator(format!(
                "unsupported predicate op: {op:?}"
            )));
        }
        self.consume_oracle_bits_locked(&mut inner, &cell.cell_id, 1)?;

        let text = cell.as_text()?;
        match op {
            "is_non_empty" => Ok(!text.is_empty()),
            "equals" => Ok(text == arg),
            "startswith" => Ok(text.starts_with(arg)),
            "contains" => Ok(text.contains(arg)),
            "endswith" => Ok(text.ends_with(arg)),
            _ => unreachable!(),
        }
    }
}
