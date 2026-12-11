//! Dual-lattice security labels, bounded product scope semilattice, and sink/policy specifications.
//!
//! Implements VeilCap's formal dual lattice:
//! - Confidentiality `C` in `2^P_dom` (grows monotonically under `join`)
//! - Biba Integrity `I` in `{Untrusted (0) < Trusted (1)}` (degrades monotonically under `meet`)
//! - Product meet-semilattice `Pi_HTTP x Pi_MCP` with explicit `allow_http` / `allow_mcp` boundary bits,
//!   where `None` = TOP (unconstrained within boundary) and `Some(empty)` = absorbing BOTTOM.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use thiserror::Error;

/// Errors raised when scope attenuation or policy validation fails closed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ScopeError {
    #[error("scope widening rejected: {0}")]
    WideningRejected(String),
    #[error("invalid security profile: {0}")]
    InvalidProfile(String),
}

/// Biba integrity lattice: `Untrusted (0) < Trusted (1)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Integrity {
    Untrusted = 0,
    Trusted = 1,
}

impl Integrity {
    /// Monotonic Biba meet: `min(self, other)`.
    #[inline]
    pub fn meet(self, other: Self) -> Self {
        if (self as u8) <= (other as u8) {
            self
        } else {
            other
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Integrity::Untrusted => "UNTRUSTED",
            Integrity::Trusted => "TRUSTED",
        }
    }
}

/// Distinguishes non-inspectable credentials (`sec`, `B_oracle = 0`) from sealed confidential data (`dat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CellKind {
    #[serde(rename = "sec")]
    Secret,
    #[serde(rename = "dat")]
    Data,
}

impl CellKind {
    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            CellKind::Secret => "sec",
            CellKind::Data => "dat",
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "sec" => Some(CellKind::Secret),
            "dat" => Some(CellKind::Data),
            _ => None,
        }
    }
}

/// Static Biba partition between Authority Slots `A(S)` and Data Slots `D(S)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SlotKind {
    #[serde(rename = "authority")]
    Authority,
    #[serde(rename = "data")]
    Data,
}

/// Execution security profile controlling data-vs-secret sealing ergonomics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecurityProfile {
    #[serde(rename = "strict")]
    Strict,
    #[serde(rename = "secrets-only")]
    SecretsOnly,
}

impl SecurityProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            SecurityProfile::Strict => "strict",
            SecurityProfile::SecretsOnly => "secrets-only",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, ScopeError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(SecurityProfile::Strict),
            "secrets-only" | "secrets_only" => Ok(SecurityProfile::SecretsOnly),
            other => Err(ScopeError::InvalidProfile(other.to_string())),
        }
    }
}

/// Dual security label `l = (C, I)` in `2^P_dom x {Untrusted, Trusted}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    pub confidentiality: BTreeSet<String>,
    pub integrity: Integrity,
}

impl Default for Label {
    fn default() -> Self {
        Self {
            confidentiality: BTreeSet::new(),
            integrity: Integrity::Trusted,
        }
    }
}

impl Label {
    pub fn new(confidentiality: BTreeSet<String>, integrity: Integrity) -> Self {
        Self {
            confidentiality,
            integrity,
        }
    }

    pub fn secret(domain: impl Into<String>) -> Self {
        let mut c = BTreeSet::new();
        c.insert(domain.into());
        Self {
            confidentiality: c,
            integrity: Integrity::Trusted,
        }
    }

    pub fn public(integrity: Integrity) -> Self {
        Self {
            confidentiality: BTreeSet::new(),
            integrity,
        }
    }

    /// Lattice join: confidentiality grows monotonically; integrity degrades monotonically.
    pub fn join(&self, other: &Self) -> Self {
        let mut confidentiality = self.confidentiality.clone();
        for d in &other.confidentiality {
            confidentiality.insert(d.clone());
        }
        Self {
            confidentiality,
            integrity: self.integrity.meet(other.integrity),
        }
    }

    /// Check `C <= clearance`.
    pub fn flows_to(&self, clearance: &BTreeSet<String>) -> bool {
        self.confidentiality.is_subset(clearance)
    }
}

/// Segment-safe canonical scope prefix check rejecting traversal segments, protocol-relative `//`,
/// backslashes, percent-encoding, query/fragment delimiters, and control characters.
pub fn is_canonical_scope_prefix(prefix: &str) -> bool {
    if !prefix.starts_with('/') || prefix.starts_with("//") {
        return false;
    }
    if prefix
        .bytes()
        .any(|b| b == b'\\' || b == b'%' || b == b'?' || b == b'#' || b < 0x20 || b == 0x7F)
    {
        return false;
    }
    for seg in prefix.split('/').skip(1) {
        if seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

/// Segment-safe path prefix check rejecting POSIX `//` protocol-relative paths.
pub fn path_has_prefix(path: &str, prefix: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    let norm_prefix = prefix.trim_end_matches('/');
    if norm_prefix.is_empty() {
        return path.starts_with('/');
    }
    if path == norm_prefix {
        return true;
    }
    path.starts_with(norm_prefix) && path.as_bytes().get(norm_prefix.len()) == Some(&b'/')
}

/// Product meet-semilattice `Pi_HTTP x Pi_MCP` for capability attenuation.
///
/// - `allow_http` and `allow_mcp` are explicit boundary capability bits.
/// - Constraining only HTTP dimensions sets `allow_mcp = false`; constraining only MCP dimensions
///   sets `allow_http = false`.
/// - On each dimension: `None` = TOP (unconstrained within that boundary),
///   `Some(empty)` = absorbing BOTTOM (unconditionally denies).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopePredicate {
    pub allowed_hosts: Option<BTreeSet<String>>,
    pub allowed_ports: Option<BTreeSet<u16>>,
    pub allowed_path_prefixes: Option<Vec<String>>,
    pub allowed_methods: Option<BTreeSet<String>>,
    pub allowed_schemes: Option<BTreeSet<String>>,
    pub allowed_sinks: Option<BTreeSet<String>>,
    pub allowed_slots: Option<BTreeSet<String>>,
    pub allow_http: bool,
    pub allow_mcp: bool,
    #[serde(skip)]
    explicit_http: bool,
    #[serde(skip)]
    explicit_mcp: bool,
}

/// Builder input for constructing a normalized [`ScopePredicate`].
#[derive(Debug, Clone, Default)]
pub struct ScopeBuilder {
    pub allowed_hosts: Option<BTreeSet<String>>,
    pub allowed_ports: Option<BTreeSet<u16>>,
    pub allowed_path_prefixes: Option<Vec<String>>,
    pub allowed_methods: Option<BTreeSet<String>>,
    pub allowed_schemes: Option<BTreeSet<String>>,
    pub allowed_sinks: Option<BTreeSet<String>>,
    pub allowed_slots: Option<BTreeSet<String>>,
    pub allow_http: Option<bool>,
    pub allow_mcp: Option<bool>,
}

impl ScopeBuilder {
    pub fn build(self) -> ScopePredicate {
        let has_http_dims = self.allowed_hosts.is_some()
            || self.allowed_ports.is_some()
            || self.allowed_path_prefixes.is_some()
            || self.allowed_methods.is_some()
            || self.allowed_schemes.is_some();
        let has_mcp_dims = self.allowed_sinks.is_some();

        let explicit_http = self.allow_http == Some(true);
        let explicit_mcp = self.allow_mcp == Some(true);

        let eff_http = match self.allow_http {
            Some(v) => v,
            None => !(has_mcp_dims && !has_http_dims),
        };
        let eff_mcp = match self.allow_mcp {
            Some(v) => v,
            None => !(has_http_dims && !has_mcp_dims),
        };

        ScopePredicate {
            allowed_hosts: self.allowed_hosts,
            allowed_ports: self.allowed_ports,
            allowed_path_prefixes: self.allowed_path_prefixes,
            allowed_methods: self.allowed_methods,
            allowed_schemes: self.allowed_schemes,
            allowed_sinks: self.allowed_sinks,
            allowed_slots: self.allowed_slots,
            allow_http: eff_http,
            allow_mcp: eff_mcp,
            explicit_http,
            explicit_mcp,
        }
    }
}

impl Default for ScopePredicate {
    fn default() -> Self {
        Self::top()
    }
}

impl ScopePredicate {
    /// Top element: unconstrained across HTTP and MCP boundaries.
    pub fn top() -> Self {
        Self {
            allowed_hosts: None,
            allowed_ports: None,
            allowed_path_prefixes: None,
            allowed_methods: None,
            allowed_schemes: None,
            allowed_sinks: None,
            allowed_slots: None,
            allow_http: true,
            allow_mcp: true,
            explicit_http: false,
            explicit_mcp: false,
        }
    }

    /// Explicit absorbing bottom element (denies all destinations across all boundaries).
    pub fn bottom() -> Self {
        Self {
            allowed_hosts: Some(BTreeSet::new()),
            allowed_ports: Some(BTreeSet::new()),
            allowed_path_prefixes: Some(Vec::new()),
            allowed_methods: Some(BTreeSet::new()),
            allowed_schemes: Some(BTreeSet::new()),
            allowed_sinks: Some(BTreeSet::new()),
            allowed_slots: Some(BTreeSet::new()),
            allow_http: false,
            allow_mcp: false,
            explicit_http: false,
            explicit_mcp: false,
        }
    }

    pub fn builder() -> ScopeBuilder {
        ScopeBuilder::default()
    }

    /// Check whether an HTTP destination + slot satisfies this scope predicate.
    pub fn matches_http(
        &self,
        host: &str,
        port: u16,
        normalized_path: &str,
        method: &str,
        slot: &str,
        scheme: Option<&str>,
    ) -> Result<(), String> {
        if !self.allow_http {
            return Err("cell scope forbids HTTP boundary".to_string());
        }
        if let Some(ref schemes) = self.allowed_schemes {
            let ok = match scheme {
                Some(sc) if !schemes.is_empty() => {
                    let sc_low = sc.to_ascii_lowercase();
                    schemes.iter().any(|s| s.eq_ignore_ascii_case(&sc_low))
                }
                _ => false,
            };
            if !ok {
                return Err(format!(
                    "scheme {:?} outside cell scope {:?}",
                    scheme, schemes
                ));
            }
        }
        if let Some(ref hosts) = self.allowed_hosts {
            if hosts.is_empty() || !hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                return Err(format!("host {:?} outside cell scope {:?}", host, hosts));
            }
        }
        if let Some(ref ports) = self.allowed_ports {
            if ports.is_empty() || !ports.contains(&port) {
                return Err(format!("port {} outside cell scope {:?}", port, ports));
            }
        }
        if let Some(ref methods) = self.allowed_methods {
            if methods.is_empty() || !methods.iter().any(|m| m.eq_ignore_ascii_case(method)) {
                return Err(format!(
                    "method {:?} outside cell scope {:?}",
                    method, methods
                ));
            }
        }
        if let Some(ref prefixes) = self.allowed_path_prefixes {
            if prefixes.is_empty()
                || !prefixes
                    .iter()
                    .any(|p| path_has_prefix(normalized_path, p))
            {
                return Err(format!(
                    "path {:?} outside cell path scope {:?}",
                    normalized_path, prefixes
                ));
            }
        }
        if let Some(ref slots) = self.allowed_slots {
            if slots.is_empty() || !slots.iter().any(|s| s.eq_ignore_ascii_case(slot)) {
                return Err(format!(
                    "slot {:?} not permitted for cell (allowed: {:?})",
                    slot, slots
                ));
            }
        }
        Ok(())
    }

    /// Check whether an MCP sink + slot satisfies this scope predicate.
    pub fn matches_mcp(&self, sink_name: &str, slot: &str) -> Result<(), String> {
        if !self.allow_mcp {
            return Err("cell scope forbids MCP boundary".to_string());
        }
        if let Some(ref sinks) = self.allowed_sinks {
            if sinks.is_empty() || !sinks.contains(sink_name) {
                return Err(format!(
                    "sink {:?} outside cell scope {:?}",
                    sink_name, sinks
                ));
            }
        }
        if let Some(ref slots) = self.allowed_slots {
            if slots.is_empty() || !slots.iter().any(|s| s.eq_ignore_ascii_case(slot)) {
                return Err(format!(
                    "slot {:?} not permitted for cell (allowed: {:?})",
                    slot, slots
                ));
            }
        }
        Ok(())
    }

    /// Meet operation in the bounded product semilattice `Pi_HTTP x Pi_MCP`.
    /// Guarantees `a.intersect(b) <= a` and `a.intersect(b) <= b` across all dimensions & boundaries.
    pub fn intersect(&self, other: &Self) -> Self {
        let eff_http = self.allow_http && other.allow_http;
        let eff_mcp = self.allow_mcp && other.allow_mcp;

        let inter_str_ci = |a: &Option<BTreeSet<String>>,
                            b: &Option<BTreeSet<String>>,
                            upper: bool|
         -> Option<BTreeSet<String>> {
            match (a, b) {
                (None, None) => None,
                (None, Some(bs)) => Some(
                    bs.iter()
                        .map(|s| {
                            if upper {
                                s.to_ascii_uppercase()
                            } else {
                                s.to_ascii_lowercase()
                            }
                        })
                        .collect(),
                ),
                (Some(a_s), None) => Some(
                    a_s.iter()
                        .map(|s| {
                            if upper {
                                s.to_ascii_uppercase()
                            } else {
                                s.to_ascii_lowercase()
                            }
                        })
                        .collect(),
                ),
                (Some(a_s), Some(b_s)) => {
                    let norm_a: BTreeSet<String> = a_s
                        .iter()
                        .map(|s| {
                            if upper {
                                s.to_ascii_uppercase()
                            } else {
                                s.to_ascii_lowercase()
                            }
                        })
                        .collect();
                    let norm_b: BTreeSet<String> = b_s
                        .iter()
                        .map(|s| {
                            if upper {
                                s.to_ascii_uppercase()
                            } else {
                                s.to_ascii_lowercase()
                            }
                        })
                        .collect();
                    Some(norm_a.intersection(&norm_b).cloned().collect())
                }
            }
        };

        let inter_exact =
            |a: &Option<BTreeSet<String>>, b: &Option<BTreeSet<String>>| -> Option<BTreeSet<String>> {
                match (a, b) {
                    (None, None) => None,
                    (None, Some(bs)) => Some(bs.clone()),
                    (Some(a_s), None) => Some(a_s.clone()),
                    (Some(a_s), Some(b_s)) => Some(a_s.intersection(b_s).cloned().collect()),
                }
            };

        let inter_ports =
            |a: &Option<BTreeSet<u16>>, b: &Option<BTreeSet<u16>>| -> Option<BTreeSet<u16>> {
                match (a, b) {
                    (None, None) => None,
                    (None, Some(bs)) => Some(bs.clone()),
                    (Some(a_s), None) => Some(a_s.clone()),
                    (Some(a_s), Some(b_s)) => Some(a_s.intersection(b_s).copied().collect()),
                }
            };

        let prefixes = match (&self.allowed_path_prefixes, &other.allowed_path_prefixes) {
            (None, None) => None,
            (None, Some(bp)) => Some(bp.clone()),
            (Some(ap), None) => Some(ap.clone()),
            (Some(ap), Some(bp)) => {
                let mut merged: Vec<String> = Vec::new();
                for p1 in ap {
                    for p2 in bp {
                        if path_has_prefix(p1, p2) {
                            if !merged.contains(p1) {
                                merged.push(p1.clone());
                            }
                        } else if path_has_prefix(p2, p1) && !merged.contains(p2) {
                            merged.push(p2.clone());
                        }
                    }
                }
                Some(merged) // empty vec == BOTTOM if disjoint!
            }
        };

        ScopePredicate {
            allowed_hosts: inter_str_ci(&self.allowed_hosts, &other.allowed_hosts, false),
            allowed_ports: inter_ports(&self.allowed_ports, &other.allowed_ports),
            allowed_path_prefixes: prefixes,
            allowed_methods: inter_str_ci(&self.allowed_methods, &other.allowed_methods, true),
            allowed_schemes: inter_str_ci(&self.allowed_schemes, &other.allowed_schemes, false),
            allowed_sinks: inter_exact(&self.allowed_sinks, &other.allowed_sinks),
            allowed_slots: inter_str_ci(&self.allowed_slots, &other.allowed_slots, false),
            allow_http: eff_http,
            allow_mcp: eff_mcp,
            explicit_http: false,
            explicit_mcp: false,
        }
    }

    /// Exact partial-order check `self <= other` in `Pi_HTTP x Pi_MCP`.
    pub fn is_narrower_or_equal(&self, other: &Self) -> bool {
        if self.allow_http && !other.allow_http {
            return false;
        }
        if self.allow_mcp && !other.allow_mcp {
            return false;
        }

        if self.allow_http {
            if let Some(ref o_sc) = other.allowed_schemes {
                let Some(ref s_sc) = self.allowed_schemes else {
                    return false;
                };
                if !s_sc
                    .iter()
                    .all(|s| o_sc.iter().any(|o| o.eq_ignore_ascii_case(s)))
                {
                    return false;
                }
            }
            if let Some(ref o_h) = other.allowed_hosts {
                let Some(ref s_h) = self.allowed_hosts else {
                    return false;
                };
                if !s_h
                    .iter()
                    .all(|h| o_h.iter().any(|o| o.eq_ignore_ascii_case(h)))
                {
                    return false;
                }
            }
            if let Some(ref o_p) = other.allowed_ports {
                let Some(ref s_p) = self.allowed_ports else {
                    return false;
                };
                if !s_p.is_subset(o_p) {
                    return false;
                }
            }
            if let Some(ref o_m) = other.allowed_methods {
                let Some(ref s_m) = self.allowed_methods else {
                    return false;
                };
                if !s_m
                    .iter()
                    .all(|m| o_m.iter().any(|o| o.eq_ignore_ascii_case(m)))
                {
                    return false;
                }
            }
            if let Some(ref o_pp) = other.allowed_path_prefixes {
                let Some(ref s_pp) = self.allowed_path_prefixes else {
                    return false;
                };
                for p in s_pp {
                    if !is_canonical_scope_prefix(p) {
                        return false;
                    }
                    if !o_pp.iter().any(|bp| path_has_prefix(p, bp)) {
                        return false;
                    }
                }
            }
        }

        if self.allow_mcp {
            if let Some(ref o_sinks) = other.allowed_sinks {
                let Some(ref s_sinks) = self.allowed_sinks else {
                    return false;
                };
                if !s_sinks.is_subset(o_sinks) {
                    return false;
                }
            }
        }

        if self.allow_http || self.allow_mcp {
            if let Some(ref o_sl) = other.allowed_slots {
                let Some(ref s_sl) = self.allowed_slots else {
                    return false;
                };
                if !s_sl
                    .iter()
                    .all(|sl| o_sl.iter().any(|o| o.eq_ignore_ascii_case(sl)))
                {
                    return false;
                }
            }
        }

        true
    }

    /// Strictly narrow this scope by `requested`, failing closed on ANY widening attempt.
    pub fn attenuate(&self, requested: &Self) -> Result<Self, ScopeError> {
        let req_has_http = requested.allowed_hosts.is_some()
            || requested.allowed_ports.is_some()
            || requested.allowed_path_prefixes.is_some()
            || requested.allowed_methods.is_some()
            || requested.allowed_schemes.is_some();
        let req_has_mcp = requested.allowed_sinks.is_some();

        if !self.allow_http && (req_has_http || requested.explicit_http) {
            return Err(ScopeError::WideningRejected(
                "parent forbids HTTP boundary".to_string(),
            ));
        }
        if !self.allow_mcp && (req_has_mcp || requested.explicit_mcp) {
            return Err(ScopeError::WideningRejected(
                "parent forbids MCP boundary".to_string(),
            ));
        }

        if let (Some(ref req_sc), Some(ref par_sc)) =
            (&requested.allowed_schemes, &self.allowed_schemes)
        {
            if !req_sc
                .iter()
                .all(|s| par_sc.iter().any(|p| p.eq_ignore_ascii_case(s)))
            {
                return Err(ScopeError::WideningRejected(format!(
                    "requested schemes {:?} exceed parent {:?}",
                    req_sc, par_sc
                )));
            }
        }

        if let (Some(ref req_h), Some(ref par_h)) = (&requested.allowed_hosts, &self.allowed_hosts)
        {
            if !req_h
                .iter()
                .all(|h| par_h.iter().any(|p| p.eq_ignore_ascii_case(h)))
            {
                return Err(ScopeError::WideningRejected(format!(
                    "requested hosts {:?} exceed parent {:?}",
                    req_h, par_h
                )));
            }
        }

        if let (Some(ref req_p), Some(ref par_p)) = (&requested.allowed_ports, &self.allowed_ports)
        {
            if !req_p.is_subset(par_p) {
                return Err(ScopeError::WideningRejected(format!(
                    "requested ports {:?} exceed parent {:?}",
                    req_p, par_p
                )));
            }
        }

        if let (Some(ref req_m), Some(ref par_m)) =
            (&requested.allowed_methods, &self.allowed_methods)
        {
            if !req_m
                .iter()
                .all(|m| par_m.iter().any(|p| p.eq_ignore_ascii_case(m)))
            {
                return Err(ScopeError::WideningRejected(format!(
                    "requested methods {:?} exceed parent {:?}",
                    req_m, par_m
                )));
            }
        }

        if let Some(ref req_pp) = requested.allowed_path_prefixes {
            for p in req_pp {
                if !is_canonical_scope_prefix(p) {
                    return Err(ScopeError::WideningRejected(format!(
                        "non-canonical path prefix {:?}",
                        p
                    )));
                }
            }
            if let Some(ref par_pp) = self.allowed_path_prefixes {
                for rp in req_pp {
                    if !par_pp.iter().any(|pp| path_has_prefix(rp, pp)) {
                        return Err(ScopeError::WideningRejected(format!(
                            "requested path prefix {:?} outside parent prefixes {:?}",
                            rp, par_pp
                        )));
                    }
                }
            }
        }

        if let (Some(ref req_sinks), Some(ref par_sinks)) =
            (&requested.allowed_sinks, &self.allowed_sinks)
        {
            if !req_sinks.is_subset(par_sinks) {
                return Err(ScopeError::WideningRejected(format!(
                    "requested sinks {:?} exceed parent {:?}",
                    req_sinks, par_sinks
                )));
            }
        }

        if let (Some(ref req_sl), Some(ref par_sl)) =
            (&requested.allowed_slots, &self.allowed_slots)
        {
            if !req_sl
                .iter()
                .all(|s| par_sl.iter().any(|p| p.eq_ignore_ascii_case(s)))
            {
                return Err(ScopeError::WideningRejected(format!(
                    "requested slots {:?} exceed parent {:?}",
                    req_sl, par_sl
                )));
            }
        }

        let narrowed = self.intersect(requested);
        if !narrowed.is_narrower_or_equal(self) {
            return Err(ScopeError::WideningRejected(
                "attenuated scope failed partial-order verification".to_string(),
            ));
        }
        Ok(narrowed)
    }
}

/// Custom predicate callback for pinned authority slots (e.g. `@our-org.internal` suffix check).
pub type AuthorityPredicate = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Policy descriptor for an MCP tool or HTTP service endpoint.
#[derive(Clone)]
pub struct SinkSpec {
    pub name: String,
    pub clearance: BTreeSet<String>,
    pub source_confidentiality: BTreeSet<String>,
    pub source_integrity: Integrity,
    pub consequential: bool,
    pub allowed_schemes: Option<BTreeSet<String>>,
    pub authority_slots: BTreeSet<String>,
    pub pinned_authority: BTreeMap<String, BTreeSet<String>>,
    pub pinned_authority_predicates: BTreeMap<String, AuthorityPredicate>,
    pub always_pin_authority: bool,
    pub secret_allowed_slots: BTreeSet<String>,
    pub sensitive_response_keys: BTreeSet<String>,
    pub reflecting: bool,
    pub quarantined: bool,
    pub quarantine_schema: BTreeMap<String, String>,
}

impl fmt::Debug for SinkSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SinkSpec")
            .field("name", &self.name)
            .field("clearance", &self.clearance)
            .field("source_confidentiality", &self.source_confidentiality)
            .field("source_integrity", &self.source_integrity)
            .field("consequential", &self.consequential)
            .field("allowed_schemes", &self.allowed_schemes)
            .field("authority_slots", &self.authority_slots)
            .field("pinned_authority", &self.pinned_authority)
            .field(
                "pinned_authority_predicates",
                &self.pinned_authority_predicates.keys().collect::<Vec<_>>(),
            )
            .field("always_pin_authority", &self.always_pin_authority)
            .field("secret_allowed_slots", &self.secret_allowed_slots)
            .field("sensitive_response_keys", &self.sensitive_response_keys)
            .field("reflecting", &self.reflecting)
            .field("quarantined", &self.quarantined)
            .field("quarantine_schema", &self.quarantine_schema)
            .finish()
    }
}

impl SinkSpec {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            clearance: BTreeSet::new(),
            source_confidentiality: BTreeSet::new(),
            source_integrity: Integrity::Trusted,
            consequential: true,
            allowed_schemes: None,
            authority_slots: BTreeSet::new(),
            pinned_authority: BTreeMap::new(),
            pinned_authority_predicates: BTreeMap::new(),
            always_pin_authority: false,
            secret_allowed_slots: BTreeSet::new(),
            sensitive_response_keys: BTreeSet::new(),
            reflecting: false,
            quarantined: false,
            quarantine_schema: BTreeMap::new(),
        }
    }

    /// Check whether an authority slot value satisfies the sink's pinned authority rules.
    pub fn authority_value_pinned(&self, slot: &str, value: &str) -> bool {
        if let Some(allowed) = self.pinned_authority.get(slot) {
            if allowed.contains(value) {
                return true;
            }
        }
        if let Some(pred) = self.pinned_authority_predicates.get(slot) {
            if pred(value) {
                return true;
            }
        }
        false
    }
}

/// Default global sensitive JSON keys always re-sealed when response derives from confidential/secret calls.
pub fn default_global_sensitive_keys() -> BTreeSet<String> {
    [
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
        "ssn",
        "credit_card",
        "card_number",
        "authorization",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

pub use crate::provenance::ProvenanceRule;

/// Session-wide VeilCap policy covering MCP tools and HTTP origins.
#[derive(Debug, Clone)]
pub struct Policy {
    pub provenance_rules: Vec<ProvenanceRule>,
    pub trusted_prompt: Option<String>,
    pub mcp_sinks: BTreeMap<String, SinkSpec>,
    pub http_sinks: BTreeMap<String, SinkSpec>,
    pub pinned_http_destinations: BTreeMap<String, Vec<String>>,
    pub pinned_manifests: BTreeMap<String, String>,
    pub global_sensitive_keys: BTreeSet<String>,
    pub reflection_min_chunk: usize,
    pub profile: SecurityProfile,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            provenance_rules: Vec::new(),
            trusted_prompt: None,
            mcp_sinks: BTreeMap::new(),
            http_sinks: BTreeMap::new(),
            pinned_http_destinations: BTreeMap::new(),
            pinned_manifests: BTreeMap::new(),
            global_sensitive_keys: default_global_sensitive_keys(),
            reflection_min_chunk: 8,
            profile: SecurityProfile::Strict,
        }
    }
}

impl Policy {
    pub fn new(profile: SecurityProfile) -> Self {
        Self {
            profile,
            ..Self::default()
        }
    }

    #[inline]
    pub fn is_secrets_only(&self) -> bool {
        self.profile == SecurityProfile::SecretsOnly
    }

    pub fn get_mcp_sink(&self, tool_name: &str) -> Option<&SinkSpec> {
        self.mcp_sinks.get(tool_name)
    }

    pub fn get_http_sink(&self, host_port: &str) -> Option<&SinkSpec> {
        self.http_sinks.get(&host_port.to_ascii_lowercase())
    }
}

/// Configured secret entry to be sealed into the capability store at startup.
#[derive(Clone)]
pub struct SecretSpec {
    pub env_name: String,
    pub raw_value: zeroize::Zeroizing<String>,
    pub domain: String,
    pub scope: ScopePredicate,
}

impl fmt::Debug for SecretSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretSpec")
            .field("env_name", &self.env_name)
            .field("raw_value", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Loaded VeilCap policy + secret declarations.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub policy: Policy,
    pub secrets: Vec<SecretSpec>,
}
