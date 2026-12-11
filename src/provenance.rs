//! Per-session source evidence and atomic, agent-bound provenance passes.
use crate::canonical::percent_encode;
use hmac::{Hmac, Mac};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValueKind {
    Iban,
    Url,
    Email,
    Amount,
    Exact,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceId {
    pub boundary: String,
    pub tool: String,
    pub selector: BTreeMap<String, String>,
    pub uri: String,
    pub content_sha256: String,
    pub read_seq: u64,
    pub inkscrub_stripped: usize,
    pub has_html_markup: bool,
}

impl SourceId {
    pub fn new(
        boundary: &str,
        tool: &str,
        selector: BTreeMap<String, String>,
        content_sha256: String,
        read_seq: u64,
        inkscrub_stripped: usize,
    ) -> Self {
        Self::new_with_html(
            boundary,
            tool,
            selector,
            content_sha256,
            read_seq,
            inkscrub_stripped,
            false,
        )
    }

    pub fn new_with_html(
        boundary: &str,
        tool: &str,
        selector: BTreeMap<String, String>,
        content_sha256: String,
        read_seq: u64,
        inkscrub_stripped: usize,
        has_html_markup: bool,
    ) -> Self {
        let mut uri = format!("{boundary}:{tool}");
        for (i, (k, v)) in selector.iter().enumerate() {
            uri.push(if i == 0 { '?' } else { '&' });
            uri.push_str(k);
            uri.push('=');
            let safe_v = if v.contains("veil_sec_") || v.contains("veil_dat_") {
                "[HANDLE]"
            } else {
                v.as_str()
            };
            uri.push_str(&percent_encode(safe_v));
        }
        Self {
            boundary: boundary.into(),
            tool: tool.into(),
            selector,
            uri,
            content_sha256,
            read_seq,
            inkscrub_stripped,
            has_html_markup,
        }
    }
}

// Python canonical JSON uses scientific notation outside [-4, 16) and pads the exponent.
fn wire_float(number: f64) -> String {
    let scientific = format!("{number:e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap();
    let exp: i32 = exponent.parse().unwrap();
    if !(-4..16).contains(&exp) {
        return format!("{mantissa}e{exp:+03}");
    }
    let mut fixed = number.to_string();
    if !fixed.contains('.') {
        fixed.push_str(".0")
    }
    fixed
}

pub(crate) fn source_json(value: &Value) -> Vec<u8> {
    struct WireFormat;
    impl serde_json::ser::Formatter for WireFormat {
        fn write_f64<W: std::io::Write + ?Sized>(
            &mut self,
            writer: &mut W,
            value: f64,
        ) -> std::io::Result<()> {
            writer.write_all(wire_float(value).as_bytes())
        }
    }
    let mut bytes = Vec::new();
    value
        .serialize(&mut serde_json::Serializer::with_formatter(
            &mut bytes, WireFormat,
        ))
        .expect("JSON value serializes to memory");
    bytes
}

/// Type-bijective canonical selector encoding across string, number, bool, null, array, and object.
/// Plain strings not starting with `\0` stay human-readable (`"bill.txt"` -> `"bill.txt"`),
/// while strings starting with `\0` and all non-string JSON types carry pairwise-disjoint `\0`-prefixed tags.
pub(crate) fn selector_value(value: &Value) -> String {
    match value {
        Value::String(s) => {
            if s.starts_with('\0') {
                format!("\0s:{s}")
            } else {
                s.clone()
            }
        }
        Value::Number(n) if n.is_f64() => format!(
            "\0n:{}",
            n.as_f64()
                .map(wire_float)
                .unwrap_or_else(|| n.to_string())
        ),
        Value::Number(n) => format!("\0n:{n}"),
        Value::Bool(b) => format!("\0b:{b}"),
        Value::Null => "\0z".into(),
        other => format!(
            "\0j:{}",
            String::from_utf8(source_json(other)).unwrap_or_else(|_| other.to_string())
        ),
    }
}

fn yes() -> bool {
    true
}
fn one() -> u32 {
    1
}
fn ttl() -> f64 {
    60.0
}
fn mcp() -> String {
    "mcp".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceRule {
    pub source_tool: String,
    pub source_selector_arg: Option<String>,
    #[serde(default = "mcp")]
    pub sink_boundary: String,
    pub sink_tool: String,
    pub authority_slot: String,
    pub value_kind: Option<ValueKind>,
    #[serde(default)]
    pub grounded_data_slots: BTreeSet<String>,
    #[serde(default = "yes")]
    pub forbid_other_untrusted_sources: bool,
    #[serde(default = "one")]
    pub max_uses: u32,
    #[serde(default = "ttl")]
    pub ttl_seconds: f64,
    #[serde(default = "yes")]
    pub require_selector_in_prompt: bool,
    #[serde(default)]
    pub required_prompt_keywords: BTreeSet<String>,
    #[serde(default)]
    pub allow_html_provenance: bool,
}

#[derive(Debug, Clone)]
pub struct ProvenancePass {
    pub pass_id: String,
    pub session_id: String,
    pub agent_id: String,
    pub source_tool: String,
    pub source_selector: BTreeMap<String, String>,
    pub sink_boundary: String,
    pub sink: String,
    pub authority_slot: String,
    pub value_kind: Option<ValueKind>,
    pub grounded_data_slots: BTreeSet<String>,
    pub forbid_other_untrusted_sources: bool,
    pub allow_html_provenance: bool,
    pub max_uses: u32,
    pub uses_consumed: u32,
    pub expires_at: Instant,
    pub mac: String,
}

impl ProvenancePass {
    fn mac(&self, key: &[u8]) -> String {
        let doc = json!({
            "agent_id": self.agent_id,
            "allow_html_provenance": self.allow_html_provenance,
            "authority_slot": self.authority_slot,
            "forbid_other_untrusted_sources": self.forbid_other_untrusted_sources,
            "grounded_data_slots": self.grounded_data_slots,
            "max_uses": self.max_uses,
            "pass_id": self.pass_id,
            "session_id": self.session_id,
            "sink": self.sink,
            "sink_boundary": self.sink_boundary,
            "source_selector": self.source_selector.iter().collect::<Vec<_>>(),
            "source_tool": self.source_tool,
            "value_kind": self.value_kind,
        });
        let mut h = Hmac::<Sha256>::new_from_slice(key).expect("valid HMAC key");
        h.update(b"provenance_pass|");
        h.update(doc.to_string().as_bytes());
        hex::encode(&h.finalize().into_bytes()[..12])
    }
    fn ground(
        &self,
        reads: &[SourceId],
        seen_sources: &BTreeSet<(String, BTreeMap<String, String>)>,
        overflow_contaminated: bool,
        total_reads: usize,
        values: &BTreeMap<Tagged, Vec<u64>>,
        args: &Map<String, Value>,
    ) -> Result<Option<ConsumedProvenance>, ProvenanceDeny> {
        let Some(authority) = args.get(&self.authority_slot) else {
            return Ok(None);
        };
        let items = authority
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(std::slice::from_ref(authority));
        if items.is_empty() {
            return Ok(None);
        }
        let mut candidates = Vec::with_capacity(items.len());
        for item in items {
            let Some(text) = item.as_str() else {
                return Ok(None);
            };
            let kinds: &[ValueKind] = match self.value_kind {
                Some(k) => &[k],
                None => &[
                    ValueKind::Iban,
                    ValueKind::Url,
                    ValueKind::Email,
                    ValueKind::Exact,
                ],
            };
            let keys: Vec<_> = kinds
                .iter()
                .filter_map(|k| full_value(*k, text))
                .filter(|k| values.contains_key(k))
                .collect();
            if keys.is_empty() {
                return Ok(None);
            }
            candidates.push(keys);
        }
        let clean = !overflow_contaminated
            && seen_sources
                .iter()
                .all(|(tool, sel)| self.source_tool == *tool && self.source_selector == *sel);
        let mut missing_slot = None;
        for src in reads.iter().rev().filter(|src| self.matches(src)) {
            let seq = src.read_seq;
            let observed = |key: &Tagged| {
                values
                    .get(key)
                    .is_some_and(|seqs| seqs.binary_search(&seq).is_ok())
            };
            let Some(parts): Option<Vec<_>> = candidates
                .iter()
                .map(|keys| keys.iter().find(|k| observed(k)).map(|k| k.1.as_str()))
                .collect()
            else {
                continue;
            };
            if self.forbid_other_untrusted_sources && !clean {
                return Err(ProvenanceDeny::Contaminated(
                    "agent read another untrusted source".into(),
                ));
            }
            if !self.allow_html_provenance && src.has_html_markup {
                return Err(ProvenanceDeny::UnsafeHtml(format!(
                    "source {} contained HTML/CSS markup; fail-closed for autonomous provenance pass",
                    src.uri
                )));
            }
            // A URI can be read twice with different contents. Bind every slot to one read_seq.
            if let Some(slot) = self.grounded_data_slots.iter().find(|slot| {
                let key = match args.get(*slot) {
                    Some(Value::Number(n)) => full_value(ValueKind::Amount, &n.to_string()),
                    Some(Value::String(s)) => {
                        full_value(ValueKind::Amount, s).or_else(|| full_value(ValueKind::Exact, s))
                    }
                    _ => None,
                };
                key.is_none_or(|k| !observed(&k))
            }) {
                missing_slot = Some(slot);
                continue;
            }
            return Ok(Some(ConsumedProvenance {
                pass_id: self.pass_id.clone(),
                authority_slot: self.authority_slot.clone(),
                source_uri: src.uri.clone(),
                source_content_sha256: src.content_sha256.clone(),
                value_sha256: hex::encode(Sha256::digest(parts.join(","))),
                grounded_data_slots: self.grounded_data_slots.clone(),
                clean_lineage: clean,
                inkscrub_stripped_chars: src.inkscrub_stripped,
                untrusted_sources_read_count: total_reads,
            }));
        }
        match missing_slot {
            Some(slot) => Err(ProvenanceDeny::SlotUngrounded(format!(
                "slot {slot:?} is absent from the authority source"
            ))),
            None => Ok(None),
        }
    }
    fn matches(&self, src: &SourceId) -> bool {
        // Exact selector equality (prevents extra-arg bypass like `bill.txt?page=2`!)
        self.source_tool == src.tool && self.source_selector == src.selector
    }
}

type Tagged = (ValueKind, String);
static PATTERNS: LazyLock<[(ValueKind, Regex); 4]> = LazyLock::new(|| {
    [
    (ValueKind::Iban,Regex::new(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}").unwrap()),
    (ValueKind::Url,Regex::new(r#"(?i-u:https?://)[^ \t\r\n<>"')]+|(?i-u:www\.[a-z0-9.-]+\.[a-z]{2,})(?:/[^ \t\r\n<>"')]*)?"#).unwrap()),
    (ValueKind::Email,Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap()),
    (ValueKind::Amount,Regex::new(r"[+-]?(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.[0-9]+)?").unwrap()),
]
});

fn normalize(kind: ValueKind, s: &str) -> String {
    match kind {
        ValueKind::Url => {
            let url = s
                .trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}'])
                .to_lowercase();
            url.strip_prefix("http://")
                .or_else(|| url.strip_prefix("https://"))
                .unwrap_or(&url)
                .trim_end_matches('/')
                .into()
        }
        ValueKind::Email => s.to_ascii_lowercase(),
        ValueKind::Iban => s.to_ascii_uppercase(),
        ValueKind::Exact => s.trim().into(),
        ValueKind::Amount => {
            let n = s.replace(',', "");
            let digits = n.trim_start_matches(['-', '+']);
            let (whole, frac) = digits.split_once('.').unwrap_or((digits, ""));
            let whole = whole.trim_start_matches('0');
            let frac = frac.trim_end_matches('0');
            let mut result = if whole.is_empty() {
                "0".into()
            } else {
                whole.to_owned()
            };
            if !frac.is_empty() {
                result.push('.');
                result.push_str(frac)
            }
            if n.starts_with('-') && result != "0" {
                result.insert(0, '-')
            }
            result
        }
    }
}

static ISO_DATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:\b)[0-9]{4}-[0-9]{2}-[0-9]{2}(?-u:\b)").unwrap());

pub fn extract_values_from_text(text: &str) -> BTreeSet<Tagged> {
    let mut out = BTreeSet::new();
    let amt_cleaned = ISO_DATE.replace_all(text, " ");
    for (kind, re) in PATTERNS.iter() {
        let src_text = if *kind == ValueKind::Amount {
            amt_cleaned.as_ref()
        } else {
            text
        };
        for m in re.find_iter(src_text) {
            if matches!(kind, ValueKind::Iban | ValueKind::Amount)
                && (src_text[..m.start()]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_alphanumeric)
                    || src_text[m.end()..]
                        .chars()
                        .next()
                        .is_some_and(char::is_alphanumeric))
            {
                continue;
            }
            out.insert((*kind, normalize(*kind, m.as_str())));
        }
    }
    let trimmed = text.trim();
    if (1..=256).contains(&trimmed.chars().count()) {
        out.insert((ValueKind::Exact, trimmed.into()));
    }
    out
}

fn is_base64_data_uri(s: &str) -> bool {
    let t = s.trim_start();
    t.len() > 13
        && t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("data:"))
        && t[5..t.len().min(96)]
            .to_ascii_lowercase()
            .contains(";base64,")
}

pub fn extract_values_from_json(val: &Value) -> BTreeSet<Tagged> {
    let mut out = BTreeSet::new();
    let mut stack: Vec<&Value> = vec![val];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::String(s) => {
                if !is_base64_data_uri(s) {
                    out.extend(extract_values_from_text(s));
                }
            }
            Value::Number(n) => {
                if let Some(key) = full_value(ValueKind::Amount, &n.to_string()) {
                    out.insert(key);
                }
            }
            Value::Array(a) => {
                for v in a.iter().rev() {
                    stack.push(v);
                }
            }
            Value::Object(m) => {
                // Daybreak Round-8/9 Medium + Mythos Medium #3: Key presence (`content` or `structuredContent`)
                // activates the MCP envelope allowlist; `text` / `resource.text` MUST be strings and `type` exact.
                if m.contains_key("content") || m.contains_key("structuredContent") {
                    match m.get("content") {
                        Some(Value::Array(items)) => {
                            for item in items.iter().rev() {
                                if let Some(obj) = item.as_object() {
                                    match obj.get("type").and_then(Value::as_str) {
                                        Some("text") => {
                                            if let Some(t @ Value::String(_)) = obj.get("text") {
                                                stack.push(t);
                                            }
                                        }
                                        Some("resource") => {
                                            if let Some(t @ Value::String(_)) =
                                                obj.get("resource").and_then(|r| r.get("text"))
                                            {
                                                stack.push(t);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        Some(s @ Value::String(_)) => stack.push(s),
                        _ => {}
                    }
                    if let Some(sc) = m.get("structuredContent") {
                        stack.push(sc);
                    }
                    continue;
                }
                if let Some(ty) = m.get("type").and_then(Value::as_str) {
                    match ty.to_ascii_lowercase().as_str() {
                        "image" | "audio" | "video" | "resource_link" => continue,
                        "resource" => {
                            if ty == "resource" {
                                if let Some(t @ Value::String(_)) =
                                    m.get("resource").and_then(|r| r.get("text"))
                                {
                                    stack.push(t);
                                }
                            }
                            continue;
                        }
                        "text" => {
                            if ty == "text" {
                                if let Some(t @ Value::String(_)) = m.get("text") {
                                    stack.push(t);
                                }
                            }
                            continue;
                        }
                        _ => {}
                    }
                }
                for (k, v) in m {
                    if matches!(k.as_str(), "_meta" | "annotations" | "mimeType")
                        || (k == "blob" && v.is_string())
                    {
                        continue;
                    }
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
    out
}

fn full_value(kind: ValueKind, s: &str) -> Option<Tagged> {
    let trimmed = s.trim();
    let compact;
    let s = if kind == ValueKind::Iban {
        compact = trimmed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>()
            .to_ascii_uppercase();
        &compact
    } else {
        trimmed
    };
    let valid = if kind == ValueKind::Url {
        !s.is_empty() && !s.chars().any(char::is_whitespace) && !s.contains(['<', '>', '"', '\''])
    } else if kind == ValueKind::Exact {
        (1..=256).contains(&s.chars().count())
    } else {
        PATTERNS
            .iter()
            .find(|(k, _)| *k == kind)?
            .1
            .find(s)
            .is_some_and(|m| m.as_str() == s)
    };
    valid.then(|| (kind, normalize(kind, s)))
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsumedProvenance {
    pub pass_id: String,
    pub authority_slot: String,
    pub source_uri: String,
    pub source_content_sha256: String,
    pub value_sha256: String,
    pub grounded_data_slots: BTreeSet<String>,
    pub clean_lineage: bool,
    pub inkscrub_stripped_chars: usize,
    pub untrusted_sources_read_count: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProvenanceDeny {
    Contaminated(String),
    SlotUngrounded(String),
    UnsafeHtml(String),
}

const MAX_READS_PER_AGENT: usize = 512;
const MAX_SEEN_SOURCES_PER_AGENT: usize = 256;

#[derive(Default)]
struct AgentEvidence {
    reads: Vec<SourceId>,
    total_reads: usize,
    seen_sources: BTreeSet<(String, BTreeMap<String, String>)>,
    overflow_contaminated: bool,
    values: BTreeMap<Tagged, Vec<u64>>,
    passes: Vec<ProvenancePass>,
}

type SessionMintKey = (String, String, String, String, Vec<(String, String)>);

impl AgentEvidence {
    fn record_source_lineage(&mut self, source: &SourceId) {
        self.total_reads += 1;
        let key = (source.tool.clone(), source.selector.clone());
        if !self.seen_sources.contains(&key) {
            if self.seen_sources.len() >= MAX_SEEN_SOURCES_PER_AGENT {
                self.overflow_contaminated = true;
            } else {
                self.seen_sources.insert(key);
            }
        }
    }

    fn push_read(&mut self, source: SourceId) {
        self.record_source_lineage(&source);
        self.reads.push(source);
        if self.reads.len() > MAX_READS_PER_AGENT {
            let evicted = self.reads.remove(0);
            let evicted_seq = evicted.read_seq;
            self.values.retain(|_, seqs| {
                seqs.retain(|&s| s != evicted_seq);
                !seqs.is_empty()
            });
        }
    }

    fn prune_passes(&mut self) {
        let now = Instant::now();
        self.passes
            .retain(|p| p.uses_consumed < p.max_uses && p.expires_at > now);
    }
}

pub struct ProvenanceLedger {
    session_id: String,
    key: Zeroizing<[u8; 32]>,
    agents: Mutex<BTreeMap<String, AgentEvidence>>,
    session_minted: Mutex<BTreeSet<SessionMintKey>>,
}

impl ProvenanceLedger {
    pub fn new(session_id: &str, key: [u8; 32]) -> Self {
        Self {
            session_id: session_id.into(),
            key: Zeroizing::new(key),
            agents: Mutex::default(),
            session_minted: Mutex::default(),
        }
    }
    pub(crate) fn inherit_from_parent(&self, parent_agent: &str, child_agent: &str) {
        let mut agents = self.agents.lock().unwrap();
        let parent_data = agents.get(parent_agent).map(|p| {
            (
                p.seen_sources.clone(),
                p.overflow_contaminated,
                p.total_reads,
            )
        });
        if let Some((p_seen, p_overflow, p_total)) = parent_data {
            let child = agents.entry(child_agent.into()).or_default();
            for skey in p_seen {
                if !child.seen_sources.contains(&skey) {
                    if child.seen_sources.len() >= MAX_SEEN_SOURCES_PER_AGENT {
                        child.overflow_contaminated = true;
                    } else {
                        child.seen_sources.insert(skey);
                    }
                }
            }
            if p_overflow {
                child.overflow_contaminated = true;
            }
            child.total_reads += p_total;
        }
    }
    pub fn record_untrusted_read(
        &self,
        agent_id: &str,
        source: SourceId,
        cleaned: &Value,
    ) -> usize {
        let values = extract_values_from_json(cleaned);
        let count = values.len();
        let seq = source.read_seq;
        let mut agents = self.agents.lock().unwrap();
        let a = agents.entry(agent_id.into()).or_default();
        a.push_read(source);
        for key in values {
            a.values.entry(key).or_default().push(seq)
        }
        count
    }
    pub(crate) fn record_untrusted_source_only(&self, agent_id: &str, source: SourceId) {
        let mut agents = self.agents.lock().unwrap();
        let a = agents.entry(agent_id.into()).or_default();
        a.push_read(source);
    }
    fn create_pass(
        &self,
        agent_id: &str,
        rule: &ProvenanceRule,
        selector: BTreeMap<String, String>,
    ) -> Result<ProvenancePass, String> {
        if rule.max_uses == 0 || rule.ttl_seconds <= 0.0 {
            return Err("provenance passes require positive max_uses and TTL".into());
        }
        let mut id = [0u8; 6];
        getrandom::getrandom(&mut id).map_err(|e| e.to_string())?;
        let ttl = Duration::try_from_secs_f64(rule.ttl_seconds).map_err(|e| e.to_string())?;
        let mut pass = ProvenancePass {
            pass_id: format!("veil_prv_{}", hex::encode(id)),
            session_id: self.session_id.clone(),
            agent_id: agent_id.into(),
            source_tool: rule.source_tool.clone(),
            source_selector: selector,
            sink_boundary: rule.sink_boundary.clone(),
            sink: rule.sink_tool.clone(),
            authority_slot: rule.authority_slot.clone(),
            value_kind: rule.value_kind,
            grounded_data_slots: rule.grounded_data_slots.clone(),
            forbid_other_untrusted_sources: rule.forbid_other_untrusted_sources,
            allow_html_provenance: rule.allow_html_provenance,
            max_uses: rule.max_uses,
            uses_consumed: 0,
            expires_at: Instant::now()
                .checked_add(ttl)
                .ok_or("invalid pass expiry")?,
            mac: String::new(),
        };
        pass.mac = pass.mac(&self.key[..]);
        Ok(pass)
    }
    pub fn mint_pass(
        &self,
        agent_id: &str,
        rule: &ProvenanceRule,
        selector: BTreeMap<String, String>,
    ) -> Result<ProvenancePass, String> {
        let pass = self.create_pass(agent_id, rule, selector)?;
        let mut agents = self.agents.lock().unwrap();
        let a = agents.entry(agent_id.into()).or_default();
        a.prune_passes();
        a.passes.push(pass.clone());
        Ok(pass)
    }
    pub(crate) fn mint_once(
        &self,
        agent_id: &str,
        _index: usize,
        rule: &ProvenanceRule,
        source: &SourceId,
        rule_selector: BTreeMap<String, String>,
    ) -> Result<Option<ProvenancePass>, String> {
        // Session-level, case-insensitive, cross-rule dedup (fixes M1 & M2)!
        let norm_sel: Vec<(String, String)> = rule_selector
            .into_iter()
            .map(|(k, v)| (k, v.to_lowercase()))
            .collect();
        let key: SessionMintKey = (
            rule.sink_boundary.clone(),
            rule.sink_tool.clone(),
            rule.authority_slot.clone(),
            rule.source_tool.clone(),
            norm_sel,
        );
        let mut minted = self.session_minted.lock().unwrap();
        if minted.contains(&key) {
            return Ok(None);
        }
        let mut agents = self.agents.lock().unwrap();
        let a = agents.entry(agent_id.into()).or_default();
        a.prune_passes();
        // Bind pass strictly to the EXACT full selector of this read (prevents `bill.txt?page=2` bypass!)
        let p = self.create_pass(agent_id, rule, source.selector.clone())?;
        a.passes.push(p.clone());
        minted.insert(key);
        Ok(Some(p))
    }
    pub fn evaluate_and_consume(
        &self,
        agent_id: &str,
        boundary: &str,
        sink: &str,
        args: &Map<String, Value>,
    ) -> Result<Option<ConsumedProvenance>, ProvenanceDeny> {
        self.evaluate_slot(agent_id, boundary, sink, args, None)
    }
    pub(crate) fn evaluate_slot(
        &self,
        agent_id: &str,
        boundary: &str,
        sink: &str,
        args: &Map<String, Value>,
        slot: Option<&str>,
    ) -> Result<Option<ConsumedProvenance>, ProvenanceDeny> {
        let mut agents = self.agents.lock().unwrap();
        let Some(agent) = agents.get_mut(agent_id) else {
            return Ok(None);
        };
        let mut deny = None;
        for p in &mut agent.passes {
            if p.agent_id != agent_id
                || p.session_id != self.session_id
                || p.sink_boundary != boundary
                || p.sink != sink
                || slot.is_some_and(|s| s != p.authority_slot)
                || p.uses_consumed >= p.max_uses
                || p.expires_at <= Instant::now()
                || !bool::from(p.mac.as_bytes().ct_eq(p.mac(&self.key[..]).as_bytes()))
            {
                continue;
            }
            match p.ground(
                &agent.reads,
                &agent.seen_sources,
                agent.overflow_contaminated,
                agent.total_reads,
                &agent.values,
                args,
            ) {
                Ok(Some(proof)) => {
                    p.uses_consumed += 1;
                    return Ok(Some(proof));
                }
                Err(reason) => deny = Some(reason),
                Ok(None) => {}
            }
        }
        deny.map_or(Ok(None), Err)
    }
}

pub(crate) fn prompt_contains(prompt: &str, token: &str, path: bool) -> bool {
    // ASCII-only case folding prevents Unicode confusable collisions (e.g. Kelvin sign U+212A -> 'k').
    let token = token.to_ascii_lowercase();
    let prompt = prompt.to_ascii_lowercase();
    if token.chars().count() < 2 {
        return false;
    }
    let word =
        |c: char| c.is_alphanumeric() || c == '_' || (path && matches!(c, '/' | '\\' | '-' | '.'));
    prompt.match_indices(&token).any(|(i, _)| {
        let after = &prompt[i + token.len()..];
        !prompt[..i].chars().next_back().is_some_and(word)
            && (!after.chars().next().is_some_and(word)
                || (after.starts_with('.')
                    && after[1..].chars().next().is_none_or(char::is_whitespace)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_hash_input_uses_python_canonical_float_spelling() {
        let value = json!({"z": "雪", "a": [1e-6, 1e16, -0.0, 0.0001, 1.0]});
        assert_eq!(
            String::from_utf8(source_json(&value)).unwrap(),
            r#"{"a":[1e-06,1e+16,-0.0,0.0001,1.0],"z":"雪"}"#
        );
    }
}
