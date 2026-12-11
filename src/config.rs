//! Declarative JSON policy & secret-registration loader for VeilCap drop-in CLI and adapters.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::canonical::canonicalize_hostname;
use crate::lattice::{
    is_canonical_scope_prefix, AuthorityPredicate, Integrity, LoadedConfig, Policy, ScopeBuilder,
    ScopePredicate, SecretSpec, SecurityProfile, SinkSpec,
};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error reading policy config: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid JSON in policy config: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid policy config: {0}")]
    Invalid(String),
}

fn expand_env_str(s: &str, lookup: &BTreeMap<String, String>) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = s[i + 2..].find('}') {
                let var = &s[i + 2..i + 2 + rel_end];
                let valid = !var.is_empty()
                    && var
                        .chars()
                        .enumerate()
                        .all(|(idx, c)| {
                            if idx == 0 {
                                c.is_ascii_alphabetic() || c == '_'
                            } else {
                                c.is_ascii_alphanumeric() || c == '_'
                            }
                        });
                if valid {
                    if let Some(val) = lookup.get(var) {
                        out.push_str(val);
                    } else {
                        out.push_str(&s[i..i + 2 + rel_end + 1]);
                    }
                    i += 2 + rel_end + 1;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn expand_env_value(val: &Value, lookup: &BTreeMap<String, String>) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(expand_env_str(k, lookup), expand_env_value(v, lookup));
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            Value::Array(arr.iter().map(|v| expand_env_value(v, lookup)).collect())
        }
        Value::String(s) => Value::String(expand_env_str(s, lookup)),
        other => other.clone(),
    }
}

fn get_string_set(obj: &serde_json::Map<String, Value>, key: &str) -> Option<BTreeSet<String>> {
    let arr = obj.get(key)?.as_array()?;
    Some(
        arr.iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
    )
}

fn parse_strict_string_vec(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<Vec<String>>, ConfigError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let arr = val
        .as_array()
        .ok_or_else(|| ConfigError::Invalid(format!("{key:?} must be a JSON array of strings")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            ConfigError::Invalid(format!("{key:?} array elements must be strings, got {item}"))
        })?;
        out.push(s.to_string());
    }
    Ok(Some(out))
}

pub fn parse_scope_value(raw: Option<&Value>) -> Result<ScopePredicate, ConfigError> {
    const ALLOWED_SCOPE_KEYS: &[&str] = &[
        "hosts",
        "ports",
        "path_prefixes",
        "methods",
        "schemes",
        "sinks",
        "slots",
        "allow_http",
        "allow_mcp",
    ];
    let Some(val) = raw else {
        return Ok(ScopePredicate::top());
    };
    if val.is_null() {
        return Ok(ScopePredicate::top());
    }
    let obj = val
        .as_object()
        .ok_or_else(|| ConfigError::Invalid("scope must be a JSON object".into()))?;

    for k in obj.keys() {
        if !ALLOWED_SCOPE_KEYS.contains(&k.as_str()) {
            return Err(ConfigError::Invalid(format!(
                "unknown scope key {k:?} (expected one of {ALLOWED_SCOPE_KEYS:?})"
            )));
        }
    }

    let mut b = ScopeBuilder::default();
    if let Some(hosts) = parse_strict_string_vec(obj, "hosts")? {
        let mut canon_hosts = BTreeSet::new();
        for h in hosts {
            let ch = canonicalize_hostname(&h).map_err(|e| {
                ConfigError::Invalid(format!("invalid hostname {h:?} in scope: {e}"))
            })?;
            canon_hosts.insert(ch);
        }
        b.allowed_hosts = Some(canon_hosts);
    }
    if let Some(ports_val) = obj.get("ports") {
        if !ports_val.is_null() {
            let ports = ports_val
                .as_array()
                .ok_or_else(|| ConfigError::Invalid("\"ports\" must be a JSON array".into()))?;
            let mut parsed_ports = BTreeSet::new();
            for p in ports {
                let n = p
                    .as_u64()
                    .ok_or_else(|| ConfigError::Invalid(format!("invalid port in scope: {p}")))?;
                let port = u16::try_from(n)
                    .ok()
                    .filter(|&pt| pt >= 1)
                    .ok_or_else(|| ConfigError::Invalid(format!("port out of range: {n}")))?;
                parsed_ports.insert(port);
            }
            b.allowed_ports = Some(parsed_ports);
        }
    }
    if let Some(prefixes) = parse_strict_string_vec(obj, "path_prefixes")? {
        for p in &prefixes {
            if !is_canonical_scope_prefix(p) {
                return Err(ConfigError::Invalid(format!(
                    "non-canonical path prefix in scope: {p:?}"
                )));
            }
        }
        b.allowed_path_prefixes = Some(prefixes);
    }
    if let Some(methods) = parse_strict_string_vec(obj, "methods")? {
        b.allowed_methods = Some(methods.into_iter().map(|s| s.to_ascii_uppercase()).collect());
    }
    if let Some(schemes) = parse_strict_string_vec(obj, "schemes")? {
        let mut sc_set = BTreeSet::new();
        for sc in schemes {
            let low = sc.to_ascii_lowercase();
            if low != "http" && low != "https" {
                return Err(ConfigError::Invalid(format!(
                    "unsupported URL scheme in scope: {sc:?}"
                )));
            }
            sc_set.insert(low);
        }
        b.allowed_schemes = Some(sc_set);
    }
    if let Some(sinks) = parse_strict_string_vec(obj, "sinks")? {
        b.allowed_sinks = Some(sinks.into_iter().collect());
    }
    if let Some(slots) = parse_strict_string_vec(obj, "slots")? {
        b.allowed_slots = Some(slots.into_iter().collect());
    }
    if let Some(v) = obj.get("allow_http") {
        if !v.is_null() {
            let flag = v.as_bool().ok_or_else(|| {
                ConfigError::Invalid("\"allow_http\" in scope must be a boolean".into())
            })?;
            b.allow_http = Some(flag);
        }
    }
    if let Some(v) = obj.get("allow_mcp") {
        if !v.is_null() {
            let flag = v.as_bool().ok_or_else(|| {
                ConfigError::Invalid("\"allow_mcp\" in scope must be a boolean".into())
            })?;
            b.allow_mcp = Some(flag);
        }
    }
    Ok(b.build())
}

fn parse_sink(name: &str, val: &Value) -> Result<SinkSpec, ConfigError> {
    let obj = val
        .as_object()
        .ok_or_else(|| ConfigError::Invalid(format!("sink {name:?} must be a JSON object")))?;

    let mut sink = SinkSpec::new(
        obj.get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(name),
    );
    if let Some(c) = get_string_set(obj, "clearance") {
        sink.clearance = c;
    }
    if let Some(sc) = get_string_set(obj, "source_confidentiality") {
        sink.source_confidentiality = sc;
    }
    if let Some(integ_val) = obj.get("source_integrity") {
        let integ = integ_val.as_str().ok_or_else(|| {
            ConfigError::Invalid(format!("sink {name:?} source_integrity must be a string"))
        })?;
        if integ.eq_ignore_ascii_case("UNTRUSTED") {
            sink.source_integrity = Integrity::Untrusted;
        } else if integ.eq_ignore_ascii_case("TRUSTED") {
            sink.source_integrity = Integrity::Trusted;
        } else {
            return Err(ConfigError::Invalid(format!(
                "sink {name:?} has invalid source_integrity {integ:?} (expected TRUSTED or UNTRUSTED)"
            )));
        }
    }
    if let Some(conseq) = obj.get("consequential").and_then(|v| v.as_bool()) {
        sink.consequential = conseq;
    }
    if let Some(schemes) = obj.get("allowed_schemes").and_then(|v| v.as_array()) {
        sink.allowed_schemes = Some(
            schemes
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
                .collect(),
        );
    }
    if let Some(auth_slots) = get_string_set(obj, "authority_slots") {
        sink.authority_slots = auth_slots;
    }
    if let Some(pa) = obj.get("pinned_authority").and_then(|v| v.as_object()) {
        for (slot, vals) in pa {
            if let Some(arr) = vals.as_array() {
                let set: BTreeSet<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                sink.pinned_authority.insert(slot.clone(), set);
            }
        }
    }
    if let Some(suffixes) = obj
        .get("pinned_authority_suffixes")
        .and_then(|v| v.as_object())
    {
        for (slot, v) in suffixes {
            if let Some(suf) = v.as_str() {
                let suf_low = suf.to_ascii_lowercase();
                let pred: AuthorityPredicate =
                    Arc::new(move |val: &str| val.to_ascii_lowercase().ends_with(&suf_low));
                sink.pinned_authority_predicates.insert(slot.clone(), pred);
            }
        }
    }
    if let Some(prefixes) = obj
        .get("pinned_authority_prefixes")
        .and_then(|v| v.as_object())
    {
        for (slot, v) in prefixes {
            if let Some(pre) = v.as_str() {
                let pre_owned = pre.to_string();
                let pred: AuthorityPredicate =
                    Arc::new(move |val: &str| val.starts_with(&pre_owned));
                sink.pinned_authority_predicates.insert(slot.clone(), pred);
            }
        }
    }
    if let Some(always_pin) = obj.get("always_pin_authority").and_then(|v| v.as_bool()) {
        sink.always_pin_authority = always_pin;
    }
    if let Some(secret_slots) = get_string_set(obj, "secret_allowed_slots") {
        sink.secret_allowed_slots = secret_slots;
    }
    if let Some(sens_keys) = get_string_set(obj, "sensitive_response_keys") {
        sink.sensitive_response_keys = sens_keys;
    }
    if let Some(reflecting) = obj.get("reflecting").and_then(|v| v.as_bool()) {
        sink.reflecting = reflecting;
    }
    if let Some(quarantined) = obj.get("quarantined").and_then(|v| v.as_bool()) {
        sink.quarantined = quarantined;
    }
    if let Some(qschema) = obj.get("quarantine_schema").and_then(|v| v.as_object()) {
        for (k, v) in qschema {
            if let Some(s) = v.as_str() {
                sink.quarantine_schema.insert(k.clone(), s.to_string());
            }
        }
    }
    Ok(sink)
}

/// Load a VeilCap policy + secret declarations from a parsed JSON object.
pub fn load_config_value(
    raw_cfg: &Value,
    extra_vars: Option<&BTreeMap<String, String>>,
) -> Result<LoadedConfig, ConfigError> {
    let mut lookup: BTreeMap<String, String> = env::vars().collect();
    if let Some(ev) = extra_vars {
        for (k, v) in ev {
            lookup.insert(k.clone(), v.clone());
        }
    }

    let expanded = expand_env_value(raw_cfg, &lookup);
    let root = expanded
        .as_object()
        .ok_or_else(|| ConfigError::Invalid("policy root must be a JSON object".into()))?;

    let profile = match root.get("profile").and_then(|v| v.as_str()) {
        Some(s) if s.eq_ignore_ascii_case("secrets-only") => SecurityProfile::SecretsOnly,
        Some(s) if s.eq_ignore_ascii_case("strict") => SecurityProfile::Strict,
        Some(other) => {
            return Err(ConfigError::Invalid(format!(
                "unknown security profile: {other:?}"
            )));
        }
        None => SecurityProfile::Strict,
    };

    let mut policy = Policy::new(profile);
    if let Some(rules) = root.get("provenance_rules") {
        policy.provenance_rules = serde_json::from_value(rules.clone())
            .map_err(|e| ConfigError::Invalid(format!("invalid provenance_rules: {e}")))?;
        if policy.provenance_rules.iter().any(|r| {
            r.max_uses == 0
                || r.ttl_seconds <= 0.0
                || std::time::Duration::try_from_secs_f64(r.ttl_seconds).is_err()
        }) {
            return Err(ConfigError::Invalid(
                "invalid provenance pass TTL or max_uses".into(),
            ));
        }
    }
    if let Some(prompt) = root.get("trusted_prompt") {
        policy.trusted_prompt = serde_json::from_value(prompt.clone())
            .map_err(|e| ConfigError::Invalid(format!("invalid trusted_prompt: {e}")))?;
    }

    if let Some(mcp_sinks) = root.get("mcp_sinks").and_then(|v| v.as_object()) {
        for (tool_name, s_raw) in mcp_sinks {
            policy
                .mcp_sinks
                .insert(tool_name.clone(), parse_sink(tool_name, s_raw)?);
        }
    }

    if let Some(http_sinks) = root.get("http_sinks").and_then(|v| v.as_object()) {
        for (host_port, s_raw) in http_sinks {
            let hp_low = host_port.to_ascii_lowercase();
            policy
                .http_sinks
                .insert(hp_low.clone(), parse_sink(&hp_low, s_raw)?);
            if let Some(pinned) = s_raw.get("pinned_paths").and_then(|v| v.as_array()) {
                let paths: Vec<String> = pinned
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                policy.pinned_http_destinations.insert(hp_low, paths);
            }
        }
    }

    if let Some(pinned_dests) = root
        .get("pinned_http_destinations")
        .and_then(|v| v.as_object())
    {
        for (host_port, prefixes) in pinned_dests {
            if let Some(arr) = prefixes.as_array() {
                let paths: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                policy
                    .pinned_http_destinations
                    .insert(host_port.to_ascii_lowercase(), paths);
            }
        }
    }

    if let Some(manifests) = root.get("pinned_manifests").and_then(|v| v.as_object()) {
        for (k, v) in manifests {
            if let Some(s) = v.as_str() {
                policy.pinned_manifests.insert(k.clone(), s.to_string());
            }
        }
    }

    let mut secrets = Vec::new();
    if let Some(sec_map) = root.get("secrets").and_then(|v| v.as_object()) {
        for (env_name, sec_raw) in sec_map {
            let sec_obj = sec_raw.as_object().ok_or_else(|| {
                ConfigError::Invalid(format!("secret {env_name:?} must be a JSON object"))
            })?;
            let raw_val = if let Some(val) = sec_obj.get("value").and_then(|v| v.as_str()) {
                val.to_string()
            } else if let Some(src_var) = sec_obj.get("from_env").and_then(|v| v.as_str()) {
                lookup.get(src_var).cloned().filter(|v| !v.is_empty()).ok_or_else(|| {
                    ConfigError::Invalid(format!(
                        "secret {env_name:?} references unset environment variable {src_var:?}"
                    ))
                })?
            } else {
                lookup
                    .get(env_name)
                    .cloned()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| {
                        ConfigError::Invalid(format!(
                            "secret {env_name:?} has neither 'value' nor set env var {env_name:?}"
                        ))
                    })?
            };

            let domain = sec_obj
                .get("domain")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ConfigError::Invalid(format!("secret {env_name:?} missing 'domain'"))
                })?
                .to_string();
            let scope = parse_scope_value(sec_obj.get("scope"))?;

            secrets.push(SecretSpec {
                env_name: env_name.clone(),
                raw_value: Zeroizing::new(raw_val),
                domain,
                scope,
            });
        }
    }

    Ok(LoadedConfig { policy, secrets })
}

/// Load a VeilCap JSON policy file from disk.
pub fn load_config_file(
    path: impl AsRef<Path>,
    extra_vars: Option<&BTreeMap<String, String>>,
) -> Result<LoadedConfig, ConfigError> {
    let raw_text = fs::read_to_string(path)?;
    let val: Value = crate::canonical::parse_canonical_json_str(&raw_text).map_err(|e| ConfigError::Invalid(e.to_string()))?;
    load_config_value(&val, extra_vars)
}
