//! Grammar-Typed AST Leaf-Terminal Unsealer (Invariant I4).
//!
//! Unseals opaque VeilCap capability handles (`veil_sec_*`, `veil_dat_*`) **strictly**
//! inside typed leaf terminals while preserving structural AST shape and blocking all
//! grammar breakout vectors:
//! - JSON string leaf terminals (`unseal_json_ast`, verifying before/after & round-trip `AstShape`,
//!   forbidding handles in object keys, pinning Authority Slots `A(S)` untouched, and restricting
//!   `slot_overrides` strictly to root-depth scalar string leaves).
//! - HTTP header values including RFC 7617 Basic Auth (`unseal_http_header_value`, blocking CRLF,
//!   NUL, control chars, and Basic Auth `:` username injection).
//! - URL query pairs (`unseal_query_pairs`, forbidding handles in query keys and re-encoding safely).
//! - `application/x-www-form-urlencoded` bodies (`unseal_form_urlencoded`).
//! - Strict outbound HTTP body media-type dispatch (`unseal_http_body`, zero prefix sniffing;
//!   rejects handles inside untyped `text/plain` / binary bodies).

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::canonical::{
    ast_shape, canonical_json_bytes, encode_query_pairs, has_control_char, parse_canonical_json,
    parse_query_pairs, validate_header_name_value, CanonicalError,
};
use crate::store::{contains_handle, find_handle_spans, SealedCell, StoreError};

/// Errors produced during grammar-typed leaf-terminal unsealing.
#[derive(Debug, Error)]
pub enum UnsealError {
    #[error("I4_CANONICAL_PARSE: {0}")]
    Canonical(#[from] CanonicalError),

    #[error("I4_GRAMMAR_BREAKOUT: {0}")]
    GrammarBreakout(String),

    #[error("I4_UNTYPED_BODY_UNSEAL: {0}")]
    UntypedBodyUnseal(String),

    #[error("{code}: {message}")]
    ResolverDenied { code: String, message: String },

    #[error("I1_INVALID_HANDLE: {0}")]
    Store(#[from] StoreError),
}

impl UnsealError {
    /// Construct a policy/authorization denial error from a handle resolver callback.
    pub fn denied(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::ResolverDenied {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Return the VeilCap invariant error code for audit logging and HTTP error responses.
    pub fn code(&self) -> &str {
        match self {
            Self::Canonical(_) => "I4_CANONICAL_PARSE",
            Self::GrammarBreakout(_) => "I4_GRAMMAR_BREAKOUT",
            Self::UntypedBodyUnseal(_) => "I4_UNTYPED_BODY_UNSEAL",
            Self::ResolverDenied { code, .. } => code.as_str(),
            Self::Store(e) => e.code().unwrap_or("I1_INVALID_HANDLE"),
        }
    }
}

/// Canonical `(key, value)` pair list for URL queries and form-urlencoded bodies.
pub type QueryPairs = Vec<(String, String)>;

/// Unseal all handle tokens inside a single scalar string leaf in a single non-recursive pass.
///
/// Because scanning runs strictly over the original `text` spans, a secret whose plaintext
/// happens to resemble a `veil_sec_*` token is never recursively re-unsealed.
pub fn unseal_string_leaf<F>(
    text: &str,
    slot: &str,
    resolve: &mut F,
) -> Result<(String, Vec<SealedCell>), UnsealError>
where
    F: FnMut(&str, &str) -> Result<SealedCell, UnsealError>,
{
    let spans = find_handle_spans(text);
    if spans.is_empty() {
        return Ok((text.to_string(), Vec::new()));
    }

    let mut out = String::with_capacity(text.len());
    let mut used = Vec::with_capacity(spans.len());
    let mut cursor = 0usize;

    for (start, end, token) in spans {
        out.push_str(&text[cursor..start]);
        let cell = resolve(token, slot)?;
        let raw_text = cell.as_text()?;
        out.push_str(raw_text);
        used.push(cell);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    Ok((out, used))
}

/// Unseal handles strictly in JSON string leaf terminals, verifying `AstShape` invariance.
///
/// Guarantees (Invariant I4 / R1-01 / R1-08a / R2-12c):
/// 1. Handles in JSON object keys are rejected with `UnsealError::GrammarBreakout`.
/// 2. `skip_top_level_keys` (Authority Slots `A(S)`) are strictly immutable across unsealing.
/// 3. `slot_overrides` applies **strictly** to root-depth (`depth == 0`) scalar string leaves;
///    nested objects and arrays reset to `slot_prefix`.
/// 4. Before-shape, after-shape, and canonical-JSON round-trip shape must be identical.
pub fn unseal_json_ast<F>(
    val: &Value,
    slot_prefix: &str,
    slot_overrides: Option<&BTreeMap<String, String>>,
    skip_top_level_keys: &BTreeSet<String>,
    resolve: &mut F,
) -> Result<(Value, Vec<SealedCell>), UnsealError>
where
    F: FnMut(&str, &str) -> Result<SealedCell, UnsealError>,
{
    let before_shape = ast_shape(val);
    struct JsonUnsealer<'a, F> {
        slot_prefix: &'a str,
        slot_overrides: Option<&'a BTreeMap<String, String>>,
        skip_top_level_keys: &'a BTreeSet<String>,
        resolve: &'a mut F,
        used_cells: Vec<SealedCell>,
    }

    impl<F> JsonUnsealer<'_, F>
    where
        F: FnMut(&str, &str) -> Result<SealedCell, UnsealError>,
    {
        fn walk(&mut self, node: &Value, current_slot: &str, depth: usize) -> Result<Value, UnsealError> {
            match node {
                Value::Object(map) => {
                    let mut new_map = Map::with_capacity(map.len());
                    for (k, v) in map {
                        if contains_handle(k) {
                            return Err(UnsealError::GrammarBreakout(format!(
                                "handle forbidden in JSON object key: {k:?}"
                            )));
                        }
                        if depth == 0 && self.skip_top_level_keys.contains(k) {
                            // Authority slots A(S) are strictly immutable across unsealing
                            new_map.insert(k.clone(), v.clone());
                            continue;
                        }
                        let child_slot = if depth == 0 && v.is_string() {
                            self.slot_overrides
                                .and_then(|ov| ov.get(k))
                                .map(String::as_str)
                                .unwrap_or(self.slot_prefix)
                        } else {
                            self.slot_prefix
                        };
                        let unsealed_v = self.walk(v, child_slot, depth + 1)?;
                        new_map.insert(k.clone(), unsealed_v);
                    }
                    Ok(Value::Object(new_map))
                }
                Value::Array(items) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        out.push(self.walk(item, self.slot_prefix, depth + 1)?);
                    }
                    Ok(Value::Array(out))
                }
                Value::String(s) => {
                    let (unsealed, cells) = unseal_string_leaf(s, current_slot, self.resolve)?;
                    self.used_cells.extend(cells);
                    Ok(Value::String(unsealed))
                }
                other => Ok(other.clone()),
            }
        }
    }

    let mut unsealer = JsonUnsealer {
        slot_prefix,
        slot_overrides,
        skip_top_level_keys,
        resolve,
        used_cells: Vec::new(),
    };
    let unsealed = unsealer.walk(val, slot_prefix, 0)?;
    let used_cells = unsealer.used_cells;

    let after_shape = ast_shape(&unsealed);
    if before_shape != after_shape {
        return Err(UnsealError::GrammarBreakout(
            "AST_Shape invariant violated during JSON leaf unsealing".to_string(),
        ));
    }

    let roundtrip_bytes = canonical_json_bytes(&unsealed)?;
    let roundtripped = parse_canonical_json(&roundtrip_bytes)?;
    if ast_shape(&roundtripped) != before_shape {
        return Err(UnsealError::GrammarBreakout(
            "JSON round-trip AST_Shape invariant violated".to_string(),
        ));
    }

    Ok((unsealed, used_cells))
}

/// Unseal handles inside an HTTP header value, including RFC 7617 Basic Auth credentials.
///
/// Rejects CRLF, NUL, and other control characters both before and after unsealing, and
/// rejects `:` inside an unsealed Basic Auth username.
pub fn unseal_http_header_value<F>(
    header_name: &str,
    header_value: &str,
    resolve: &mut F,
) -> Result<(String, Vec<SealedCell>), UnsealError>
where
    F: FnMut(&str, &str) -> Result<SealedCell, UnsealError>,
{
    validate_header_name_value(header_name, header_value)?;
    let slot = format!("header:{}", header_name.to_ascii_lowercase());

    if header_name.eq_ignore_ascii_case("authorization")
        && header_value.len() >= 6
        && header_value.as_bytes()[..6].eq_ignore_ascii_case(b"basic ")
    {
        let b64_part = header_value[6..].trim();
        let decoded_bytes = B64_STANDARD.decode(b64_part.as_bytes()).map_err(|e| {
            CanonicalError::ParseError(format!("invalid Basic Auth base64 encoding: {e}"))
        })?;
        let decoded_str = std::str::from_utf8(&decoded_bytes).map_err(|e| {
            CanonicalError::ParseError(format!("invalid UTF-8 in Basic Auth credential: {e}"))
        })?;

        let (user_part, pass_part) = decoded_str.split_once(':').ok_or_else(|| {
            CanonicalError::ParseError("malformed Basic Auth credential (missing ':')".to_string())
        })?;

        let (unsealed_user, mut cells_u) = unseal_string_leaf(user_part, &slot, resolve)?;
        let (unsealed_pass, cells_p) = unseal_string_leaf(pass_part, &slot, resolve)?;

        if unsealed_user.contains(':') {
            return Err(UnsealError::GrammarBreakout(
                "unsealed Basic Auth username contains ':' delimiter".to_string(),
            ));
        }
        if has_control_char(&unsealed_user) || has_control_char(&unsealed_pass) {
            return Err(UnsealError::GrammarBreakout(
                "unsealed Basic Auth value contains control characters".to_string(),
            ));
        }

        let combined = format!("{unsealed_user}:{unsealed_pass}");
        let reencoded = B64_STANDARD.encode(combined.as_bytes());
        cells_u.extend(cells_p);
        return Ok((format!("Basic {reencoded}"), cells_u));
    }

    let (unsealed, cells) = unseal_string_leaf(header_value, &slot, resolve)?;
    if has_control_char(&unsealed) {
        return Err(UnsealError::GrammarBreakout(format!(
            "unsealed value in header {header_name:?} contains forbidden CRLF/control characters"
        )));
    }
    Ok((unsealed, cells))
}

/// Unseal handles strictly in URL query / form-urlencoded values (keys cannot contain handles).
pub fn unseal_query_pairs<F>(
    pairs: &[(String, String)],
    slot: &str,
    resolve: &mut F,
) -> Result<(QueryPairs, Vec<SealedCell>), UnsealError>
where
    F: FnMut(&str, &str) -> Result<SealedCell, UnsealError>,
{
    let mut out_pairs = Vec::with_capacity(pairs.len());
    let mut used = Vec::new();
    for (k, v) in pairs {
        if contains_handle(k) {
            return Err(UnsealError::GrammarBreakout(format!(
                "handle forbidden in URL query/form key: {k:?}"
            )));
        }
        let (unsealed_v, cells) = unseal_string_leaf(v, slot, resolve)?;
        used.extend(cells);
        out_pairs.push((k.clone(), unsealed_v));
    }
    Ok((out_pairs, used))
}

/// Unseal an `application/x-www-form-urlencoded` body strictly in form value leaves
/// and re-encode canonically (preventing `&`/`=` parameter injection).
pub fn unseal_form_urlencoded<F>(
    raw_body: &[u8],
    slot: &str,
    resolve: &mut F,
) -> Result<(Vec<u8>, Vec<SealedCell>), UnsealError>
where
    F: FnMut(&str, &str) -> Result<SealedCell, UnsealError>,
{
    let text = std::str::from_utf8(raw_body).map_err(|e| {
        UnsealError::GrammarBreakout(format!("invalid UTF-8 in form-urlencoded body: {e}"))
    })?;
    let pairs = parse_query_pairs(text)?;
    let before_keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
    let (unsealed_pairs, used) = unseal_query_pairs(&pairs, slot, resolve)?;
    let encoded = encode_query_pairs(&unsealed_pairs);

    // Verify form AST shape (exact key sequence) survives canonical round-trip
    let roundtripped = parse_query_pairs(&encoded)?;
    let after_keys: Vec<&str> = roundtripped.iter().map(|(k, _)| k.as_str()).collect();
    if before_keys != after_keys {
        return Err(UnsealError::GrammarBreakout(
            "form-urlencoded round-trip AST_Shape invariant violated".to_string(),
        ));
    }

    Ok((encoded.into_bytes(), used))
}

fn validate_utf8_charset_params(content_type: &str) -> Result<(), CanonicalError> {
    let mut seen_charset = false;
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
            return Err(CanonicalError::ParseError(format!(
                "malformed Content-Type parameter in {content_type:?}"
            )));
        };
        if raw_k.trim().eq_ignore_ascii_case("charset") {
            if seen_charset {
                return Err(CanonicalError::ParseError(format!(
                    "duplicate charset parameter in Content-Type {content_type:?}"
                )));
            }
            seen_charset = true;
            let val = raw_v.trim();
            let unquoted = val
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(val);
            if !unquoted.eq_ignore_ascii_case("utf-8") {
                return Err(CanonicalError::ParseError(format!(
                    "non-UTF-8 Content-Type charset rejected: {content_type:?}"
                )));
            }
        }
    }
    Ok(())
}

/// Strict outbound HTTP body media-type dispatch without prefix sniffing (R2-06).
///
/// - `application/json` or `*+json`: canonical JSON parse -> AST leaf unseal -> canonical JSON bytes.
/// - `application/x-www-form-urlencoded`: form parse -> value leaf unseal -> canonical form bytes.
/// - Any other `Content-Type`: handles are strictly forbidden (fails closed with `UntypedBodyUnseal`).
pub fn unseal_http_body<F>(
    content_type: &str,
    raw_body: &[u8],
    resolve: &mut F,
) -> Result<(Vec<u8>, Vec<SealedCell>), UnsealError>
where
    F: FnMut(&str, &str) -> Result<SealedCell, UnsealError>,
{
    if raw_body.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if media_type == "application/json" || media_type.ends_with("+json") {
        validate_utf8_charset_params(content_type)?;
        let parsed = parse_canonical_json(raw_body)?;
        let empty_skip = BTreeSet::new();
        let (unsealed, used) = unseal_json_ast(&parsed, "body", None, &empty_skip, resolve)?;
        let encoded = canonical_json_bytes(&unsealed)?;
        return Ok((encoded, used));
    }

    if media_type == "application/x-www-form-urlencoded" {
        validate_utf8_charset_params(content_type)?;
        return unseal_form_urlencoded(raw_body, "body", resolve);
    }

    let text_body = std::str::from_utf8(raw_body).map_err(|e| {
        CanonicalError::ParseError(format!("invalid UTF-8 in untyped HTTP body: {e}"))
    })?;
    if contains_handle(text_body) {
        return Err(UnsealError::UntypedBodyUnseal(format!(
            "sealed handle unsealing forbidden in untyped Content-Type {content_type:?}"
        )));
    }
    Ok((raw_body.to_vec(), Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice::ScopePredicate;
    use crate::store::{SealedStore, DEFAULT_AGENT_ID};
    use serde_json::json;

    #[test]
    fn json_leaf_unseal_preserves_ast_shape_and_blocks_breakout() {
        let store = SealedStore::new().unwrap();
        // Secret containing quotes, braces, and JSON syntax cannot alter AST shape!
        let tricky = store
            .register_secret(r#"foo","injected":true,"x":""#, "secret:api", ScopePredicate::top())
            .unwrap();
        let payload = json!({
            "auth": tricky.handle,
            "nested": { "msg": format!("prefix-{}", tricky.handle) },
            "count": 42,
            "ok": true
        });
        let mut overrides = BTreeMap::new();
        overrides.insert("auth".to_string(), "mcp:auth".to_string());

        let mut seen_slots = Vec::new();
        let (unsealed, used) = unseal_json_ast(
            &payload,
            "mcp:arg",
            Some(&overrides),
            &BTreeSet::new(),
            &mut |tok, slot| {
                seen_slots.push(slot.to_string());
                Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?)
            },
        )
        .unwrap();

        assert_eq!(used.len(), 2);
        assert_eq!(seen_slots, vec!["mcp:auth", "mcp:arg"]);
        assert_eq!(ast_shape(&payload), ast_shape(&unsealed));
        assert_eq!(
            unsealed["auth"].as_str().unwrap(),
            r#"foo","injected":true,"x":""#
        );
        // Round-trip proves no extra key "injected" was introduced!
        let obj = unsealed.as_object().unwrap();
        assert!(!obj.contains_key("injected"));
    }

    #[test]
    fn json_rejects_handle_in_object_key_and_skips_authority_slots() {
        let store = SealedStore::new().unwrap();
        let sec = store
            .register_secret("s3cr3t_val", "secret:api", ScopePredicate::top())
            .unwrap();

        // Handle in key must fail closed
        let mut bad = Map::new();
        bad.insert(sec.handle.clone(), Value::String("x".into()));
        let err = unseal_json_ast(
            &Value::Object(bad),
            "body",
            None,
            &BTreeSet::new(),
            &mut |tok, _| Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?),
        )
        .unwrap_err();
        assert_eq!(err.code(), "I4_GRAMMAR_BREAKOUT");

        // Authority slot must remain untouched even if it contains a handle
        let payload = json!({ "recipient": sec.handle, "body": sec.handle });
        let mut skip = BTreeSet::new();
        skip.insert("recipient".to_string());
        let (out, used) = unseal_json_ast(
            &payload,
            "mcp:arg",
            None,
            &skip,
            &mut |tok, _| Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?),
        )
        .unwrap();
        assert_eq!(used.len(), 1);
        assert_eq!(out["recipient"], sec.handle);
        assert_eq!(out["body"], "s3cr3t_val");
    }

    #[test]
    fn basic_auth_and_header_crlf_guards() {
        let store = SealedStore::new().unwrap();
        let key = store
            .register_secret("sk_live_987654321", "secret:stripe", ScopePredicate::top())
            .unwrap();
        let raw_basic = B64_STANDARD.encode(format!("{}:", key.handle));
        let (out, used) = unseal_http_header_value(
            "Authorization",
            &format!("Basic {raw_basic}"),
            &mut |tok, slot| {
                assert_eq!(slot, "header:authorization");
                Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?)
            },
        )
        .unwrap();
        assert_eq!(used.len(), 1);
        assert_eq!(
            out,
            format!("Basic {}", B64_STANDARD.encode("sk_live_987654321:"))
        );

        // Secret containing CRLF must trigger grammar breakout in header
        let crlf_sec = store
            .register_secret("tok\r\nX-Evil: 1", "secret:bad", ScopePredicate::top())
            .unwrap();
        let err = unseal_http_header_value(
            "Authorization",
            &format!("Bearer {}", crlf_sec.handle),
            &mut |tok, _| Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?),
        )
        .unwrap_err();
        assert_eq!(err.code(), "I4_GRAMMAR_BREAKOUT");
    }

    #[test]
    fn form_urlencoded_prevents_param_injection() {
        let store = SealedStore::new().unwrap();
        let sec = store
            .register_secret("val&admin=true", "secret:api", ScopePredicate::top())
            .unwrap();
        let body = format!("token={}", sec.handle);
        let (encoded, used) =
            unseal_http_body("application/x-www-form-urlencoded", body.as_bytes(), &mut |tok, _| {
                Ok(store.verify_and_get(tok, DEFAULT_AGENT_ID)?)
            })
            .unwrap();
        assert_eq!(used.len(), 1);
        let pairs = parse_query_pairs(std::str::from_utf8(&encoded).unwrap()).unwrap();
        assert_eq!(pairs, vec![("token".to_string(), "val&admin=true".to_string())]);
    }
}
