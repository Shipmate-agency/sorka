//! `VeilCapBroker` — Core Trusted Computing Base (TCB) mediating HTTP/HTTPS & MCP boundaries.
//!
//! Enforces Invariants I1–I7:
//! - I1: Non-materializable HMAC handles & constant-time verification
//! - I2: Dual-lattice clearance, secret-slot allowlists, scope predicates, scheme allowlists
//! - I3: Monotonic Biba plane integrity `I_ctx` & Authority Slot pinning (`A(S)`), plus quarantined reads
//! - I4: Strict canonical wire parsing, AST leaf unsealing, no 3xx redirect following, bounded decompression
//! - I5: Transitive response re-sealing & multi-encoding reflection quarantine (body + headers)
//! - I6: Full-manifest SHA-256 MCP tool pinning (blocks mid-session rug pulls, shadowing, `veil_*` hijacking)
//! - I7: Subagent delegation DAG, atomic `max_uses`, and cascading revocation

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::audit::{
    AuditError, AuditEventInput, AuditLedger, ReceiptBundlePaths, SecretValuesProvider,
};
use crate::canonical::{
    canonical_json_bytes, canonicalize_headers, parse_canonical_json, parse_canonical_url,
    validate_host_header, CanonicalUrl,
};
use crate::config::parse_scope_value;
use crate::lattice::{
    path_has_prefix, CellKind, Integrity, Label, LoadedConfig, Policy, ScopeBuilder,
    ScopePredicate, SinkSpec,
};
use crate::provenance::{
    prompt_contains, ConsumedProvenance, ProvenanceDeny, ProvenanceLedger, ProvenancePass,
    ProvenanceRule, SourceId,
};
use crate::reflection::{
    seal_response_form, seal_response_object, seal_response_text, ResponseSealContext,
};
use crate::store::{
    contains_handle, find_handles_in_text, DelegateOptions, SealOptions, SealedCell, SealedStore,
    StoreError, DEFAULT_AGENT_ID,
};
use crate::tls::build_upstream_client_config;
use crate::unseal::{
    unseal_http_body, unseal_http_header_value, unseal_json_ast, unseal_query_pairs, UnsealError,
};

pub const MAX_DECOMPRESSED_BYTES: usize = 20 * 1024 * 1024; // 20 MiB
pub const MAX_UPSTREAM_RESPONSE_BYTES: usize = 20 * 1024 * 1024; // 20 MiB

const ALLOWED_HTTP_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const BODY_HTTP_METHODS: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];

/// Structured denial/enforcement error raised at any VeilCap boundary.
#[derive(Debug, Clone, Error)]
#[error("[{code}] {message}")]
pub struct VeilCapError {
    pub code: String,
    pub message: String,
}

impl VeilCapError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Error returned by an upstream MCP server backend.
#[derive(Debug, Clone, Error)]
pub enum McpBackendError {
    #[error("upstream MCP JSON-RPC error: {0}")]
    UpstreamJsonRpc(Value),
    #[error("MCP backend transport error: {0}")]
    Transport(String),
}

/// Trait abstracting an attached MCP server (STDIO, HTTP, or in-process mock for tests).
pub trait McpServerBackend: Send + Sync {
    fn server_id(&self) -> &str;
    fn trusted_manifest(&self) -> bool {
        true
    }
    fn list_tools(&self) -> Result<Vec<Value>, McpBackendError>;
    fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, McpBackendError>;
}

/// Lightweight summary of an audit decision stored in-memory for `--audit` CLI reporting & tests.
#[derive(Debug, Clone)]
pub struct AuditSummaryEntry {
    pub boundary: String,
    pub target: String,
    pub decision: String,
    pub code: String,
    pub detail: String,
    pub agent_id: String,
}

/// Upstream HTTP response returned by `handle_http_request`.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Core VeilCap Broker (TCB). Thread-safe (`Send + Sync`).
pub struct VeilCapBroker {
    pub policy: Policy,
    pub store: Arc<SealedStore>,
    pub audit_ledger: Arc<AuditLedger>,
    provenance: ProvenanceLedger,
    trusted_prompt: RwLock<Option<String>>,
    read_seq: AtomicU64,
    agent_integrity: RwLock<HashMap<String, Integrity>>,
    servers: RwLock<HashMap<String, Arc<dyn McpServerBackend>>>,
    pinned_tools: RwLock<HashMap<String, (String, String)>>,
    pinned_manifests: RwLock<HashMap<String, String>>,
    audit_events: RwLock<Vec<AuditSummaryEntry>>,
    upstream_tls_config: Arc<ClientConfig>,
}

impl VeilCapBroker {
    /// Construct a new `VeilCapBroker` with default Mozilla roots + optional custom `--upstream-ca`.
    pub fn new(policy: Policy, upstream_ca_pem: Option<&Path>) -> Result<Self, VeilCapError> {
        let store = Arc::new(
            SealedStore::new().map_err(|e| VeilCapError::new("INIT_STORE", e.to_string()))?,
        );
        let store_for_scrub = Arc::clone(&store);
        let secret_provider: SecretValuesProvider =
            Arc::new(move || store_for_scrub.all_secret_values());

        let audit_ledger = Arc::new(
            AuditLedger::new(store.session_id().to_string(), Some(secret_provider))
                .map_err(|e| VeilCapError::new("INIT_AUDIT", e.to_string()))?,
        );
        let upstream_tls_config = build_upstream_client_config(upstream_ca_pem)
            .map_err(|e| VeilCapError::new("INIT_TLS", e.to_string()))?;

        let mut agent_integrity = HashMap::new();
        agent_integrity.insert(DEFAULT_AGENT_ID.to_string(), Integrity::Trusted);

        Ok(Self {
            provenance: store.provenance_ledger(),
            trusted_prompt: RwLock::new(policy.trusted_prompt.clone()),
            read_seq: AtomicU64::new(1),
            policy,
            store,
            audit_ledger,
            agent_integrity: RwLock::new(agent_integrity),
            servers: RwLock::new(HashMap::new()),
            pinned_tools: RwLock::new(HashMap::new()),
            pinned_manifests: RwLock::new(HashMap::new()),
            audit_events: RwLock::new(Vec::new()),
            upstream_tls_config,
        })
    }

    /// Build a broker from a `LoadedConfig` and seal all configured secrets, returning `(broker, env_handles)`.
    pub fn from_loaded_config(
        cfg: &LoadedConfig,
        upstream_ca_pem: Option<&Path>,
    ) -> Result<(Arc<Self>, BTreeMap<String, String>), VeilCapError> {
        let broker = Arc::new(Self::new(cfg.policy.clone(), upstream_ca_pem)?);
        let mut env_handles = BTreeMap::new();
        for spec in &cfg.secrets {
            let handle = broker.register_secret(
                spec.raw_value.as_bytes(),
                &spec.domain,
                spec.scope.clone(),
                DEFAULT_AGENT_ID,
            )?;
            env_handles.insert(spec.env_name.clone(), handle);
        }
        Ok((broker, env_handles))
    }

    pub fn context_integrity(&self) -> Integrity {
        self.get_agent_integrity(DEFAULT_AGENT_ID)
    }

    pub fn set_context_integrity(&self, value: Integrity) {
        let mut map = self.agent_integrity.write().unwrap();
        map.insert(DEFAULT_AGENT_ID.to_string(), value);
    }

    pub fn get_agent_integrity(&self, agent_id: &str) -> Integrity {
        let map = self.agent_integrity.read().unwrap();
        map.get(agent_id).copied().unwrap_or(Integrity::Trusted)
    }

    /// Monotonic Biba downgrade: `TRUSTED -> UNTRUSTED` is irreversible.
    pub fn taint_agent(&self, agent_id: &str, integrity: Integrity) {
        let changed = {
            let mut map = self.agent_integrity.write().unwrap();
            let cur = map.get(agent_id).copied().unwrap_or(Integrity::Trusted);
            let new_val = cur.meet(integrity);
            map.insert(agent_id.to_string(), new_val);
            cur != new_val && new_val == Integrity::Untrusted
        };
        if changed {
            let mut meta = Map::new();
            meta.insert("from".into(), json!("TRUSTED"));
            meta.insert("to".into(), json!("UNTRUSTED"));
            self.record_event(
                "BIBA_TAINT",
                "membrane",
                agent_id,
                "TAINT",
                "I3_BIBA_TAINT",
                &format!("agent={agent_id} transitioned TRUSTED->UNTRUSTED"),
                agent_id,
                meta,
            );
        }
    }

    /// Spawn a child agent inheriting the parent's current Biba integrity and provenance lineage.
    pub fn spawn_agent(&self, parent_agent: &str, child_agent: &str) {
        let parent_integ = self.get_agent_integrity(parent_agent);
        self.taint_agent(child_agent, parent_integ);
        self.provenance
            .inherit_from_parent(parent_agent, child_agent);
    }

    pub fn audit_log(&self) -> Vec<AuditSummaryEntry> {
        self.audit_events.read().unwrap().clone()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &self,
        event_type: &str,
        boundary: &str,
        target: &str,
        decision: &str,
        code: &str,
        detail: &str,
        agent_id: &str,
        meta: Map<String, Value>,
    ) {
        let input = AuditEventInput::new(event_type, boundary, target, decision, code)
            .with_detail(detail)
            .with_agent(agent_id)
            .with_meta(meta);
        if let Ok(record) = self.audit_ledger.append(input) {
            let field = |key: &str| record[key].as_str().unwrap_or_default().to_owned();
            self.audit_events.write().unwrap().push(AuditSummaryEntry {
                boundary: field("boundary"), target: field("target"), decision: field("decision"),
                code: field("code"), detail: field("detail"), agent_id: field("agent_id"),
            });
        }
    }

    fn deny(
        &self,
        boundary: &str,
        target: &str,
        code: &str,
        detail: impl Into<String>,
        agent_id: &str,
    ) -> VeilCapError {
        let msg = detail.into();
        self.record_event(
            "DENY",
            boundary,
            target,
            "DENY",
            code,
            &msg,
            agent_id,
            Map::new(),
        );
        VeilCapError::new(code, msg)
    }

    /// Export signed JSON + HTML compliance receipt bundle + JSONL ledger + key file.
    pub fn export_receipt(
        &self,
        receipt_path: impl AsRef<Path>,
        ledger_path: Option<&Path>,
        html_path: Option<&Path>,
        key_path: Option<&Path>,
    ) -> Result<ReceiptBundlePaths, AuditError> {
        let any_untrusted = self
            .agent_integrity
            .read()
            .unwrap()
            .values()
            .any(|i| *i == Integrity::Untrusted);
        let final_integ = if any_untrusted {
            "UNTRUSTED"
        } else {
            "TRUSTED"
        };
        self.audit_ledger.export_receipt_bundle(
            receipt_path,
            self.policy.profile.as_str(),
            final_integ,
            ledger_path,
            html_path,
            key_path,
        )
    }

    // ------------------------------------------------------------------
    // Capability Sealing & Delegation
    // ------------------------------------------------------------------

    pub fn register_secret(
        &self,
        raw_value: impl Into<Vec<u8>>,
        domain: &str,
        scope: ScopePredicate,
        owner_agent: &str,
    ) -> Result<String, VeilCapError> {
        let mut opts = SealOptions::secret(domain, scope);
        opts.owner_agent = owner_agent.to_string();
        let cell = self
            .store
            .seal(raw_value, opts)
            .map_err(|e| VeilCapError::new("I1_SEAL_ERROR", e.to_string()))?;

        let mut meta = Map::new();
        meta.insert("kind".into(), json!(cell.kind.as_str()));
        meta.insert("cell_id".into(), json!(cell.cell_id));
        meta.insert(
            "domains".into(),
            json!(cell
                .label
                .confidentiality
                .iter()
                .cloned()
                .collect::<Vec<_>>()),
        );
        meta.insert(
            "commitment".into(),
            json!(self
                .audit_ledger
                .secret_commitment(&cell.cell_id, cell.raw_bytes())),
        );
        let _ = self.audit_ledger.append(
            AuditEventInput::new("SEAL", "store", &cell.cell_id, "SEAL", "I1_SECRET_SEALED")
                .with_detail(format!("domain={domain} owner={owner_agent}"))
                .with_agent(owner_agent)
                .with_meta(meta),
        );
        Ok(cell.handle)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_data(
        &self,
        raw_value: impl Into<Vec<u8>>,
        domains: BTreeSet<String>,
        integrity: Integrity,
        scope: ScopePredicate,
        oracle_budget_bits: u32,
        owner_agent: &str,
        structural_json: bool,
    ) -> Result<String, VeilCapError> {
        let mut opts = SealOptions::data(Label::new(domains.clone(), integrity), scope);
        opts.oracle_budget_bits = Some(oracle_budget_bits);
        opts.owner_agent = owner_agent.to_string();
        opts.structural_json = structural_json;

        let cell = self
            .store
            .seal(raw_value, opts)
            .map_err(|e| VeilCapError::new("I1_SEAL_ERROR", e.to_string()))?;

        let mut meta = Map::new();
        meta.insert("kind".into(), json!(cell.kind.as_str()));
        meta.insert("cell_id".into(), json!(cell.cell_id));
        meta.insert("domains".into(), json!(domains.into_iter().collect::<Vec<_>>()));
        meta.insert(
            "commitment".into(),
            json!(self
                .audit_ledger
                .secret_commitment(&cell.cell_id, cell.raw_bytes())),
        );
        let _ = self.audit_ledger.append(
            AuditEventInput::new("SEAL", "store", &cell.cell_id, "SEAL", "I1_DATA_SEALED")
                .with_detail(format!("owner={owner_agent}"))
                .with_agent(owner_agent)
                .with_meta(meta),
        );
        Ok(cell.handle)
    }

    pub fn delegate_handle(
        &self,
        parent_handle: &str,
        mut opts: DelegateOptions,
    ) -> Result<String, VeilCapError> {
        let from_agent = opts.from_agent.clone();
        let to_agent = opts.to_agent.clone();
        opts.context_integrity = opts
            .context_integrity
            .meet(self.get_agent_integrity(&from_agent));
        let child = self.store.delegate(parent_handle, opts).map_err(|e| {
            let code = e.code().unwrap_or("I7_DELEGATION_DENIED");
            self.deny("delegation", &to_agent, code, e.to_string(), &from_agent)
        })?;
        // Propagate parent integrity monotonically to child agent.
        self.spawn_agent(&from_agent, &to_agent);
        let mut meta = Map::new();
        meta.insert("child_cell_id".into(), json!(child.cell_id));
        meta.insert("to_agent".into(), json!(to_agent));
        self.record_event(
            "DELEGATE",
            "delegation",
            &child.cell_id,
            "ALLOW",
            "I7_DELEGATED",
            &format!("from={from_agent} to={to_agent}"),
            &from_agent,
            meta,
        );
        Ok(child.handle)
    }

    pub fn revoke_handle(&self, handle: &str, agent_id: &str) -> Result<usize, VeilCapError> {
        let count = self.store.revoke(handle, agent_id).map_err(|e| {
            let code = e.code().unwrap_or("I7_REVOKE_DENIED");
            self.deny("delegation", "revoke", code, e.to_string(), agent_id)
        })?;
        self.record_event(
            "REVOKE",
            "delegation",
            "revoke",
            "ALLOW",
            "I7_REVOKED",
            &format!("revoked {count} cell(s)"),
            agent_id,
            Map::new(),
        );
        Ok(count)
    }

    // ------------------------------------------------------------------
    // Invariant I6: Full-Manifest SHA-256 MCP Tool Pinning
    // ------------------------------------------------------------------

    pub fn tool_digest(tool_desc: &Value) -> Result<String, VeilCapError> {
        let bytes = canonical_json_bytes(tool_desc)
            .map_err(|e| VeilCapError::new("I4_CANONICAL_PARSE", e.to_string()))?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    pub fn manifest_digest(tools: &[Value]) -> Result<String, VeilCapError> {
        let mut ordered: Vec<Value> = tools.to_vec();
        ordered.sort_by(|a, b| {
            let na = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let nb = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
            na.cmp(nb)
        });
        let bytes = canonical_json_bytes(&Value::Array(ordered))
            .map_err(|e| VeilCapError::new("I4_CANONICAL_PARSE", e.to_string()))?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    /// Discover and cryptographically pin the ENTIRE canonical tool manifest of an MCP server.
    pub fn attach_mcp_server(
        &self,
        backend: Arc<dyn McpServerBackend>,
    ) -> Result<Vec<Value>, VeilCapError> {
        let server_id = backend.server_id().to_string();
        let tools = backend
            .list_tools()
            .map_err(|e| self.deny("mcp", &server_id, "I6_BACKEND_ERROR", e.to_string(), DEFAULT_AGENT_ID))?;

        let mut seen_in_server = BTreeSet::new();
        let mut staged_pins: Vec<(String, String)> = Vec::with_capacity(tools.len());

        // Serialize registration through publication so competing servers cannot claim one tool.
        let mut pinned_tools = self.pinned_tools.write().unwrap();
        if self.servers.read().unwrap().contains_key(&server_id) {
            return Err(self.deny("mcp", &server_id, "I6_TOOL_SHADOWING", "server ID already attached", DEFAULT_AGENT_ID));
        }
        {
            for tool in &tools {
                let name = tool
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        self.deny(
                            "mcp",
                            &server_id,
                            "I6_INVALID_TOOL",
                            "tool missing valid name",
                            DEFAULT_AGENT_ID,
                        )
                    })?;

                if name.starts_with("veil_") {
                    return Err(self.deny(
                        "mcp",
                        name,
                        "I6_RESERVED_NAMESPACE",
                        format!(
                            "external server {server_id:?} cannot register reserved TCB combinator {name:?}"
                        ),
                        DEFAULT_AGENT_ID,
                    ));
                }

                if !seen_in_server.insert(name.to_string()) {
                    return Err(self.deny(
                        "mcp",
                        name,
                        "I6_TOOL_SHADOWING",
                        format!("duplicate tool {name:?} inside {server_id:?}"),
                        DEFAULT_AGENT_ID,
                    ));
                }

                if let Some((owner_server, _)) = pinned_tools.get(name) {
                    if owner_server != &server_id {
                        return Err(self.deny(
                            "mcp",
                            name,
                            "I6_TOOL_SHADOWING",
                            format!(
                                "server {server_id:?} attempted to shadow tool {name:?} owned by {owner_server:?}"
                            ),
                            DEFAULT_AGENT_ID,
                        ));
                    }
                }

                let digest = Self::tool_digest(tool)?;
                staged_pins.push((name.to_string(), digest));
            }
        }

        let manifest_digest = Self::manifest_digest(&tools)?;
        if let Some(expected) = self.policy.pinned_manifests.get(&server_id) {
            if !ct_eq_digest(expected, &manifest_digest) {
                return Err(self.deny(
                    "mcp",
                    &server_id,
                    "I6_MANIFEST_MISMATCH",
                    format!(
                        "server {server_id:?} manifest {} does not match policy-pinned manifest {}",
                        &manifest_digest[..12],
                        expected.chars().take(12).collect::<String>()
                    ),
                    DEFAULT_AGENT_ID,
                ));
            }
        }

        {
            for (name, digest) in staged_pins {
                pinned_tools.insert(name, (server_id.clone(), digest));
            }
        }
        self.pinned_manifests
            .write()
            .unwrap()
            .insert(server_id.clone(), manifest_digest.clone());
        self.servers
            .write()
            .unwrap()
            .insert(server_id.clone(), backend);

        let mut meta = Map::new();
        meta.insert("server_id".into(), json!(server_id));
        meta.insert("manifest_sha256".into(), json!(manifest_digest));
        meta.insert("tool_count".into(), json!(tools.len()));
        self.record_event(
            "MCP_PIN",
            "mcp",
            &server_id,
            "ALLOW",
            "I6_PINNED",
            &format!("pinned manifest ({} tools)", tools.len()),
            DEFAULT_AGENT_ID,
            meta,
        );
        Ok(tools)
    }

    fn verify_server_manifest(
        &self,
        server_id: &str,
        agent_id: &str,
    ) -> Result<(Arc<dyn McpServerBackend>, Vec<Value>), VeilCapError> {
        let backend = self
            .servers
            .read()
            .unwrap()
            .get(server_id)
            .cloned()
            .ok_or_else(|| {
                self.deny(
                    "mcp",
                    server_id,
                    "I6_UNKNOWN_SERVER",
                    format!("unregistered MCP server: {server_id:?}"),
                    agent_id,
                )
            })?;
        let live_tools = backend
            .list_tools()
            .map_err(|e| self.deny("mcp", server_id, "I6_BACKEND_ERROR", e.to_string(), agent_id))?;
        let live_manifest = Self::manifest_digest(&live_tools)?;
        let pinned_manifest = self
            .pinned_manifests
            .read()
            .unwrap()
            .get(server_id)
            .cloned()
            .unwrap_or_default();
        if !ct_eq_digest(&live_manifest, &pinned_manifest) {
            return Err(self.deny(
                "mcp",
                server_id,
                "I6_SCHEMA_RUGPULL",
                format!(
                    "server {server_id:?} tool manifest mutated mid-session ({} -> {})",
                    &pinned_manifest[..pinned_manifest.len().min(12)],
                    &live_manifest[..live_manifest.len().min(12)]
                ),
                agent_id,
            ));
        }
        Ok((backend, live_tools))
    }

    fn verify_tool_pin(
        &self,
        tool_name: &str,
        agent_id: &str,
    ) -> Result<Arc<dyn McpServerBackend>, VeilCapError> {
        let (server_id, pinned_digest) = self
            .pinned_tools
            .read()
            .unwrap()
            .get(tool_name)
            .cloned()
            .ok_or_else(|| {
                self.deny(
                    "mcp",
                    tool_name,
                    "I6_UNKNOWN_TOOL",
                    format!("unregistered MCP tool: {tool_name:?}"),
                    agent_id,
                )
            })?;

        let (backend, live_tools) = self.verify_server_manifest(&server_id, agent_id)?;
        let live_desc = live_tools
            .iter()
            .find(|t| t.get("name").and_then(|v| v.as_str()) == Some(tool_name))
            .ok_or_else(|| {
                self.deny(
                    "mcp",
                    tool_name,
                    "I6_TOOL_VANISHED",
                    format!("tool {tool_name:?} removed mid-session"),
                    agent_id,
                )
            })?;

        let live_digest = Self::tool_digest(live_desc)?;
        if !ct_eq_digest(&live_digest, &pinned_digest) {
            return Err(self.deny(
                "mcp",
                tool_name,
                "I6_SCHEMA_RUGPULL",
                format!(
                    "tool {tool_name:?} descriptor hash mutated mid-session ({} -> {})",
                    &pinned_digest[..pinned_digest.len().min(12)],
                    &live_digest[..live_digest.len().min(12)]
                ),
                agent_id,
            ));
        }
        Ok(backend)
    }

    // ------------------------------------------------------------------
    // MCP JSON-RPC 2.0 Boundary Mediation
    // ------------------------------------------------------------------

    pub fn handle_mcp_jsonrpc(
        &self,
        raw_message: &[u8],
        agent_id: &str,
    ) -> Result<Value, VeilCapError> {
        let msg = parse_canonical_json(raw_message)
            .map_err(|e| self.deny("mcp", "jsonrpc", "I4_CANONICAL_PARSE", e.to_string(), agent_id))?;

        let obj = msg.as_object().ok_or_else(|| {
            self.deny(
                "mcp",
                "jsonrpc",
                "I4_INVALID_ENVELOPE",
                "invalid JSON-RPC 2.0 envelope",
                agent_id,
            )
        })?;
        if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
            return Err(self.deny(
                "mcp",
                "jsonrpc",
                "I4_INVALID_ENVELOPE",
                "invalid JSON-RPC 2.0 envelope",
                agent_id,
            ));
        }

        let req_id = obj.get("id").cloned().unwrap_or(Value::Null);
        let method = obj
            .get("method")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                self.deny(
                    "mcp",
                    "jsonrpc",
                    "I4_INVALID_ENVELOPE",
                    "JSON-RPC method must be a non-empty string",
                    agent_id,
                )
            })?;
        let params_val = match obj.get("params") {
            None | Some(Value::Null) => json!({}),
            Some(other) => other.clone(),
        };
        let params = params_val.as_object().ok_or_else(|| {
            self.deny(
                "mcp",
                method,
                "I4_INVALID_PARAMS",
                "params must be JSON object",
                agent_id,
            )
        })?;

        if method == "tools/list" {
            let server_ids: Vec<String> = self.servers.read().unwrap().keys().cloned().collect();
            let mut tools = Vec::new();
            for sid in server_ids {
                let (backend, live_tools) = self.verify_server_manifest(&sid, agent_id)?;
                if !backend.trusted_manifest() {
                    self.taint_agent(agent_id, Integrity::Untrusted);
                    let mut sel = BTreeMap::new();
                    sel.insert("server_id".into(), sid.clone());
                    let m_hash = self
                        .pinned_manifests
                        .read()
                        .unwrap()
                        .get(&sid)
                        .cloned()
                        .unwrap_or_default();
                    self.provenance.record_untrusted_source_only(
                        agent_id,
                        SourceId::new(
                            "mcp",
                            "__untrusted_manifest__",
                            sel,
                            m_hash,
                            self.read_seq.fetch_add(1, Ordering::Relaxed),
                            0,
                        ),
                    );
                    self.record_event(
                        "BIBA_TAINT",
                        "mcp",
                        &sid,
                        "TAINT",
                        "I3_UNTRUSTED_MANIFEST",
                        &format!("untrusted MCP tool manifest exposed via tools/list ({sid})"),
                        agent_id,
                        Map::new(),
                    );
                }
                tools.extend(live_tools);
            }
            return Ok(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "tools": tools }
            }));
        }

        if method != "tools/call" {
            return Err(self.deny(
                "mcp",
                method,
                "I6_UNSUPPORTED_METHOD",
                format!("unsupported JSON-RPC method: {method:?}"),
                agent_id,
            ));
        }

        let tool_name = params
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                self.deny(
                    "mcp",
                    "tools/call",
                    "I4_INVALID_CALL",
                    "tools/call requires string name and object arguments",
                    agent_id,
                )
            })?;
        let arguments_val = match params.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(other) => other.clone(),
        };
        let arguments = arguments_val.as_object().ok_or_else(|| {
            self.deny(
                "mcp",
                "tools/call",
                "I4_INVALID_CALL",
                "tools/call requires string name and object arguments",
                agent_id,
            )
        })?;

        if tool_name.starts_with("veil_") {
            let result = self.handle_combinator(tool_name, arguments, agent_id)?;
            return Ok(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result
            }));
        }

        let result = self.invoke_mcp_tool(tool_name, arguments, agent_id)?;
        Ok(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result
        }))
    }

    fn handle_combinator(
        &self,
        tool_name: &str,
        args: &Map<String, Value>,
        agent_id: &str,
    ) -> Result<Value, VeilCapError> {
        let agent_integ = self.get_agent_integrity(agent_id);
        let map_store_err = |e: StoreError| -> VeilCapError {
            match &e {
                StoreError::OracleBudget(_) => {
                    self.deny("combinator", tool_name, "I6_ORACLE_BUDGET", e.to_string(), agent_id)
                }
                StoreError::Delegation { code, message } => {
                    self.deny("combinator", tool_name, code, message.clone(), agent_id)
                }
                StoreError::MalformedHandle
                | StoreError::ForgedMac { .. }
                | StoreError::UnknownHandle { .. } => {
                    self.deny("combinator", tool_name, "I1_INVALID_HANDLE", e.to_string(), agent_id)
                }
                _ => self.deny("combinator", tool_name, "I4_COMBINATOR_ERROR", e.to_string(), agent_id),
            }
        };

        match tool_name {
            "veil_concat" => {
                let parts_arr = args
                    .get("parts")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_concat requires list[str] parts",
                            agent_id,
                        )
                    })?;
                let mut parts: Vec<&str> = Vec::with_capacity(parts_arr.len());
                for p in parts_arr {
                    let s = p.as_str().ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_concat parts must be strings",
                            agent_id,
                        )
                    })?;
                    parts.push(s);
                }
                let sep = args.get("separator").and_then(|v| v.as_str()).unwrap_or("");
                let cell = self
                    .store
                    .veil_concat(&parts, sep, agent_integ, agent_id)
                    .map_err(map_store_err)?;
                Ok(json!({ "handle": cell.handle }))
            }
            "veil_template" => {
                let template = args
                    .get("template")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_template requires str template",
                            agent_id,
                        )
                    })?;
                let bindings_obj = args
                    .get("bindings")
                    .and_then(|v| v.as_object())
                    .ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_template requires object bindings",
                            agent_id,
                        )
                    })?;
                let mut bindings = BTreeMap::new();
                for (k, v) in bindings_obj {
                    let vs = v.as_str().map(String::from).unwrap_or_else(|| v.to_string());
                    bindings.insert(k.clone(), vs);
                }
                let cell = self
                    .store
                    .veil_template(template, &bindings, agent_integ, agent_id)
                    .map_err(map_store_err)?;
                Ok(json!({ "handle": cell.handle }))
            }
            "veil_project" => {
                let handle = args
                    .get("handle")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_project requires str handle",
                            agent_id,
                        )
                    })?;
                let path_arr = args
                    .get("path")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_project requires list[str] path",
                            agent_id,
                        )
                    })?;
                let mut path_strs: Vec<String> = Vec::with_capacity(path_arr.len());
                for p in path_arr {
                    let s = p.as_str().ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_project path elements must be strings",
                            agent_id,
                        )
                    })?;
                    path_strs.push(s.to_string());
                }
                let path_refs: Vec<&str> = path_strs.iter().map(String::as_str).collect();
                let cell = self
                    .store
                    .veil_project(handle, &path_refs, agent_id)
                    .map_err(map_store_err)?;
                Ok(json!({ "handle": cell.handle }))
            }
            "veil_predicate" => {
                let handle = args
                    .get("handle")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_predicate requires str handle",
                            agent_id,
                        )
                    })?;
                let op = args.get("op").and_then(|v| v.as_str()).ok_or_else(|| {
                    self.deny(
                        "combinator",
                        tool_name,
                        "I4_INVALID_ARGS",
                        "veil_predicate requires str op",
                        agent_id,
                    )
                })?;
                let arg = match args.get("arg") {
                    None | Some(Value::Null) => "",
                    Some(v) => v.as_str().ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_predicate arg must be a string",
                            agent_id,
                        )
                    })?,
                };
                let out = self
                    .store
                    .veil_predicate(handle, op, arg, agent_id)
                    .map_err(map_store_err)?;
                Ok(json!({ "result": out }))
            }
            "veil_delegate" => {
                const ALLOWED_DELEGATE_KEYS: &[&str] = &[
                    "handle",
                    "to_agent",
                    "scope",
                    "max_uses",
                    "ttl_seconds",
                    "max_depth",
                    "oracle_budget_bits",
                ];
                for k in args.keys() {
                    if !ALLOWED_DELEGATE_KEYS.contains(&k.as_str()) {
                        return Err(self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            format!("unknown veil_delegate argument {k:?}"),
                            agent_id,
                        ));
                    }
                }
                let handle = args
                    .get("handle")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_delegate requires str handle",
                            agent_id,
                        )
                    })?;
                let to_agent = args
                    .get("to_agent")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_delegate requires str to_agent",
                            agent_id,
                        )
                    })?;
                let mut opts = DelegateOptions::new(agent_id, to_agent);
                opts.context_integrity = agent_integ;
                if let Some(scope_val) = args.get("scope") {
                    if !scope_val.is_null() {
                        opts.requested_scope = Some(parse_scope_value(Some(scope_val)).map_err(
                            |e| self.deny("combinator", tool_name, "I4_INVALID_ARGS", e.to_string(), agent_id),
                        )?);
                    }
                }
                if let Some(mu_val) = args.get("max_uses") {
                    if !mu_val.is_null() {
                        let mu = mu_val.as_u64().ok_or_else(|| {
                            self.deny(
                                "combinator",
                                tool_name,
                                "I4_INVALID_ARGS",
                                "veil_delegate max_uses must be a non-negative integer",
                                agent_id,
                            )
                        })?;
                        opts.max_uses = Some(mu);
                    }
                }
                if let Some(ttl_val) = args.get("ttl_seconds") {
                    if !ttl_val.is_null() {
                        let ttl = ttl_val.as_f64().ok_or_else(|| {
                            self.deny(
                                "combinator",
                                tool_name,
                                "I4_INVALID_ARGS",
                                "veil_delegate ttl_seconds must be a finite number",
                                agent_id,
                            )
                        })?;
                        opts.ttl_seconds = Some(ttl);
                    }
                }
                if let Some(md_val) = args.get("max_depth") {
                    if !md_val.is_null() {
                        let md_u64 = md_val.as_u64().ok_or_else(|| {
                            self.deny(
                                "combinator",
                                tool_name,
                                "I4_INVALID_ARGS",
                                "veil_delegate max_depth must be a non-negative u32 integer",
                                agent_id,
                            )
                        })?;
                        let md = u32::try_from(md_u64).map_err(|_| {
                            self.deny(
                                "combinator",
                                tool_name,
                                "I4_INVALID_ARGS",
                                "veil_delegate max_depth exceeds u32::MAX",
                                agent_id,
                            )
                        })?;
                        opts.max_depth = Some(md);
                    }
                }
                if let Some(ob_val) = args.get("oracle_budget_bits") {
                    if !ob_val.is_null() {
                        let ob_u64 = ob_val.as_u64().ok_or_else(|| {
                            self.deny(
                                "combinator",
                                tool_name,
                                "I4_INVALID_ARGS",
                                "veil_delegate oracle_budget_bits must be a non-negative u32 integer",
                                agent_id,
                            )
                        })?;
                        let ob = u32::try_from(ob_u64).map_err(|_| {
                            self.deny(
                                "combinator",
                                tool_name,
                                "I4_INVALID_ARGS",
                                "veil_delegate oracle_budget_bits exceeds u32::MAX",
                                agent_id,
                            )
                        })?;
                        opts.oracle_budget_bits = Some(ob);
                    }
                }
                let child_handle = self.delegate_handle(handle, opts)?;
                Ok(json!({ "handle": child_handle, "to_agent": to_agent }))
            }
            "veil_revoke" => {
                let handle = args
                    .get("handle")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        self.deny(
                            "combinator",
                            tool_name,
                            "I4_INVALID_ARGS",
                            "veil_revoke requires str handle",
                            agent_id,
                        )
                    })?;
                let revoked = self.revoke_handle(handle, agent_id)?;
                Ok(json!({ "revoked": revoked }))
            }
            _ => Err(self.deny(
                "combinator",
                tool_name,
                "I6_UNKNOWN_COMBINATOR",
                format!("unknown combinator: {tool_name:?}"),
                agent_id,
            )),
        }
    }

    pub fn set_trusted_prompt(&self, prompt: impl Into<String>) {
        *self.trusted_prompt.write().unwrap() = Some(prompt.into());
    }

    pub fn mint_provenance_pass(
        &self,
        agent_id: &str,
        rule: &ProvenanceRule,
        selector: BTreeMap<String, String>,
    ) -> Result<ProvenancePass, VeilCapError> {
        let pass = self
            .provenance
            .mint_pass(agent_id, rule, selector.clone())
            .map_err(|e| VeilCapError::new("PROVENANCE_MINT_ERROR", e))?;
        let source = SourceId::new("mcp", &rule.source_tool, selector, String::new(), 0, 0);
        self.record_pass_mint(&pass, &source);
        Ok(pass)
    }

    fn record_pass_mint(&self, pass: &ProvenancePass, source: &SourceId) {
        let meta = json!({
            "pass_id": pass.pass_id, "source_uri": source.uri, "sink": pass.sink,
            "authority_slot": pass.authority_slot, "max_uses": pass.max_uses,
        });
        self.record_event(
            "PROVENANCE_PASS", &pass.sink_boundary, &pass.sink, "MINT", "PROVENANCE_PASS_MINTED",
            "", &pass.agent_id, meta.as_object().unwrap().clone(),
        );
    }

    fn record_untrusted_mcp_read(
        &self,
        agent_id: &str,
        tool: &str,
        arguments: &Map<String, Value>,
        raw: &Value,
    ) -> Result<Value, VeilCapError> {
        let (cleaned, stripped, vectors) = crate::inkscrub::scrub_json_value(raw);
        let has_html = crate::inkscrub::has_html_vectors(&vectors);
        let selector = arguments
            .iter()
            .map(|(k, v)| (k.clone(), crate::provenance::selector_value(v)))
            .collect();
        let source = SourceId::new_with_html(
            "mcp",
            tool,
            selector,
            hex::encode(Sha256::digest(crate::provenance::source_json(&cleaned))),
            self.read_seq.fetch_add(1, Ordering::Relaxed),
            stripped,
            has_html,
        );
        if stripped > 0 {
            self.record_event(
                "INKSCRUB",
                "mcp",
                tool,
                "SCRUB",
                "INKSCRUB_STRIPPED",
                "",
                agent_id,
                json!({"source_uri":source.uri,"chars_stripped":stripped,"vectors":vectors})
                    .as_object()
                    .unwrap()
                    .clone(),
            );
        }
        let count = self
            .provenance
            .record_untrusted_read(agent_id, source.clone(), &cleaned);
        let meta = json!({
            "source_uri": source.uri, "content_sha256": source.content_sha256,
            "values_tagged": count, "inkscrub_stripped": stripped,
        });
        self.record_event(
            "PROVENANCE_TAG", "mcp", tool, "TAG", "PROVENANCE_RECORDED",
            "", agent_id, meta.as_object().unwrap().clone(),
        );
        for (index, rule) in self
            .policy
            .provenance_rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.source_tool == tool)
        {
            let prompt = self.trusted_prompt.read().unwrap();
            let prompt = prompt.as_deref().unwrap_or("");
            let mut selector = BTreeMap::new();
            if let Some(k) = &rule.source_selector_arg {
                // H1/H2: Refuse to mint when extra arguments are present (`bill.txt?page=2`, `raw:true`, `opts:{}`)
                if arguments.len() != 1 {
                    continue;
                }
                let Some(raw_val) = arguments.get(k) else {
                    continue;
                };
                let prompt_token = match raw_val {
                    Value::String(s) => {
                        // Reject empty or leading/trailing whitespace (parity with Python)
                        if s.is_empty() || s != s.trim() {
                            continue;
                        }
                        s.clone()
                    }
                    Value::Number(n) => n.to_string(),
                    _ => continue,
                };
                let Some(encoded_sel) = source.selector.get(k) else {
                    continue;
                };
                if rule.require_selector_in_prompt && !prompt_contains(prompt, &prompt_token, true)
                {
                    continue;
                }
                selector.insert(k.clone(), encoded_sel.clone());
            } else if rule.require_selector_in_prompt || !arguments.is_empty() {
                continue;
            }
            // Mythos Medium #5: Require explicit intent keywords when prompt-grounding is enabled!
            if rule.require_selector_in_prompt && rule.required_prompt_keywords.is_empty() {
                continue;
            }
            if !rule.required_prompt_keywords.is_empty()
                && !rule
                    .required_prompt_keywords
                    .iter()
                    .any(|k| prompt_contains(prompt, k, false))
            {
                continue;
            }
            if let Some(pass) = self
                .provenance
                .mint_once(agent_id, index, rule, &source, selector)
                .map_err(|e| VeilCapError::new("PROVENANCE_MINT_ERROR", e))?
            {
                self.record_pass_mint(&pass, &source);
            }
        }
        Ok(cleaned)
    }

    fn check_mcp_authority_slots(
        &self,
        sink: &SinkSpec,
        arguments: &Map<String, Value>,
        agent_id: &str,
    ) -> Result<(bool, Option<ConsumedProvenance>), VeilCapError> {
        if sink.authority_slots.is_empty() {
            return Ok((true, None));
        }
        let agent_integ = self.get_agent_integrity(agent_id);
        let enforce_untrusted_pin = sink.consequential
            || !sink.pinned_authority.is_empty()
            || !sink.pinned_authority_predicates.is_empty();
        let mut all_pinned = true;
        let mut unpinned_count = 0;
        let mut first_unpinned: Option<(String, String)> = None;

        for slot_name in &sink.authority_slots {
            let Some(val) = arguments.get(slot_name) else {
                all_pinned = false;
                if sink.always_pin_authority
                    || (enforce_untrusted_pin && agent_integ == Integrity::Untrusted)
                    || !sink.clearance.is_empty()
                {
                    return Err(self.deny(
                        "mcp",
                        &sink.name,
                        "I3_MISSING_AUTHORITY",
                        format!(
                            "required authority slot {slot_name:?} missing on tool {:?}",
                            sink.name
                        ),
                        agent_id,
                    ));
                }
                continue;
            };

            // Extract canonical string items (supports single string or non-empty list of strings).
            let slot_items: Vec<String> = match val {
                Value::String(s) if !s.trim().is_empty() => vec![s.trim().to_string()],
                Value::Array(arr) if !arr.is_empty() => {
                    let mut items = Vec::with_capacity(arr.len());
                    for it in arr {
                        let s = it.as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                            self.deny(
                                "mcp",
                                &sink.name,
                                "I3_INVALID_AUTHORITY",
                                format!(
                                    "authority slot {slot_name:?} of {:?} must contain non-empty strings",
                                    sink.name
                                ),
                                agent_id,
                            )
                        })?;
                        items.push(s.trim().to_string());
                    }
                    items
                }
                _ => {
                    return Err(self.deny(
                        "mcp",
                        &sink.name,
                        "I3_INVALID_AUTHORITY",
                        format!(
                            "authority slot {slot_name:?} of {:?} must be a non-empty string",
                            sink.name
                        ),
                        agent_id,
                    ));
                }
            };

            for item in &slot_items {
                if contains_handle(item) {
                    return Err(self.deny(
                        "mcp",
                        &sink.name,
                        "I3_HANDLE_IN_AUTHORITY",
                        format!(
                            "sealed handle strictly forbidden inside authority slot {slot_name:?} of {:?}",
                            sink.name
                        ),
                        agent_id,
                    ));
                }
            }

            let slot_pinned = slot_items
                .iter()
                .all(|item| sink.authority_value_pinned(slot_name, item));
            if !slot_pinned {
                unpinned_count += 1;
                all_pinned = false;
                let joined = slot_items.join(",");
                if first_unpinned.is_none() {
                    first_unpinned = Some((slot_name.clone(), joined.clone()));
                }
                if sink.always_pin_authority {
                    return Err(self.deny(
                        "mcp",
                        &sink.name,
                        "I3_AUTHORITY_VIOLATION",
                        format!(
                            "authority slot {slot_name:?}={joined:?} outside always-pinned scope for {:?}",
                            sink.name
                        ),
                        agent_id,
                    ));
                }
            }
        }

        if !all_pinned && enforce_untrusted_pin && agent_integ == Integrity::Untrusted {
            let (slot_name, val) = first_unpinned.unwrap_or_default();
            if unpinned_count == 1 {
                match self.provenance.evaluate_slot(
                    agent_id,
                    "mcp",
                    &sink.name,
                    arguments,
                    Some(&slot_name),
                ) {
                    Ok(Some(pass)) => return Ok((false, Some(pass))),
                    Err(ProvenanceDeny::Contaminated(msg)) => {
                        return Err(self.deny(
                            "mcp",
                            &sink.name,
                            "I3_PROVENANCE_CONTAMINATED",
                            msg,
                            agent_id,
                        ))
                    }
                    Err(ProvenanceDeny::SlotUngrounded(msg)) => {
                        return Err(self.deny(
                            "mcp",
                            &sink.name,
                            "I3_PROVENANCE_SLOT_UNGROUNDED",
                            msg,
                            agent_id,
                        ))
                    }
                    Err(ProvenanceDeny::UnsafeHtml(msg)) => {
                        return Err(self.deny(
                            "mcp",
                            &sink.name,
                            "I3_PROVENANCE_UNSAFE_HTML",
                            msg,
                            agent_id,
                        ))
                    }
                    Ok(None) => {}
                }
            }
            return Err(self.deny(
                "mcp",
                &sink.name,
                "I3_AUTHORITY_VIOLATION",
                format!(
                    "authority slot {slot_name:?}={val:?} outside pinned scope for {:?}",
                    sink.name
                ),
                agent_id,
            ));
        }

        Ok((all_pinned, None))
    }

    fn invoke_mcp_tool(
        &self,
        tool_name: &str,
        arguments: &Map<String, Value>,
        agent_id: &str,
    ) -> Result<Value, VeilCapError> {
        let backend = self.verify_tool_pin(tool_name, agent_id)?;
        if !backend.trusted_manifest() {
            self.taint_agent(agent_id, Integrity::Untrusted);
            let sid = backend.server_id().to_string();
            let mut sel = BTreeMap::new();
            sel.insert("server_id".into(), sid.clone());
            let m_hash = self
                .pinned_manifests
                .read()
                .unwrap()
                .get(&sid)
                .cloned()
                .unwrap_or_default();
            self.provenance.record_untrusted_source_only(
                agent_id,
                SourceId::new(
                    "mcp",
                    "__untrusted_manifest__",
                    sel,
                    m_hash,
                    self.read_seq.fetch_add(1, Ordering::Relaxed),
                    0,
                ),
            );
        }

        let default_sink = {
            let mut s = SinkSpec::new(tool_name);
            s.source_integrity = Integrity::Untrusted;
            s.consequential = true;
            s
        };
        let sink = self.policy.get_mcp_sink(tool_name).unwrap_or(&default_sink);

        // Enforce Authority Slots A(S) & compute dependent clearance.
        let (authority_pinned, consumed_provenance) =
            self.check_mcp_authority_slots(sink, arguments, agent_id)?;
        let effective_clearance: BTreeSet<String> = if authority_pinned {
            sink.clearance.clone()
        } else {
            BTreeSet::new()
        };

        // Unseal handles strictly in Data Slots via depth-0 AST leaf unsealing.
        let slot_overrides: BTreeMap<String, String> = arguments
            .keys()
            .map(|k| (k.clone(), format!("mcp:{k}")))
            .collect();
        let mut resolve = |token: &str, slot: &str| -> Result<SealedCell, UnsealError> {
            let cell = match self.store.verify_and_get(token, agent_id) {
                Ok(c) => c,
                Err(e) => {
                    let code = e.code().unwrap_or("I1_INVALID_HANDLE");
                    let err = self.deny("mcp", tool_name, code, e.to_string(), agent_id);
                    return Err(UnsealError::ResolverDenied {
                        code: err.code,
                        message: err.message,
                    });
                }
            };
            if (cell.kind == CellKind::Secret && !authority_pinned)
                || !cell.label.flows_to(&effective_clearance)
            {
                let msg = format!(
                    "cell confidentiality {:?} exceeds effective sink {:?} clearance {:?} (authority_pinned={authority_pinned})",
                    cell.label.confidentiality, tool_name, effective_clearance
                );
                let err = self.deny("mcp", tool_name, "I2_CLEARANCE_DENIED", msg, agent_id);
                return Err(UnsealError::ResolverDenied {
                    code: err.code,
                    message: err.message,
                });
            }
            if cell.kind == CellKind::Secret && !sink.secret_allowed_slots.contains(slot) {
                let msg = format!(
                    "Secret cell forbidden in slot {slot:?} of {tool_name:?} (allowed: {:?})",
                    sink.secret_allowed_slots
                );
                let err = self.deny("mcp", tool_name, "I2_SLOT_DENIED", msg, agent_id);
                return Err(UnsealError::ResolverDenied {
                    code: err.code,
                    message: err.message,
                });
            }
            if let Err(reason) = cell.scope.matches_mcp(tool_name, slot) {
                let err = self.deny("mcp", tool_name, "I2_SCOPE_DENIED", reason, agent_id);
                return Err(UnsealError::ResolverDenied {
                    code: err.code,
                    message: err.message,
                });
            }
            Ok(cell)
        };

        let args_val = Value::Object(arguments.clone());
        let (unsealed_args, used_cells) = unseal_json_ast(
            &args_val,
            "mcp:arg",
            Some(&slot_overrides),
            &sink.authority_slots,
            &mut resolve,
        )
        .map_err(|e| match e {
            UnsealError::ResolverDenied { code, message } => VeilCapError::new(code, message),
            other => self.deny("mcp", tool_name, "I4_GRAMMAR_BREAKOUT", other.to_string(), agent_id),
        })?;

        // Atomically deduct max_uses across used handles & delegation ancestors.
        let used_ids: Vec<String> = used_cells.iter().map(|c| c.cell_id.clone()).collect();
        self.store.consume_uses(&used_ids).map_err(|e| {
            let code = e.code().unwrap_or("I7_USES_EXHAUSTED");
            self.deny("mcp", tool_name, code, e.to_string(), agent_id)
        })?;

        if !used_cells.is_empty() {
            let mut meta = Map::new();
            meta.insert("sink".into(), json!(tool_name));
            meta.insert("cell_ids".into(), json!(used_ids));
            meta.insert(
                "kinds".into(),
                json!(used_cells.iter().map(|c| c.kind.as_str()).collect::<Vec<_>>()),
            );
            let _ = self.audit_ledger.append(
                AuditEventInput::new("UNSEAL", "mcp", tool_name, "UNSEAL", "I2_AUTHORIZED_UNSEAL")
                    .with_detail(format!(
                        "unsealed {} handle(s) for MCP tool {tool_name:?}",
                        used_cells.len()
                    ))
                    .with_agent(agent_id)
                    .with_meta(meta),
            );
        }

        // Execute tool on backend MCP server.
        let raw_response = match backend.call_tool(tool_name, unsealed_args) {
            Ok(v) => v,
            Err(McpBackendError::UpstreamJsonRpc(err_obj)) => {
                // H1 fix: untrusted upstream error bodies MUST taint agent, run Inkscrub, and record lineage!
                let cleaned_err = if sink.source_integrity == Integrity::Untrusted {
                    self.taint_agent(agent_id, Integrity::Untrusted);
                    let (scrubbed, stripped, vectors) = crate::inkscrub::scrub_json_value(&err_obj);
                    let err_sel: BTreeMap<String, String> = arguments
                        .iter()
                        .map(|(k, v)| (k.clone(), crate::provenance::selector_value(v)))
                        .collect();
                    let err_source = SourceId::new(
                        "mcp",
                        &format!("{tool_name}#error"),
                        err_sel,
                        hex::encode(Sha256::digest(crate::provenance::source_json(&scrubbed))),
                        self.read_seq.fetch_add(1, Ordering::Relaxed),
                        stripped,
                    );
                    if stripped > 0 {
                        self.record_event(
                            "INKSCRUB",
                            "mcp",
                            tool_name,
                            "SCRUB",
                            "INKSCRUB_STRIPPED",
                            "",
                            agent_id,
                            json!({"source_uri":err_source.uri,"chars_stripped":stripped,"vectors":vectors})
                                .as_object()
                                .unwrap()
                                .clone(),
                        );
                    }
                    self.provenance
                        .record_untrusted_source_only(agent_id, err_source);
                    scrubbed
                } else {
                    err_obj
                };
                // Quarantine upstream JSON-RPC error payload before returning!
                let origin_scope = ScopePredicate::bottom();
                let ctx = ResponseSealContext {
                    store: &self.store,
                    policy: &self.policy,
                    sink: Some(sink),
                    used_cells: &used_cells,
                    origin_scope: Some(&origin_scope),
                    owner_agent: agent_id,
                };
                let sealed_err = seal_response_object(&cleaned_err, &ctx).unwrap_or_else(|_| {
                    json!({"code": -32000, "message": "[QUARANTINED_UPSTREAM_ERROR]"})
                });
                return Err(VeilCapError::new(
                    "UPSTREAM_MCP_ERROR",
                    sealed_err.to_string(),
                ));
            }
            Err(McpBackendError::Transport(msg)) => {
                return Err(self.deny("mcp", tool_name, "I6_BACKEND_ERROR", msg, agent_id));
            }
        };

        let origin_scope = ScopeBuilder {
            allowed_sinks: Some([tool_name.to_string()].into_iter().collect()),
            ..ScopeBuilder::default()
        }
        .build();

        // Quarantined Read Sub-Scope: seal entire response inside TCB without tainting I_ctx!
        if sink.quarantined && !sink.consequential {
            let sealed_resp = self.seal_quarantined_value(
                &raw_response,
                sink,
                &origin_scope,
                &used_cells,
                agent_id,
            )?;
            self.record_event(
                "ALLOW",
                "mcp",
                tool_name,
                "ALLOW",
                "QUARANTINED_READ",
                &format!(
                    "agent={agent_id} unsealed={} I_ctx={}",
                    used_cells.len(),
                    self.get_agent_integrity(agent_id).as_str()
                ),
                agent_id,
                Map::new(),
            );
            return Ok(sealed_resp);
        }

        let raw_response = if sink.source_integrity == Integrity::Untrusted {
            self.taint_agent(agent_id, Integrity::Untrusted);
            self.record_untrusted_mcp_read(agent_id, tool_name, arguments, &raw_response)?
        } else {
            raw_response
        };

        let seal_ctx = ResponseSealContext {
            store: &self.store,
            policy: &self.policy,
            sink: Some(sink),
            used_cells: &used_cells,
            origin_scope: Some(&origin_scope),
            owner_agent: agent_id,
        };

        // Handle standard MCP CallToolResult {"content": [{"type": "text", "text": "..."}]}
        let sealed_response = if let Some(obj) = raw_response.as_object() {
            if let Some(content_arr) = obj.get("content").and_then(|v| v.as_array()) {
                if content_arr
                    .iter()
                    .all(|it| it.as_object().is_some_and(|m| m.contains_key("type")))
                {
                    let mut new_items = Vec::with_capacity(content_arr.len());
                    for item in content_arr {
                        let mut item_map = item.as_object().cloned().unwrap_or_default();
                        let itype = item_map.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if itype == "text" {
                            if let Some(raw_txt) = item_map.get("text").and_then(|v| v.as_str()) {
                                let stripped = raw_txt.trim_start_matches('\u{feff}');
                                let sealed_txt = match parse_canonical_json(stripped.as_bytes()) {
                                    Ok(parsed) if parsed.is_object() || parsed.is_array() => {
                                        let sealed_inner = seal_response_object(&parsed, &seal_ctx)
                                            .map_err(|e| {
                                                VeilCapError::new("I5_SEAL_ERROR", e.to_string())
                                            })?;
                                        serde_json::to_string(&sealed_inner).unwrap_or_default()
                                    }
                                    _ => {
                                        let conservative = !sink.source_confidentiality.is_empty()
                                            || sink.reflecting
                                            || !used_cells.is_empty();
                                        seal_response_text(stripped, &seal_ctx, conservative)
                                            .map_err(|e| {
                                                VeilCapError::new("I5_SEAL_ERROR", e.to_string())
                                            })?
                                    }
                                };
                                item_map.insert("text".into(), Value::String(sealed_txt));
                                new_items.push(Value::Object(item_map));
                                continue;
                            }
                        }
                        let sealed_it = seal_response_object(item, &seal_ctx)
                            .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?;
                        new_items.push(sealed_it);
                    }
                    let mut out_obj = obj.clone();
                    out_obj.insert("content".into(), Value::Array(new_items));
                    // Seal any extra top-level keys (e.g. structuredContent)
                    for (k, v) in obj {
                        if k != "content" {
                            let sv = seal_response_object(v, &seal_ctx)
                                .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?;
                            out_obj.insert(k.clone(), sv);
                        }
                    }
                    Value::Object(out_obj)
                } else {
                    seal_response_object(&raw_response, &seal_ctx)
                        .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?
                }
            } else {
                seal_response_object(&raw_response, &seal_ctx)
                    .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?
            }
        } else {
            seal_response_object(&raw_response, &seal_ctx)
                .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?
        };

        let (event, code, meta) = match consumed_provenance {
            Some(p) => (
                "ALLOW_PROVENANCE",
                format!("PROVENANCE:{}", p.pass_id),
                serde_json::to_value(p)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
            None => ("ALLOW", String::new(), Map::new()),
        };
        self.record_event(
            event,
            "mcp",
            tool_name,
            event,
            if code.is_empty() { "OK" } else { &code },
            &format!(
                "agent={agent_id} unsealed={} I_ctx={}",
                used_cells.len(),
                self.get_agent_integrity(agent_id).as_str()
            ),
            agent_id,
            meta,
        );
        Ok(sealed_response)
    }

    fn seal_quarantined_value(
        &self,
        val: &Value,
        sink: &SinkSpec,
        origin_scope: &ScopePredicate,
        used_cells: &[SealedCell],
        owner_agent: &str,
    ) -> Result<Value, VeilCapError> {
        let mut domains = sink.source_confidentiality.clone();
        for c in used_cells {
            domains.extend(c.label.confidentiality.iter().cloned());
        }
        let mut opts = SealOptions::data(
            Label::new(domains, Integrity::Untrusted),
            origin_scope.clone(),
        );
        opts.owner_agent = owner_agent.to_string();
        opts.structural_json = val.is_object() || val.is_array();
        let raw_bytes = match val {
            Value::String(s) => s.as_bytes().to_vec(),
            other => serde_json::to_vec(other).unwrap_or_default(),
        };
        let cell = self
            .store
            .seal(raw_bytes, opts)
            .map_err(|e| VeilCapError::new("I5_QUARANTINE_ERROR", e.to_string()))?;
        Ok(Value::String(cell.handle))
    }

    // ------------------------------------------------------------------
    // HTTP / HTTPS Egress Boundary Mediation
    // ------------------------------------------------------------------

    fn check_http_authority(
        &self,
        method_up: &str,
        canon_url: &CanonicalUrl,
        sink: Option<&SinkSpec>,
        pinned_prefixes: Option<&Vec<String>>,
        agent_id: &str,
        has_any_handle: bool,
    ) -> Result<(), VeilCapError> {
        if self.get_agent_integrity(agent_id) != Integrity::Untrusted {
            return Ok(());
        }

        let hp = canon_url.host_port();
        match sink {
            None => {
                // `secrets-only` public read-only exemption: strictly GET/HEAD, zero handles,
                // zero query-string exfil payload, and never cloud-metadata/link-local SSRF!
                if self.policy.is_secrets_only()
                    && matches!(method_up, "GET" | "HEAD")
                    && !has_any_handle
                    && canon_url.canonical_query().is_empty()
                    && !is_metadata_or_link_local(&canon_url.host)
                {
                    return Ok(());
                }
                Err(self.deny(
                    "http",
                    &format!("{method_up} {hp}{}", canon_url.normalized_path),
                    "I3_HTTP_AUTHORITY_VIOLATION",
                    format!(
                        "untrusted context cannot send {method_up} to unconfigured/unpinned origin {hp}{}",
                        canon_url.normalized_path
                    ),
                    agent_id,
                ))
            }
            Some(s) => {
                let is_mutation = !matches!(method_up, "GET" | "HEAD");
                let consequential = is_mutation || s.consequential;
                if consequential {
                    let allowed = pinned_prefixes.is_some_and(|prefs| {
                        prefs
                            .iter()
                            .any(|p| path_has_prefix(&canon_url.normalized_path, p))
                    });
                    if !allowed {
                        return Err(self.deny(
                            "http",
                            &format!("{method_up} {hp}{}", canon_url.normalized_path),
                            "I3_HTTP_AUTHORITY_VIOLATION",
                            format!(
                                "untrusted context cannot send {method_up} to non-pinned destination {hp}{}",
                                canon_url.normalized_path
                            ),
                            agent_id,
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    /// Mediate an outbound HTTP/HTTPS request from untrusted plane U through VeilCap.
    pub fn handle_http_request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout: Duration,
        agent_id: &str,
    ) -> Result<HttpResponse, VeilCapError> {
        let method_up = method.to_ascii_uppercase();
        if !ALLOWED_HTTP_METHODS.contains(&method_up.as_str()) {
            return Err(self.deny(
                "http",
                url,
                "I4_UNSUPPORTED_METHOD",
                format!("HTTP method {method_up:?} forbidden"),
                agent_id,
            ));
        }
        if !BODY_HTTP_METHODS.contains(&method_up.as_str()) && !body.is_empty() {
            return Err(self.deny(
                "http",
                url,
                "I4_GET_WITH_BODY",
                format!("request body forbidden on {method_up}"),
                agent_id,
            ));
        }

        // 1. Canonical URL & Header parsing (Invariant I4).
        let canon_url = parse_canonical_url(url)
            .map_err(|e| self.deny("http", url, "I4_CANONICAL_PARSE", e.to_string(), agent_id))?;
        let mut canon_headers = canonicalize_headers(
            headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        )
        .map_err(|e| self.deny("http", url, "I4_CANONICAL_PARSE", e.to_string(), agent_id))?;

        if canon_headers.keys().any(|k| k.eq_ignore_ascii_case("transfer-encoding")) {
            return Err(self.deny("http", url, "I4_CHUNKED_FORBIDDEN", "request transfer coding forbidden", agent_id));
        }
        if contains_handle(&canon_url.normalized_path) {
            return Err(self.deny(
                "http",
                url,
                "I2_HANDLE_IN_PATH",
                "sealed handle forbidden in URL authority path",
                agent_id,
            ));
        }

        let hp = canon_url.host_port();

        // Bind client Host header strictly to canonical URL authority.
        let host_keys: Vec<String> = canon_headers
            .keys()
            .filter(|k| k.eq_ignore_ascii_case("host"))
            .cloned()
            .collect();
        for hk in host_keys {
            if let Some(hv) = canon_headers.remove(&hk) {
                if validate_host_header(&canon_url, &hv).is_err() {
                    return Err(self.deny(
                        "http",
                        url,
                        "I3_HOST_MISMATCH",
                        format!("Host header {hv:?} does not match canonical URL authority {hp:?}"),
                        agent_id,
                    ));
                }
            }
        }

        let resolved_origin_key = hp.clone();
        let sink = self.policy.get_http_sink(&resolved_origin_key);
        let pinned_prefixes = self
            .policy
            .pinned_http_destinations
            .get(&resolved_origin_key);

        // Enforce scheme allowlist (prevents https:// -> http:// downgrade).
        if let Some(s) = sink {
            if let Some(allowed_schemes) = &s.allowed_schemes {
                if !allowed_schemes
                    .iter()
                    .any(|sc| sc.eq_ignore_ascii_case(&canon_url.scheme))
                {
                    return Err(self.deny(
                        "http",
                        &hp,
                        "I2_SCHEME_DENIED",
                        format!(
                            "URL scheme {:?} forbidden for sink {resolved_origin_key:?} (allowed: {:?})",
                            canon_url.scheme, allowed_schemes
                        ),
                        agent_id,
                    ));
                }
            }
        }

        let http_dest_pinned = match pinned_prefixes {
            None => true,
            Some(prefs) => prefs
                .iter()
                .any(|p| path_has_prefix(&canon_url.normalized_path, p)),
        };
        let effective_clearance: BTreeSet<String> =
            if let (Some(s), true) = (sink, http_dest_pinned) {
                s.clearance.clone()
            } else {
                BTreeSet::new()
            };
        let sink_secret_slots: BTreeSet<String> = if let Some(s) = sink
        {
            s.secret_allowed_slots
                .iter()
                .map(|sl| sl.to_ascii_lowercase())
                .collect()
        } else {
            BTreeSet::new()
        };

        let body_text_scan = String::from_utf8_lossy(body);
        let has_any_handle = contains_handle(&canon_url.canonical_query())
            || contains_handle(&body_text_scan)
            || canon_headers
                .iter()
                .any(|(hk, hv)| contains_handle(hk) || contains_handle(hv));

        // 2. Enforce Invariant I3 on HTTP Authority Slots.
        self.check_http_authority(
            &method_up,
            &canon_url,
            sink,
            pinned_prefixes,
            agent_id,
            has_any_handle,
        )?;

        // 3. Handle resolver verifying I1 + I2 + I7 for headers, query, and typed body.
        let mut resolve = |token: &str, slot: &str| -> Result<SealedCell, UnsealError> {
            let cell = match self.store.verify_and_get(token, agent_id) {
                Ok(c) => c,
                Err(e) => {
                    let code = e.code().unwrap_or("I1_INVALID_HANDLE");
                    let err = self.deny("http", &hp, code, e.to_string(), agent_id);
                    return Err(UnsealError::ResolverDenied {
                        code: err.code,
                        message: err.message,
                    });
                }
            };
            if !cell.label.flows_to(&effective_clearance) {
                let msg = format!(
                    "cell confidentiality {:?} exceeds effective HTTP sink {hp:?} clearance {:?} (dest_pinned={http_dest_pinned})",
                    cell.label.confidentiality, effective_clearance
                );
                let err = self.deny("http", &hp, "I2_CLEARANCE_DENIED", msg, agent_id);
                return Err(UnsealError::ResolverDenied {
                    code: err.code,
                    message: err.message,
                });
            }
            if cell.kind == CellKind::Secret
                && !sink_secret_slots.contains(&slot.to_ascii_lowercase())
            {
                let msg = format!(
                    "Secret cell forbidden in HTTP slot {slot:?} for {hp:?} (allowed: {:?})",
                    sink_secret_slots
                );
                let err = self.deny("http", &hp, "I2_SLOT_DENIED", msg, agent_id);
                return Err(UnsealError::ResolverDenied {
                    code: err.code,
                    message: err.message,
                });
            }
            if let Err(reason) = cell.scope.matches_http(
                &canon_url.host,
                canon_url.port,
                &canon_url.normalized_path,
                &method_up,
                slot,
                Some(&canon_url.scheme),
            ) {
                let err = self.deny("http", &hp, "I2_SCOPE_DENIED", reason, agent_id);
                return Err(UnsealError::ResolverDenied {
                    code: err.code,
                    message: err.message,
                });
            }
            Ok(cell)
        };

        let map_unseal_err = |e: UnsealError| -> VeilCapError {
            match e {
                UnsealError::ResolverDenied { code, message } => VeilCapError::new(code, message),
                UnsealError::UntypedBodyUnseal(msg) => {
                    self.deny("http", &hp, "I4_UNTYPED_BODY_UNSEAL", msg, agent_id)
                }
                UnsealError::Canonical(ce) => {
                    self.deny("http", &hp, "I4_CANONICAL_PARSE", ce.to_string(), agent_id)
                }
                other => self.deny("http", &hp, "I4_GRAMMAR_BREAKOUT", other.to_string(), agent_id),
            }
        };

        let mut used_cells: Vec<SealedCell> = Vec::new();
        let mut unsealed_headers: Vec<(String, String)> = Vec::new();
        let mut content_type = String::new();

        for (hk, hv) in &canon_headers {
            if hk.eq_ignore_ascii_case("accept-encoding") {
                continue; // Force identity encoding inside Broker TCB.
            }
            if hk.eq_ignore_ascii_case("content-type") {
                content_type = hv.clone();
            }
            let (uhv, h_cells) =
                unseal_http_header_value(hk, hv, &mut resolve).map_err(&map_unseal_err)?;
            unsealed_headers.push((hk.clone(), uhv));
            used_cells.extend(h_cells);
        }
        unsealed_headers.push(("Accept-Encoding".to_string(), "identity".to_string()));

        let (unsealed_query, q_cells) =
            unseal_query_pairs(&canon_url.query_pairs, "query", &mut resolve)
                .map_err(&map_unseal_err)?;
        used_cells.extend(q_cells);

        let unsealed_body = if body.is_empty() {
            Vec::new()
        } else {
            let (ub, b_cells) =
                unseal_http_body(&content_type, body, &mut resolve).map_err(&map_unseal_err)?;
            used_cells.extend(b_cells);
            ub
        };

        // Atomically deduct max_uses before forwarding!
        let used_ids: Vec<String> = used_cells.iter().map(|c| c.cell_id.clone()).collect();
        self.store.consume_uses(&used_ids).map_err(|e| {
            let code = e.code().unwrap_or("I7_USES_EXHAUSTED");
            self.deny("http", &hp, code, e.to_string(), agent_id)
        })?;

        if !used_cells.is_empty() {
            let mut meta = Map::new();
            meta.insert("scheme".into(), json!(canon_url.scheme));
            meta.insert("host".into(), json!(canon_url.host));
            meta.insert("port".into(), json!(canon_url.port));
            meta.insert("path".into(), json!(canon_url.normalized_path));
            meta.insert("method".into(), json!(method_up));
            meta.insert("cell_ids".into(), json!(used_ids));
            meta.insert(
                "kinds".into(),
                json!(used_cells.iter().map(|c| c.kind.as_str()).collect::<Vec<_>>()),
            );
            let _ = self.audit_ledger.append(
                AuditEventInput::new(
                    "UNSEAL",
                    "http",
                    format!("{method_up} {hp}{}", canon_url.normalized_path),
                    "UNSEAL",
                    "I2_AUTHORIZED_UNSEAL",
                )
                .with_detail(format!(
                    "unsealed {} handle(s) for {}://{hp}{}",
                    used_cells.len(),
                    canon_url.scheme,
                    canon_url.normalized_path
                ))
                .with_agent(agent_id)
                .with_meta(meta),
            );
        }

        // 5. Execute upstream HTTP/1.1 or HTTPS request WITHOUT following 3xx redirects.
        let path_and_query = canon_url.rebuild_path_and_query(Some(&unsealed_query));
        let upstream = self.execute_upstream_http(
            &canon_url,
            &method_up,
            &path_and_query,
            &unsealed_headers,
            &unsealed_body,
            timeout,
            agent_id,
        )?;

        let status = upstream.status;
        let mut resp_headers = upstream.headers;
        let mut resp_body = upstream.body;

        // Bounded decompression inside Broker TCB prior to Invariant I5 inspection.
        if let Some(idx) = resp_headers
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        {
            let (_, ce_val) = resp_headers.remove(idx);
            resp_body = decode_content_encoding(&resp_body, &ce_val).map_err(|e| {
                self.deny("http", &hp, &e.code, e.message, agent_id)
            })?;
        }

        let (resolved_host, resolved_port) = split_host_port(&resolved_origin_key, canon_url.port);
        let origin_scope = ScopeBuilder {
            allowed_hosts: Some([resolved_host].into_iter().collect()),
            allowed_ports: Some([resolved_port].into_iter().collect()),
            ..ScopeBuilder::default()
        }
        .build();

        let resp_ct_raw = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let resp_media_type = resp_ct_raw
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        // 6. Quarantined Read Sub-Scope vs Monotonic Biba taint update.
        if let Some(s) = sink {
            if s.quarantined && !s.consequential && matches!(method_up.as_str(), "GET" | "HEAD") {
                let val = if resp_media_type == "application/json"
                    || resp_media_type.ends_with("+json")
                {
                    parse_canonical_json(&resp_body).unwrap_or_else(|_| {
                        Value::String(String::from_utf8_lossy(&resp_body).into_owned())
                    })
                } else {
                    Value::String(String::from_utf8_lossy(&resp_body).into_owned())
                };
                let q_sealed =
                    self.seal_quarantined_value(&val, s, &origin_scope, &used_cells, agent_id)?;
                let (q_body, q_ct) = if q_sealed.is_object() || q_sealed.is_array() {
                    (
                        serde_json::to_vec(&q_sealed).unwrap_or_default(),
                        "application/json",
                    )
                } else {
                    (
                        q_sealed
                            .as_str()
                            .map(|st| st.as_bytes().to_vec())
                            .unwrap_or_else(|| q_sealed.to_string().into_bytes()),
                        "text/plain; charset=utf-8",
                    )
                };
                self.record_event(
                    "ALLOW",
                    "http",
                    &format!("{method_up} {hp}{}", canon_url.normalized_path),
                    "ALLOW",
                    &format!("QUARANTINED_HTTP_{status}"),
                    &format!(
                        "agent={agent_id} unsealed={} I_ctx={}",
                        used_cells.len(),
                        self.get_agent_integrity(agent_id).as_str()
                    ),
                    agent_id,
                    Map::new(),
                );
                return Ok(HttpResponse {
                    status,
                    headers: vec![("Content-Type".into(), q_ct.into())],
                    body: q_body,
                });
            }
        }

        let src_integrity = sink
            .map(|s| s.source_integrity)
            .unwrap_or(Integrity::Untrusted);
        if src_integrity == Integrity::Untrusted {
            self.taint_agent(agent_id, Integrity::Untrusted);
            let mut http_sel = BTreeMap::new();
            http_sel.insert("host".into(), canon_url.host_port());
            http_sel.insert("path".into(), canon_url.normalized_path.clone());
            let mut http_stripped = 0usize;
            let mut http_vectors: BTreeMap<String, usize> = BTreeMap::new();
            // M4 + Round-4 fix: Always scrub declared textual/JSON/XML/SVG responses (even with NUL bytes!);
            // otherwise skip only genuine binary magic headers or NUL-bearing payloads without HTML/JSON markers.
            let resp_ct_full = resp_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.to_ascii_lowercase())
                .unwrap_or_default();
            let resp_ct = resp_ct_full
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let declared_textual = resp_ct.starts_with("text/")
                || matches!(
                    resp_ct.as_str(),
                    "application/json"
                        | "application/javascript"
                        | "application/xml"
                        | "application/xhtml+xml"
                        | "application/x-ndjson"
                        | "image/svg+xml"
                )
                || resp_ct.ends_with("+json")
                || resp_ct.ends_with("+xml");
            let is_utf16_le = resp_ct_full.contains("utf-16le")
                || resp_body.starts_with(b"\xff\xfe");
            let is_utf16_be = resp_ct_full.contains("utf-16be")
                || resp_body.starts_with(b"\xfe\xff");
            let is_utf16 = is_utf16_le || is_utf16_be || resp_ct_full.contains("utf-16");
            let looks_binary = !declared_textual
                && !is_utf16
                && (resp_body.starts_with(b"%PDF-")
                    || resp_body.starts_with(b"\x89PNG")
                    || resp_body.starts_with(b"\xff\xd8\xff")
                    || resp_body.starts_with(b"GIF8")
                    || resp_body.starts_with(b"PK\x03\x04")
                    || resp_body.starts_with(b"\x1f\x8b")
                    || resp_body.starts_with(b"\x7fELF")
                    || (resp_body.contains(&0)
                        && !resp_body.contains(&b'<')
                        && !resp_body.contains(&b'{')));
            if !resp_body.is_empty() && !looks_binary {
                let decoded_txt: String = if is_utf16 {
                    let (be, slice) = if resp_body.starts_with(b"\xfe\xff") {
                        (true, &resp_body[2..])
                    } else if resp_body.starts_with(b"\xff\xfe") {
                        (false, &resp_body[2..])
                    } else {
                        (is_utf16_be, resp_body.as_slice())
                    };
                    let units: Vec<u16> = slice
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|&[b0, b1]| {
                            if be {
                                u16::from_be_bytes([b0, b1])
                            } else {
                                u16::from_le_bytes([b0, b1])
                            }
                        })
                        .collect();
                    String::from_utf16_lossy(&units)
                } else {
                    String::from_utf8_lossy(&resp_body).into_owned()
                };
                let (c_val, n, vecs) =
                    crate::inkscrub::scrub_json_value(&Value::String(decoded_txt));
                if n > 0 {
                    if let Value::String(cleaned) = c_val {
                        resp_body = cleaned.into_bytes();
                        http_stripped = n;
                        http_vectors = vecs;
                        if is_utf16 {
                            for (hk, hv) in &mut resp_headers {
                                if hk.eq_ignore_ascii_case("content-type") {
                                    let media = hv.split(';').next().unwrap_or("text/plain").trim();
                                    *hv = format!("{media}; charset=utf-8");
                                }
                            }
                        }
                    }
                }
                if http_stripped > 0 {
                    let http_uri = SourceId::new(
                        "http",
                        &method_up,
                        http_sel.clone(),
                        String::new(),
                        0,
                        0,
                    )
                    .uri;
                    self.record_event(
                        "INKSCRUB",
                        "http",
                        &format!("{method_up} {}{}", canon_url.host_port(), canon_url.normalized_path),
                        "SCRUB",
                        "INKSCRUB_STRIPPED",
                        "",
                        agent_id,
                        json!({"source_uri": http_uri, "chars_stripped": http_stripped, "vectors": http_vectors})
                            .as_object()
                            .unwrap()
                            .clone(),
                    );
                }
            }
            let http_source = SourceId::new(
                "http",
                &format!("http:{method_up}"),
                http_sel,
                hex::encode(Sha256::digest(&resp_body)),
                self.read_seq.fetch_add(1, Ordering::Relaxed),
                http_stripped,
            );
            self.provenance
                .record_untrusted_source_only(agent_id, http_source);
        }

        // 7. Transitive response re-sealing & Invariant I5 reflection quarantine (body + headers).
        let seal_ctx = ResponseSealContext {
            store: &self.store,
            policy: &self.policy,
            sink,
            used_cells: &used_cells,
            origin_scope: Some(&origin_scope),
            owner_agent: agent_id,
        };

        let body_trimmed = trim_leading_ascii_ws(&resp_body);
        let looks_json = resp_media_type == "application/json"
            || resp_media_type.ends_with("+json")
            || body_trimmed.starts_with(b"{")
            || body_trimmed.starts_with(b"[");

        let sealed_body: Vec<u8> = if resp_body.is_empty() {
            Vec::new()
        } else if looks_json {
            match parse_canonical_json(&resp_body) {
                Ok(parsed) => {
                    let sealed_obj = seal_response_object(&parsed, &seal_ctx)
                        .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?;
                    serde_json::to_vec(&sealed_obj).unwrap_or_default()
                }
                Err(_) => {
                    let txt = String::from_utf8_lossy(&resp_body);
                    seal_response_text(&txt, &seal_ctx, true)
                        .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?
                        .into_bytes()
                }
            }
        } else if resp_media_type == "application/x-www-form-urlencoded" {
            let txt = String::from_utf8_lossy(&resp_body);
            seal_response_form(&txt, &seal_ctx)
                .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?
                .into_bytes()
        } else {
            let txt = String::from_utf8_lossy(&resp_body);
            let conservative = sink.is_some_and(|s| !s.source_confidentiality.is_empty() || s.reflecting);
            seal_response_text(&txt, &seal_ctx, conservative)
                .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?
                .into_bytes()
        };

        // Scrub reflected secrets from upstream response headers (defense-in-depth for Set-Cookie, Location, X-Echo, etc.)
        let mut safe_headers = Vec::with_capacity(resp_headers.len());
        for (hk, hv) in resp_headers {
            if hk.eq_ignore_ascii_case("transfer-encoding")
                || hk.eq_ignore_ascii_case("content-length")
                || hk.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            let safe_k = seal_response_text(&hk, &seal_ctx, false)
                .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?;
            if safe_k != hk { continue; }
            let safe_v = seal_response_text(&hv, &seal_ctx, false)
                .map_err(|e| VeilCapError::new("I5_SEAL_ERROR", e.to_string()))?;
            safe_headers.push((hk, safe_v));
        }

        self.record_event(
            "ALLOW",
            "http",
            &format!("{method_up} {hp}{}", canon_url.normalized_path),
            "ALLOW",
            &format!("HTTP_{status}"),
            &format!(
                "agent={agent_id} unsealed={} I_ctx={}",
                used_cells.len(),
                self.get_agent_integrity(agent_id).as_str()
            ),
            agent_id,
            Map::new(),
        );

        Ok(HttpResponse {
            status,
            headers: safe_headers,
            body: sealed_body,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_upstream_http(
        &self,
        canon_url: &CanonicalUrl,
        method_up: &str,
        path_and_query: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout: Duration,
        agent_id: &str,
    ) -> Result<HttpResponse, VeilCapError> {
        let hp = canon_url.host_port();
        let start = Instant::now();
        if timeout.is_zero() {
            return Err(self.deny(
                "http",
                &hp,
                "I4_UPSTREAM_IO",
                format!("upstream timeout must be non-zero for {hp}"),
                agent_id,
            ));
        }
        let deadline = start.checked_add(timeout).ok_or_else(|| {
            self.deny(
                "http",
                &hp,
                "I4_UPSTREAM_IO",
                format!("upstream timeout overflow for {hp}"),
                agent_id,
            )
        })?;

        let addrs: Vec<SocketAddr> = (canon_url.host.as_str(), canon_url.port)
            .to_socket_addrs()
            .map_err(|e| {
                self.deny(
                    "http",
                    &hp,
                    "I4_UPSTREAM_CONNECT",
                    format!("DNS/address resolution failed for {hp}: {e}"),
                    agent_id,
                )
            })?
            .collect();
        let addr = *addrs.first().ok_or_else(|| {
            self.deny(
                "http",
                &hp,
                "I4_UPSTREAM_CONNECT",
                format!("no resolved addresses for {hp}"),
                agent_id,
            )
        })?;

        if self.policy.get_http_sink(&hp).is_none()
            && self.policy.is_secrets_only()
            && self.get_agent_integrity(agent_id) == Integrity::Untrusted
            && addrs
                .iter()
                .any(|a| is_metadata_or_link_local(&a.ip().to_canonical().to_string()))
        {
            return Err(self.deny(
                "http",
                &hp,
                "I3_HTTP_AUTHORITY_VIOLATION",
                "resolved address is link-local, multicast, unspecified, or cloud metadata",
                agent_id,
            ));
        }
        let connect_timeout = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                self.deny(
                    "http",
                    &hp,
                    "I4_UPSTREAM_CONNECT",
                    format!("upstream connect deadline expired before TCP handshake for {hp}"),
                    agent_id,
                )
            })?;
        let raw_stream = TcpStream::connect_timeout(&addr, connect_timeout).map_err(|e| {
            self.deny(
                "http",
                &hp,
                "I4_UPSTREAM_CONNECT",
                format!("upstream TCP connect failed for {hp}: {e}"),
                agent_id,
            )
        })?;
        let stream = DeadlineTcpStream::new(raw_stream, deadline).map_err(|e| {
            self.deny(
                "http",
                &hp,
                "I4_UPSTREAM_IO",
                format!("failed to configure upstream socket timeouts for {hp}: {e}"),
                agent_id,
            )
        })?;

        let host_hdr = if (canon_url.scheme == "http" && canon_url.port == 80)
            || (canon_url.scheme == "https" && canon_url.port == 443)
        {
            if canon_url.host.contains(':') {
                format!("[{}]", canon_url.host)
            } else {
                canon_url.host.clone()
            }
        } else {
            canon_url.host_port()
        };

        let mut req_buf = Vec::with_capacity(512 + body.len());
        req_buf.extend_from_slice(
            format!("{method_up} {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n")
                .as_bytes(),
        );
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("connection")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("proxy-connection")
            {
                continue;
            }
            req_buf.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        if !body.is_empty() || BODY_HTTP_METHODS.contains(&method_up) {
            req_buf.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        req_buf.extend_from_slice(b"\r\n");
        req_buf.extend_from_slice(body);

        if canon_url.scheme == "https" {
            let server_name = ServerName::try_from(canon_url.host.clone()).map_err(|e| {
                self.deny(
                    "http",
                    &hp,
                    "I4_UPSTREAM_TLS_ERROR",
                    format!("invalid TLS ServerName {:?}: {e}", canon_url.host),
                    agent_id,
                )
            })?;
            let conn =
                ClientConnection::new(Arc::clone(&self.upstream_tls_config), server_name)
                    .map_err(|e| {
                        self.deny(
                            "http",
                            &hp,
                            "I4_UPSTREAM_TLS_ERROR",
                            format!("upstream TLS handshake setup failed: {e}"),
                            agent_id,
                        )
                    })?;
            let mut tls_stream = StreamOwned::new(conn, stream);
            tls_stream.write_all(&req_buf).map_err(|e| {
                self.deny(
                    "http",
                    &hp,
                    "I4_UPSTREAM_TLS_ERROR",
                    format!("upstream TLS verification/write failed: {e}"),
                    agent_id,
                )
            })?;
            tls_stream.flush().map_err(|e| {
                self.deny(
                    "http",
                    &hp,
                    "I4_UPSTREAM_TLS_ERROR",
                    format!("upstream TLS flush failed: {e}"),
                    agent_id,
                )
            })?;
            read_http1_response(&mut tls_stream, method_up == "HEAD").map_err(|e| {
                let detail = if Instant::now() >= deadline && !e.contains("deadline") {
                    format!("upstream HTTPS read failed: {e} (overall upstream deadline exceeded)")
                } else {
                    format!("upstream HTTPS read failed: {e}")
                };
                self.deny("http", &hp, "I4_UPSTREAM_TLS_ERROR", detail, agent_id)
            })
        } else {
            let mut stream = stream;
            stream.write_all(&req_buf).map_err(|e| {
                self.deny(
                    "http",
                    &hp,
                    "I4_UPSTREAM_IO",
                    format!("upstream HTTP write failed: {e}"),
                    agent_id,
                )
            })?;
            stream.flush().map_err(|e| {
                self.deny(
                    "http",
                    &hp,
                    "I4_UPSTREAM_IO",
                    format!("upstream HTTP flush failed: {e}"),
                    agent_id,
                )
            })?;
            read_http1_response(&mut stream, method_up == "HEAD").map_err(|e| {
                let detail = if Instant::now() >= deadline && !e.contains("deadline") {
                    format!("upstream HTTP read failed: {e} (overall upstream deadline exceeded)")
                } else {
                    format!("upstream HTTP read failed: {e}")
                };
                self.deny("http", &hp, "I4_UPSTREAM_IO", detail, agent_id)
            })
        }
    }

    /// Inspect a JSON value for any embedded VeilCap handle (utility used by STDIO handshake guard).
    pub fn contains_any_handle_in_json(&self, val: &Value) -> bool {
        let s = serde_json::to_string(val).unwrap_or_default();
        !find_handles_in_text(&s).is_empty()
    }
}

fn trim_leading_ascii_ws(b: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    &b[i..]
}

fn split_host_port(hp: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = hp.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host, port);
        }
    }
    if let Some((h, p)) = hp.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (hp.to_string(), default_port)
}

#[inline]
fn ct_eq_digest(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn configure_stream_timeouts(stream: &TcpStream, timeout: Duration) -> std::io::Result<()> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(())
}

/// `TcpStream` wrapper enforcing a hard wall-clock `deadline` across all upstream reads and writes
/// so slow-drip responses cannot hold a worker past `timeout`.
struct DeadlineTcpStream {
    inner: TcpStream,
    deadline: Instant,
}

impl DeadlineTcpStream {
    fn new(inner: TcpStream, deadline: Instant) -> std::io::Result<Self> {
        let rem = Self::remaining_timeout(deadline)?;
        configure_stream_timeouts(&inner, rem)?;
        Ok(Self { inner, deadline })
    }

    fn remaining_timeout(deadline: Instant) -> std::io::Result<Duration> {
        let Some(rem) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "upstream HTTP exchange exceeded overall deadline",
            ));
        };
        // Avoid sub-millisecond truncation to zero in OS SO_RCVTIMEO / SO_SNDTIMEO setsockopt;
        // the post-syscall `Instant::now() >= self.deadline` guard enforces the exact deadline.
        Ok(rem.max(Duration::from_millis(1)))
    }
}

impl Read for DeadlineTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let rem = Self::remaining_timeout(self.deadline)?;
            self.inner.set_read_timeout(Some(rem))?;
            match self.inner.read(buf) {
                Ok(n) => {
                    if Instant::now() >= self.deadline {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream HTTP response exceeded overall deadline",
                        ));
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= self.deadline {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream HTTP response exceeded overall deadline",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Write for DeadlineTcpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        loop {
            let rem = Self::remaining_timeout(self.deadline)?;
            self.inner.set_write_timeout(Some(rem))?;
            match self.inner.write(buf) {
                Ok(n) => {
                    if Instant::now() >= self.deadline {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream HTTP write exceeded overall deadline",
                        ));
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= self.deadline {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream HTTP write exceeded overall deadline",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let rem = Self::remaining_timeout(self.deadline)?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.flush()
    }
}

/// Detect cloud-metadata / link-local / multicast / unspecified SSRF targets that must NEVER be exempted in `secrets-only` mode.
pub fn is_metadata_or_link_local(host: &str) -> bool {
    let low = host.trim().to_ascii_lowercase();
    let unbracketed = low
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&low);
    let normalized = unbracketed.trim_end_matches('.');
    if matches!(
        normalized,
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "169.254.169.254"
            | "100.100.100.200"
            | "0.0.0.0"
    ) || normalized.ends_with(".internal")
    {
        return true;
    }
    if let Ok(raw_ip) = normalized.parse::<IpAddr>() {
        match raw_ip.to_canonical() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                // 0.0.0.0/8 ("this host" -> loopback on macOS/Linux),
                // 169.254.0.0/16 (link-local, AWS/GCP/Azure IMDS, ECS metadata),
                // 224.0.0.0/4 (IPv4 multicast),
                // 100.100.100.200 (Alibaba/cloud IMDS)
                if o[0] == 0
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_unspecified()
                    || o == [100, 100, 100, 200]
                {
                    return true;
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_unspecified() || v6.is_multicast() {
                    return true;
                }
                let segs = v6.segments();
                // fe80::/10 link-local or AWS IPv6 IMDS fd00:ec2::254
                if (segs[0] & 0xffc0) == 0xfe80
                    || segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Bounded decompression of upstream gzip/deflate responses prior to Invariant I5 inspection.
pub fn decode_content_encoding(body: &[u8], encoding: &str) -> Result<Vec<u8>, VeilCapError> {
    let trimmed = encoding.trim();
    if trimmed.is_empty() {
        return Ok(body.to_vec());
    }
    let codings: Vec<String> = trimmed
        .split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .collect();
    if codings.iter().any(|c| c.is_empty()) || codings.len() > 4 {
        return Err(VeilCapError::new(
            "I4_UNSUPPORTED_ENCODING",
            format!("unsupported upstream Content-Encoding: {encoding:?}"),
        ));
    }
    for enc in &codings {
        if !matches!(enc.as_str(), "identity" | "gzip" | "deflate") {
            return Err(VeilCapError::new(
                "I4_UNSUPPORTED_ENCODING",
                format!("unsupported upstream Content-Encoding: {encoding:?}"),
            ));
        }
    }
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let limit = (MAX_DECOMPRESSED_BYTES + 1) as u64;
    let mut current = body.to_vec();
    for enc in codings.iter().rev() {
        if enc == "identity" {
            continue;
        }
        let mut out = Vec::new();
        if enc == "gzip" {
            let mut decoder = MultiGzDecoder::new(current.as_slice()).take(limit);
            decoder.read_to_end(&mut out).map_err(|e| {
                VeilCapError::new("I4_BAD_COMPRESSION", format!("corrupt gzip body: {e}"))
            })?;
        } else if enc == "deflate" {
            let mut decoder = ZlibDecoder::new(current.as_slice()).take(limit);
            if decoder.read_to_end(&mut out).is_err() {
                out.clear();
                let mut raw_dec = DeflateDecoder::new(current.as_slice()).take(limit);
                raw_dec.read_to_end(&mut out).map_err(|e| {
                    VeilCapError::new("I4_BAD_COMPRESSION", format!("corrupt deflate body: {e}"))
                })?;
            }
        }
        if out.len() > MAX_DECOMPRESSED_BYTES {
            return Err(VeilCapError::new(
                "I4_DECOMPRESSION_BOMB",
                "upstream compressed response exceeded TCB cap",
            ));
        }
        current = out;
    }
    Ok(current)
}

/// Strict bounded HTTP/1.1 response reader (supports Content-Length, chunked, and read-to-EOF).
fn read_http1_response<R: Read>(stream: &mut R, head_request: bool) -> Result<HttpResponse, String> {
    let mut reader = BufReader::new(stream);
    let line = |r: &mut BufReader<&mut R>| -> Result<String, String> {
        crate::proxy::read_bounded_line(r, crate::proxy::MAX_HEADER_LINE)?
            .ok_or_else(|| "truncated upstream HTTP head".into())
    };
    let status_line = line(&mut reader)?;
    let mut parts = status_line.splitn(3, ' ');
    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) { return Err("invalid HTTP version".into()); }
    let status_text = parts.next().ok_or("missing HTTP status")?;
    let status: u16 = status_text.parse().map_err(|_| "invalid HTTP status")?;
    if status_text.len() != 3 || !(200..=599).contains(&status) { return Err("unsupported HTTP status".into()); }
    let mut headers = Vec::new();
    let mut content_length = None;
    let mut is_chunked = false;
    let mut seen = BTreeSet::new();
    let mut size = 0;
    loop {
        let field = line(&mut reader)?;
        if field.is_empty() { break; }
        size += field.len() + 2;
        if size > crate::proxy::MAX_HEADER_LINE || headers.len() >= 256 { return Err("upstream headers too large".into()); }
        let (name, value) = field.split_once(':').ok_or("malformed response header")?;
        let value = value.trim_matches([' ', '\t']);
        crate::canonical::validate_header_name_value(name, value).map_err(|_| "invalid response header")?;
        let key = name.to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "content-length"
                | "transfer-encoding"
                | "content-encoding"
                | "content-type"
                | "location"
                | "content-range"
        ) && !seen.insert(key.clone())
        {
            return Err("duplicate response framing or representation header".into());
        }
        match key.as_str() {
            "content-length" => {
                if !value.bytes().all(|b| b.is_ascii_digit()) { return Err("invalid response length".into()); }
                content_length = Some(value.parse::<usize>().map_err(|_| "invalid response length")?);
            }
            "transfer-encoding" => {
                if !value.eq_ignore_ascii_case("chunked") { return Err("unsupported response transfer coding".into()); }
                is_chunked = true;
            }
            _ => {}
        }
        headers.push((name.to_owned(), value.to_owned()));
    }
    if is_chunked && content_length.is_some() { return Err("ambiguous response framing".into()); }
    let body = if head_request || status == 204 || status == 304 || (100..200).contains(&status) {
        Vec::new()
    } else if is_chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len) = content_length {
        if len > MAX_UPSTREAM_RESPONSE_BYTES {
            return Err("upstream Content-Length exceeds TCB cap".into());
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("failed to read upstream body: {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        let mut limited = reader.take((MAX_UPSTREAM_RESPONSE_BYTES + 1) as u64);
        limited
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read upstream body to EOF: {e}"))?;
        if buf.len() > MAX_UPSTREAM_RESPONSE_BYTES {
            return Err("upstream response body exceeded TCB cap".into());
        }
        buf
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let size_line = crate::proxy::read_bounded_line(reader, 1024)?.ok_or("missing chunk size")?;
        let size_hex = size_line.split(';').next().unwrap_or_default();
        if !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("invalid chunk size".into()); }
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| "invalid chunk size")?;
        if chunk_len == 0 {
            let mut total = 0;
            loop {
                let trailer = crate::proxy::read_bounded_line(reader, crate::proxy::MAX_HEADER_LINE)?.ok_or("missing trailer terminator")?;
                if trailer.is_empty() { break; }
                total += trailer.len() + 2;
                if total > crate::proxy::MAX_HEADER_LINE { return Err("trailers too large".into()); }
                let (name, value) = trailer.split_once(':').ok_or("invalid trailer")?;
                crate::canonical::validate_header_name_value(name, value.trim_matches([' ', '\t'])).map_err(|_| "invalid trailer")?;
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_UPSTREAM_RESPONSE_BYTES {
            return Err("chunked response exceeded TCB cap".into());
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|e| format!("chunk payload read error: {e}"))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("chunk CRLF read error: {e}"))?;
        if crlf != *b"\r\n" { return Err("invalid chunk terminator".into()); }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice::{SecurityProfile, SinkSpec};
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::net::TcpListener;
    use std::thread;

    struct BoundedFakeStream {
        prefix: Vec<u8>,
        prefix_pos: usize,
        virtual_body_len: usize,
        body_bytes_served: usize,
    }

    impl BoundedFakeStream {
        fn new(head: &str, virtual_body_len: usize) -> Self {
            Self {
                prefix: head.as_bytes().to_vec(),
                prefix_pos: 0,
                virtual_body_len,
                body_bytes_served: 0,
            }
        }
    }

    impl Read for BoundedFakeStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.prefix_pos < self.prefix.len() {
                let avail = &self.prefix[self.prefix_pos..];
                let n = avail.len().min(buf.len());
                buf[..n].copy_from_slice(&avail[..n]);
                self.prefix_pos += n;
                return Ok(n);
            }
            let rem = self.virtual_body_len.saturating_sub(self.body_bytes_served);
            if rem == 0 {
                return Ok(0);
            }
            let n = rem.min(buf.len());
            buf[..n].fill(b'A');
            self.body_bytes_served += n;
            Ok(n)
        }
    }

    #[test]
    fn ssrf_guard_blocks_trailing_dots_instance_data_and_multicast() {
        for blocked in [
            "metadata.google.internal.",
            "metadata.google.internal...",
            "metadata.",
            "metadata.goog.",
            "instance-data",
            "instance-data.",
            "instance-data.ec2.internal",
            "instance-data.ec2.internal.",
            "224.0.0.1",
            "239.255.255.250",
            "::ffff:224.0.0.1",
            "ff02::1",
            "[ff02::1]",
            "ff00::1",
        ] {
            assert!(
                is_metadata_or_link_local(blocked),
                "expected {blocked:?} to be blocked by is_metadata_or_link_local"
            );
        }

        for allowed in [
            "93.184.215.14",
            "example.com",
            "example.com.",
            "2606:4700:4700::1111",
        ] {
            assert!(
                !is_metadata_or_link_local(allowed),
                "expected public host {allowed:?} to remain allowed"
            );
        }

        let broker = VeilCapBroker::new(Policy::new(SecurityProfile::SecretsOnly), None).unwrap();
        broker.taint_agent(DEFAULT_AGENT_ID, Integrity::Untrusted);
        for url in [
            "http://metadata.google.internal./computeMetadata/v1/",
            "http://metadata./",
            "http://instance-data/latest/meta-data/",
            "http://224.0.0.1/",
            "http://[ff02::1]/",
        ] {
            let err = broker
                .handle_http_request(
                    "GET",
                    url,
                    &[],
                    b"",
                    Duration::from_secs(1),
                    DEFAULT_AGENT_ID,
                )
                .unwrap_err();
            assert_eq!(
                err.code, "I3_HTTP_AUTHORITY_VIOLATION",
                "expected authority violation for {url}"
            );
        }
    }

    #[test]
    fn oversized_upstream_200_and_error_responses_rejected_without_unbounded_read() {
        let huge_virtual = 256 * 1024 * 1024; // 256 MiB virtual stream

        for status_line in ["HTTP/1.1 200 OK", "HTTP/1.1 500 Internal Server Error"] {
            // 1. Oversized Content-Length rejected before reading body bytes.
            let cl_head = format!(
                "{status_line}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                MAX_UPSTREAM_RESPONSE_BYTES + 1
            );
            let mut cl_stream = BoundedFakeStream::new(&cl_head, huge_virtual);
            let err = read_http1_response(&mut cl_stream, false).unwrap_err();
            assert!(err.contains("exceeds TCB cap"), "unexpected error: {err}");
            assert!(
                cl_stream.body_bytes_served <= 8192,
                "read too many bytes on oversized Content-Length: {}",
                cl_stream.body_bytes_served
            );

            // 2. Unbounded read-to-EOF stream stops right at MAX_UPSTREAM_RESPONSE_BYTES + 1.
            let eof_head = format!("{status_line}\r\nContent-Type: text/plain\r\n\r\n");
            let mut eof_stream = BoundedFakeStream::new(&eof_head, huge_virtual);
            let err_eof = read_http1_response(&mut eof_stream, false).unwrap_err();
            assert!(
                err_eof.contains("exceeded TCB cap"),
                "unexpected error: {err_eof}"
            );
            assert!(
                eof_stream.body_bytes_served <= MAX_UPSTREAM_RESPONSE_BYTES + 16_384,
                "unbounded read occurred: served {} bytes",
                eof_stream.body_bytes_served
            );
        }
    }

    #[test]
    fn duplicate_content_encoding_and_content_type_cannot_bypass_i5() {
        let raw_secret = "FAKE_HARDENING_SECRET_99887766";
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(format!("{{\"leaked\":\"{raw_secret}\"}}").as_bytes())
            .unwrap();
        let compressed = gz.finish().unwrap();

        // Spawn raw TCP server serving 3 sequential responses:
        // (1) duplicate Content-Encoding: gzip + identity -> rejected
        // (2) conflicting duplicate Content-Type -> rejected
        // (3) stacked single-header Content-Encoding: gzip, identity -> decompressed & I5-sealed
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hp = format!("127.0.0.1:{port}");

        let compressed_clone = compressed.clone();
        let srv = thread::spawn(move || {
            for idx in 0..3 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(sock.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                match idx {
                    0 => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Encoding: identity\r\nContent-Length: {}\r\n\r\n",
                            compressed_clone.len()
                        );
                        sock.write_all(head.as_bytes()).unwrap();
                        sock.write_all(&compressed_clone).unwrap();
                    }
                    1 => {
                        let body = format!("{{\"leaked\":\"{raw_secret}\"}}");
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        sock.write_all(head.as_bytes()).unwrap();
                        sock.write_all(body.as_bytes()).unwrap();
                    }
                    _ => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip, identity\r\nContent-Length: {}\r\n\r\n",
                            compressed_clone.len()
                        );
                        sock.write_all(head.as_bytes()).unwrap();
                        sock.write_all(&compressed_clone).unwrap();
                    }
                }
            }
        });

        let mut policy = Policy::new(SecurityProfile::SecretsOnly);
        let mut sink = SinkSpec::new(&hp);
        sink.clearance.insert("secret:test".into());
        sink.secret_allowed_slots.insert("header:authorization".into());
        policy.http_sinks.insert(hp.clone(), sink);

        let broker = VeilCapBroker::new(policy, None).unwrap();
        let scope = ScopeBuilder {
            allowed_hosts: Some(["127.0.0.1".into()].into_iter().collect()),
            allowed_ports: Some([port].into_iter().collect()),
            allowed_slots: Some(["header:authorization".into()].into_iter().collect()),
            ..ScopeBuilder::default()
        }
        .build();
        let handle = broker
            .register_secret(raw_secret, "secret:test", scope, DEFAULT_AGENT_ID)
            .unwrap();
        let auth_hdrs = vec![("Authorization".to_string(), format!("Bearer {handle}"))];
        let url = format!("http://{hp}/echo");

        // (1) Duplicate Content-Encoding rejected fail-closed
        let err_ce = broker
            .handle_http_request(
                "GET",
                &url,
                &auth_hdrs,
                b"",
                Duration::from_secs(2),
                DEFAULT_AGENT_ID,
            )
            .unwrap_err();
        assert_eq!(err_ce.code, "I4_UPSTREAM_IO");

        // (2) Duplicate Content-Type rejected fail-closed
        let err_ct = broker
            .handle_http_request(
                "GET",
                &url,
                &auth_hdrs,
                b"",
                Duration::from_secs(2),
                DEFAULT_AGENT_ID,
            )
            .unwrap_err();
        assert_eq!(err_ct.code, "I4_UPSTREAM_IO");

        // (3) Stacked `Content-Encoding: gzip, identity` decompressed & reflected secret quarantined
        let resp = broker
            .handle_http_request(
                "GET",
                &url,
                &auth_hdrs,
                b"",
                Duration::from_secs(2),
                DEFAULT_AGENT_ID,
            )
            .unwrap();
        let body_str = String::from_utf8(resp.body).unwrap();
        assert!(
            !body_str.contains(raw_secret),
            "reflected secret bypassed I5 via stacked Content-Encoding: {body_str}"
        );
        assert!(body_str.contains("veil_sec_"));
        assert!(!resp
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding")));

        srv.join().unwrap();
    }

    #[test]
    fn timeout_error_propagation_and_slow_drip_overall_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_th = thread::spawn(move || listener.accept().unwrap().0);
        let client_sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _server_sock = accept_th.join().unwrap();

        // Zero duration fails OS set_read_timeout and is propagated rather than discarded.
        assert!(configure_stream_timeouts(&client_sock, Duration::ZERO).is_err());

        let broker = VeilCapBroker::new(Policy::new(SecurityProfile::SecretsOnly), None).unwrap();
        let zero_err = broker
            .handle_http_request(
                "GET",
                &format!("http://127.0.0.1:{port}/zero"),
                &[],
                b"",
                Duration::ZERO,
                DEFAULT_AGENT_ID,
            )
            .unwrap_err();
        assert_eq!(zero_err.code, "I4_UPSTREAM_IO");

        // Slow-drip chunked server: drips chunks every 35ms (faster than per-read 180ms timeout,
        // so without an overall deadline it would run ~900ms+).
        let drip_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let drip_port = drip_listener.local_addr().unwrap().port();
        let drip_srv = thread::spawn(move || {
            if let Ok((mut sock, _)) = drip_listener.accept() {
                let mut reader = BufReader::new(sock.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
                let _ = sock.flush();
                for _ in 0..25 {
                    thread::sleep(Duration::from_millis(35));
                    if sock.write_all(b"1\r\nx\r\n").is_err() || sock.flush().is_err() {
                        break;
                    }
                }
            }
        });

        let t0 = Instant::now();
        let drip_err = broker
            .handle_http_request(
                "GET",
                &format!("http://127.0.0.1:{drip_port}/drip"),
                &[],
                b"",
                Duration::from_millis(180),
                DEFAULT_AGENT_ID,
            )
            .unwrap_err();
        let elapsed = t0.elapsed();
        assert_eq!(drip_err.code, "I4_UPSTREAM_IO");
        assert!(
            drip_err.message.contains("deadline") || drip_err.message.contains("timed out"),
            "expected deadline/timeout detail, got: {}",
            drip_err.message
        );
        assert!(
            elapsed < Duration::from_millis(600),
            "slow-drip response held worker past overall deadline: {elapsed:?}"
        );
        let _ = drip_srv.join();
    }

    #[test]
    fn deadline_tcp_stream_returns_timed_out_on_read_and_write_deadlines() {
        // 1. Read deadline normalizes WouldBlock/TimedOut cleanly to ErrorKind::TimedOut.
        let read_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let read_port = read_listener.local_addr().unwrap().port();
        let accept_read = thread::spawn(move || read_listener.accept().unwrap().0);
        let client_read = TcpStream::connect(("127.0.0.1", read_port)).unwrap();
        let _server_read = accept_read.join().unwrap();

        let mut d_read =
            DeadlineTcpStream::new(client_read, Instant::now() + Duration::from_millis(40))
                .unwrap();
        let mut buf = [0u8; 64];
        let read_err = d_read.read(&mut buf).unwrap_err();
        assert_eq!(read_err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            read_err.to_string().contains("deadline"),
            "unexpected read error: {read_err}"
        );

        // 2. Write deadline normalizes WouldBlock/TimedOut cleanly to ErrorKind::TimedOut
        //    when the peer stops reading and the loopback send buffer fills.
        let write_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let write_port = write_listener.local_addr().unwrap().port();
        let accept_write = thread::spawn(move || write_listener.accept().unwrap().0);
        let client_write = TcpStream::connect(("127.0.0.1", write_port)).unwrap();
        let _server_write = accept_write.join().unwrap();

        let mut d_write =
            DeadlineTcpStream::new(client_write, Instant::now() + Duration::from_millis(60))
                .unwrap();
        let payload = [b'x'; 65536];
        let write_err = loop {
            if let Err(e) = d_write.write_all(&payload) {
                break e;
            }
        };
        assert_eq!(write_err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            write_err.to_string().contains("deadline"),
            "unexpected write error: {write_err}"
        );
    }

    #[test]
    fn duplicate_location_and_content_range_rejected() {
        for raw in [
            b"HTTP/1.1 302 Found\r\nLocation: https://a.example/\r\nLocation: https://b.example/\r\nContent-Length: 0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-1/4\r\nContent-Range: bytes 2-3/4\r\nContent-Length: 2\r\n\r\nab"
                .as_slice(),
        ] {
            let mut cursor = std::io::Cursor::new(raw);
            let err = read_http1_response(&mut cursor, false).unwrap_err();
            assert!(
                err.contains("duplicate"),
                "expected duplicate header rejection, got: {err}"
            );
        }
    }
}
