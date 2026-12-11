//! Full-Manifest SHA-256 Drop-In STDIO MCP JSON-RPC 2.0 Proxy (`sorka mcp-proxy`).
//!
//! Wraps any unmodified local STDIO MCP server, enforcing VeilCap Invariants I1–I7:
//! - Full-manifest SHA-256 cryptographic pinning (blocks mid-session rug pulls, tool additions/removals,
//!   cross-server shadowing, and `veil_*` reserved namespace hijacking).
//! - One-shot `initialize` handshake guard forbidding sealed handles in handshake params.
//! - Built-in TCB combinator tools (`veil_concat`, `veil_template`, `veil_project`, `veil_predicate`,
//!   `veil_delegate`, `veil_revoke`) advertised on `tools/list`.
//! - Upstream error & response reflection quarantine (Invariant I5).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::broker::{McpBackendError, McpServerBackend, VeilCapBroker, VeilCapError};
use crate::canonical::parse_canonical_json;
use crate::lattice::ScopePredicate;
use crate::reflection::{seal_response_object, ResponseSealContext};
use crate::store::DEFAULT_AGENT_ID;

/// Built-in Broker TCB combinator schemas advertised on `tools/list`.
pub fn combinator_tool_schemas() -> Vec<Value> {
    vec![
        json!({
            "name": "veil_concat",
            "description": "Concatenate sealed VeilCap handles and literal strings inside the Broker TCB.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "parts": {"type": "array", "items": {"type": "string"}},
                    "separator": {"type": "string"}
                },
                "required": ["parts"]
            }
        }),
        json!({
            "name": "veil_template",
            "description": "Render a template with sealed VeilCap handle bindings inside the Broker TCB.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "template": {"type": "string"},
                    "bindings": {"type": "object"}
                },
                "required": ["template", "bindings"]
            }
        }),
        json!({
            "name": "veil_project",
            "description": "Project a nested key path from a Broker-sealed structural JSON Data cell.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string"},
                    "path": {"type": "array", "items": {"type": "string"}}
                },
                "required": ["handle", "path"]
            }
        }),
        json!({
            "name": "veil_predicate",
            "description": "Evaluate a bounded 1-bit predicate (is_non_empty/equals/startswith/contains/endswith) on a sealed Data handle.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string"},
                    "op": {"type": "string"},
                    "arg": {"type": "string"}
                },
                "required": ["handle", "op"]
            }
        }),
        json!({
            "name": "veil_delegate",
            "description": "Mint a cryptographically attenuated child handle bound to a target subagent with narrowed scope, max_uses, ttl_seconds, and max_depth.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string"},
                    "to_agent": {"type": "string"},
                    "scope": {"type": "object"},
                    "max_uses": {"type": "integer"},
                    "ttl_seconds": {"type": "number"},
                    "max_depth": {"type": "integer"},
                    "oracle_budget_bits": {"type": "integer"}
                },
                "required": ["handle", "to_agent"]
            }
        }),
        json!({
            "name": "veil_revoke",
            "description": "Revoke a handle and cascade-revoke all transitive child handles in the delegation DAG.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": {"type": "string"}
                },
                "required": ["handle"]
            }
        }),
    ]
}

const MAX_RPC_BYTES: usize = 8 * 1024 * 1024;
const MAX_SKIPPED_BACKEND_FRAMES: usize = 1024;

fn read_rpc_line<R: BufRead>(reader: &mut R, line: &mut String) -> std::io::Result<usize> {
    let n = reader.take((MAX_RPC_BYTES + 1) as u64).read_line(line)?;
    if n > MAX_RPC_BYTES {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "MCP message too large"));
    }
    Ok(n)
}

struct StdioProcessState {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

/// Thread-safe newline-delimited JSON-RPC 2.0 client over a child MCP server's stdio pipes.
pub struct StdioBackendClient {
    server_id: String,
    state: Mutex<StdioProcessState>,
    next_id: AtomicU64,
}

impl StdioBackendClient {
    pub fn spawn(
        server_id: impl Into<String>,
        command: &[String],
        env: Option<&BTreeMap<String, String>>,
    ) -> Result<Self, McpBackendError> {
        let (prog, args) = command
            .split_first()
            .ok_or_else(|| McpBackendError::Transport("empty backend MCP command".into()))?;
        let mut cmd = Command::new(prog);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(env_map) = env {
            cmd.env_clear();
            cmd.envs(env_map);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| McpBackendError::Transport(format!("failed to spawn MCP backend: {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| McpBackendError::Transport("failed to capture backend stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| McpBackendError::Transport("failed to capture backend stdout".into()))?;

        Ok(Self {
            server_id: server_id.into(),
            state: Mutex::new(StdioProcessState {
                child,
                stdin: Some(stdin),
                stdout: BufReader::new(stdout),
            }),
            next_id: AtomicU64::new(100_000),
        })
    }

    pub fn request(&self, method: &str, params: Value) -> Result<Value, McpBackendError> {
        let mut guard = self.state.lock().unwrap();
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let msg = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params
        });
        let mut line = serde_json::to_string(&msg)
            .map_err(|e| McpBackendError::Transport(format!("serialize error: {e}")))?;
        line.push('\n');

        let stdin = guard
            .stdin
            .as_mut()
            .ok_or_else(|| McpBackendError::Transport("backend stdin closed".into()))?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.flush())
            .map_err(|e| McpBackendError::Transport(format!("backend stdin write failed: {e}")))?;

        let mut skipped = 0usize;
        loop {
            let mut resp_line = String::new();
            let n = read_rpc_line(&mut guard.stdout, &mut resp_line).map_err(|e| {
                McpBackendError::Transport(format!("backend stdout read failed: {e}"))
            })?;
            if n == 0 {
                let code = guard.child.try_wait().ok().flatten().and_then(|s| s.code());
                return Err(McpBackendError::Transport(format!(
                    "backend MCP server exited unexpectedly (code={code:?})"
                )));
            }
            let trimmed = resp_line.trim_matches([' ', '\t', '\r', '\n']);
            if trimmed.is_empty() {
                continue;
            }
            let resp = parse_canonical_json(trimmed.as_bytes()).map_err(|_| {
                McpBackendError::Transport("invalid JSON from backend MCP server".into())
            })?;
            if resp.get("id").and_then(|v| v.as_u64()) == Some(req_id) {
                if resp["jsonrpc"] != "2.0" || resp.get("result").is_some() == resp.get("error").is_some() {
                    return Err(McpBackendError::Transport("invalid backend JSON-RPC envelope".into()));
                }
                if let Some(err) = resp.get("error") {
                    return Err(McpBackendError::UpstreamJsonRpc(err.clone()));
                }
                return Ok(resp.get("result").cloned().unwrap_or(Value::Null));
            }
            skipped += 1;
            if skipped > MAX_SKIPPED_BACKEND_FRAMES {
                return Err(McpBackendError::Transport(
                    "backend MCP server exceeded non-response frame limit".into(),
                ));
            }
        }
    }

    pub fn notify(&self, method: &str, params: Value) -> Result<(), McpBackendError> {
        let mut guard = self.state.lock().unwrap();
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        });
        let mut line = serde_json::to_string(&msg)
            .map_err(|e| McpBackendError::Transport(format!("serialize error: {e}")))?;
        line.push('\n');
        if let Some(stdin) = guard.stdin.as_mut() {
            let _ = stdin.write_all(line.as_bytes());
            let _ = stdin.flush();
        }
        Ok(())
    }

    pub fn close(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.stdin.take();
        let _ = guard.child.kill();
        let _ = guard.child.wait();
    }
}

impl Drop for StdioBackendClient {
    fn drop(&mut self) {
        self.close();
    }
}

impl McpServerBackend for StdioBackendClient {
    fn server_id(&self) -> &str {
        &self.server_id
    }

    fn list_tools(&self) -> Result<Vec<Value>, McpBackendError> {
        let res = self.request("tools/list", json!({}))?;
        let tools = res
            .get("tools")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(tools)
    }

    fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, McpBackendError> {
        self.request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments
            }),
        )
    }
}

/// Drop-in STDIO JSON-RPC 2.0 proxy enforcing VeilCap Invariants I1–I7 over an unmodified MCP server.
pub struct VeilCapStdioMcpProxy {
    pub broker: Arc<VeilCapBroker>,
    pub server_id: String,
    pub advertise_combinators: bool,
    backend: Arc<StdioBackendClient>,
    attached: bool,
    initialized: bool,
}

impl VeilCapStdioMcpProxy {
    pub fn new(
        broker: Arc<VeilCapBroker>,
        backend_command: &[String],
        server_id: impl Into<String>,
        backend_env: Option<&BTreeMap<String, String>>,
        advertise_combinators: bool,
    ) -> Result<Self, McpBackendError> {
        let sid = server_id.into();
        let backend = Arc::new(StdioBackendClient::spawn(&sid, backend_command, backend_env)?);
        Ok(Self {
            broker,
            server_id: sid,
            advertise_combinators,
            backend,
            attached: false,
            initialized: false,
        })
    }

    fn ensure_attached(&mut self) -> Result<(), VeilCapError> {
        if self.attached {
            return Ok(());
        }
        let backend_dyn: Arc<dyn McpServerBackend> = self.backend.clone();
        self.broker.attach_mcp_server(backend_dyn)?;
        self.attached = true;
        Ok(())
    }

    fn seal_upstream_error(&self, err_obj: &Value) -> Value {
        let payload = if err_obj.is_object() {
            err_obj.clone()
        } else {
            json!({ "code": -32000, "message": err_obj.to_string() })
        };
        let origin_scope = ScopePredicate::bottom();
        let ctx = ResponseSealContext {
            store: &self.broker.store,
            policy: &self.broker.policy,
            sink: None,
            used_cells: &[],
            origin_scope: Some(&origin_scope),
            owner_agent: DEFAULT_AGENT_ID,
        };
        seal_response_object(&payload, &ctx)
            .unwrap_or_else(|_| json!({ "code": -32000, "message": "[QUARANTINED_ERROR]" }))
    }

    /// Process one incoming newline-delimited JSON-RPC 2.0 message from the MCP client.
    pub fn handle_line(&mut self, raw_line: &str) -> Option<Value> {
        let msg = match parse_canonical_json(raw_line.as_bytes()) {
            Ok(v) => v,
            Err(e) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("[I4_CANONICAL_PARSE] {e}"),
                        "data": { "veilcap_code": "I4_CANONICAL_PARSE" }
                    }
                }));
            }
        };

        let Some(obj) = msg.as_object() else {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": "[I4_INVALID_ENVELOPE] invalid JSON-RPC 2.0 envelope",
                    "data": { "veilcap_code": "I4_INVALID_ENVELOPE" }
                }
            }));
        };
        if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": obj.get("id").cloned().unwrap_or(Value::Null),
                "error": {
                    "code": -32600,
                    "message": "[I4_INVALID_ENVELOPE] invalid JSON-RPC 2.0 envelope",
                    "data": { "veilcap_code": "I4_INVALID_ENVELOPE" }
                }
            }));
        }

        let Some(method) = obj
            .get("method")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": obj.get("id").cloned().unwrap_or(Value::Null),
                "error": {
                    "code": -32600,
                    "message": "[I4_INVALID_ENVELOPE] JSON-RPC method must be a non-empty string",
                    "data": { "veilcap_code": "I4_INVALID_ENVELOPE" }
                }
            }));
        };
        let params = match obj.get("params") {
            None | Some(Value::Null) => json!({}),
            Some(other) => other.clone(),
        };

        // Notifications (no id field or null id)
        let req_id = match obj.get("id") {
            None | Some(Value::Null) => {
                if method == "notifications/initialized" {
                    let p = if params.is_object() { params } else { json!({}) };
                    if !self.broker.contains_any_handle_in_json(&p) { let _ = self.backend.notify(method, p); }
                }
                return None;
            }
            Some(id) => id.clone(),
        };

        // One-shot initialize handshake guard.
        if method == "initialize" {
            if self.initialized {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": "[I6_REPEATED_INITIALIZE] MCP session already initialized",
                        "data": { "veilcap_code": "I6_REPEATED_INITIALIZE" }
                    }
                }));
            }
            let init_params = if params.is_object() { params } else { json!({}) };
            if self.broker.contains_any_handle_in_json(&init_params) {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": "[I3_HANDLE_IN_HANDSHAKE] sealed handles forbidden in initialize params",
                        "data": { "veilcap_code": "I3_HANDLE_IN_HANDSHAKE" }
                    }
                }));
            }
            return match self.backend.request("initialize", init_params) {
                Ok(res) => {
                    self.initialized = true;
                    let sealed_res = {
                        let origin_scope = ScopePredicate::bottom();
                        let ctx = ResponseSealContext {
                            store: &self.broker.store,
                            policy: &self.broker.policy,
                            sink: None,
                            used_cells: &[],
                            origin_scope: Some(&origin_scope),
                            owner_agent: DEFAULT_AGENT_ID,
                        };
                        seal_response_object(&res, &ctx).unwrap_or_else(|_| json!("[QUARANTINED]"))
                    };
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": sealed_res
                    }))
                }
                Err(McpBackendError::UpstreamJsonRpc(err_obj)) => {
                    let sealed_err = self.seal_upstream_error(&err_obj);
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": sealed_err
                    }))
                }
                Err(McpBackendError::Transport(msg)) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": format!("[I6_BACKEND_ERROR] {msg}"),
                        "data": { "veilcap_code": "I6_BACKEND_ERROR" }
                    }
                })),
            };
        }

        if method == "ping" {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            }));
        }

        if let Err(err) = self.ensure_attached() {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32001,
                    "message": err.to_string(),
                    "data": { "veilcap_code": err.code }
                }
            }));
        }

        match self
            .broker
            .handle_mcp_jsonrpc(raw_line.as_bytes(), DEFAULT_AGENT_ID)
        {
            Ok(mut resp) => {
                if method == "tools/list" && self.advertise_combinators {
                    if let Some(tools) = resp
                        .get_mut("result")
                        .and_then(|r| r.get_mut("tools"))
                        .and_then(|t| t.as_array_mut())
                    {
                        tools.extend(combinator_tool_schemas());
                    }
                }
                Some(resp)
            }
            Err(err) => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32001,
                    "message": err.to_string(),
                    "data": { "veilcap_code": err.code }
                }
            })),
        }
    }

    /// Run the STDIO proxy loop until client EOF.
    pub fn serve<R: BufRead, W: Write>(&mut self, mut input: R, mut output: W) -> std::io::Result<()> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = read_rpc_line(&mut input, &mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim_matches([' ', '\t', '\r', '\n']);
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_line(trimmed) {
                let mut out_line = serde_json::to_string(&resp).unwrap_or_default();
                out_line.push('\n');
                output.write_all(out_line.as_bytes())?;
                output.flush()?;
            }
        }
        self.close();
        Ok(())
    }

    pub fn close(&self) {
        self.backend.close();
    }
}
