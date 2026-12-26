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
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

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

pub const MAX_RPC_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_DRAIN_BYTES: usize = 64 * 1024 * 1024;
const MAX_SKIPPED_BACKEND_FRAMES: usize = 1024;
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug)]
enum RpcLineOutcome {
    Line(String),
    OversizedDrained { hit_eof: bool },
    Eof,
    Fatal(std::io::Error),
}

fn read_rpc_frame<R: BufRead>(reader: &mut R) -> RpcLineOutcome {
    let mut buf = Vec::new();
    let n = match reader
        .by_ref()
        .take((MAX_RPC_BYTES + 1) as u64)
        .read_until(b'\n', &mut buf)
    {
        Ok(n) => n,
        Err(e) => return RpcLineOutcome::Fatal(e),
    };
    if n == 0 {
        return RpcLineOutcome::Eof;
    }
    if buf.len() > MAX_RPC_BYTES {
        if buf.ends_with(b"\n") {
            return RpcLineOutcome::OversizedDrained { hit_eof: false };
        }
        // Free the 8 MiB prefix buffer before draining the rest of the oversized line up to '\n'.
        drop(buf);
        let mut drained = 0usize;
        loop {
            let avail = match reader.fill_buf() {
                Ok([]) => return RpcLineOutcome::OversizedDrained { hit_eof: true },
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return RpcLineOutcome::Fatal(e),
            };
            if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                drained = drained.saturating_add(take);
                reader.consume(take);
                if drained > MAX_DRAIN_BYTES {
                    return RpcLineOutcome::Fatal(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "MCP oversized line exceeded drain limit",
                    ));
                }
                return RpcLineOutcome::OversizedDrained { hit_eof: false };
            }
            let len = avail.len();
            drained = drained.saturating_add(len);
            reader.consume(len);
            if drained > MAX_DRAIN_BYTES {
                return RpcLineOutcome::Fatal(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "MCP oversized line exceeded drain limit",
                ));
            }
        }
    }
    match String::from_utf8(buf) {
        Ok(s) => RpcLineOutcome::Line(s),
        Err(e) => RpcLineOutcome::Fatal(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid UTF-8 from MCP peer: {e}"),
        )),
    }
}

fn read_rpc_line<R: BufRead>(reader: &mut R, line: &mut String) -> std::io::Result<usize> {
    match read_rpc_frame(reader) {
        RpcLineOutcome::Eof => Ok(0),
        RpcLineOutcome::Line(s) => {
            let n = s.len();
            line.push_str(&s);
            Ok(n)
        }
        RpcLineOutcome::OversizedDrained { .. } => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "MCP message too large",
        )),
        RpcLineOutcome::Fatal(e) => Err(e),
    }
}

/// Thread-safe newline-delimited JSON-RPC 2.0 client over a child MCP server's stdio pipes.
pub struct StdioBackendClient {
    server_id: String,
    child: Mutex<Option<Child>>,
    stdin: Mutex<Option<ChildStdin>>,
    io_lock: Mutex<()>,
    rx: Mutex<Option<Receiver<RpcLineOutcome>>>,
    closed: Arc<AtomicBool>,
    request_timeout: Duration,
    next_id: AtomicU64,
}

impl StdioBackendClient {
    pub fn spawn(
        server_id: impl Into<String>,
        command: &[String],
        env: Option<&BTreeMap<String, String>>,
    ) -> Result<Self, McpBackendError> {
        Self::spawn_with_timeout(server_id, command, env, DEFAULT_REQUEST_TIMEOUT)
    }

    pub fn spawn_with_timeout(
        server_id: impl Into<String>,
        command: &[String],
        env: Option<&BTreeMap<String, String>>,
        request_timeout: Duration,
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

        let (tx, rx) = mpsc::sync_channel(64);
        let closed = Arc::new(AtomicBool::new(false));
        let reader_closed = Arc::clone(&closed);
        if let Err(e) = thread::Builder::new()
            .name("sorka-mcp-reader".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                while !reader_closed.load(Ordering::Acquire) {
                    let ev = read_rpc_frame(&mut reader);
                    let terminal = matches!(
                        ev,
                        RpcLineOutcome::Eof
                            | RpcLineOutcome::Fatal(_)
                            | RpcLineOutcome::OversizedDrained { hit_eof: true }
                    );
                    if reader_closed.load(Ordering::Acquire) || tx.send(ev).is_err() || terminal {
                        break;
                    }
                }
            })
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(McpBackendError::Transport(format!(
                "failed to start backend stdout reader thread: {e}"
            )));
        }

        Ok(Self {
            server_id: server_id.into(),
            child: Mutex::new(Some(child)),
            stdin: Mutex::new(Some(stdin)),
            io_lock: Mutex::new(()),
            rx: Mutex::new(Some(rx)),
            closed,
            request_timeout,
            next_id: AtomicU64::new(100_000),
        })
    }

    pub fn request(&self, method: &str, params: Value) -> Result<Value, McpBackendError> {
        let _io_guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::Acquire) {
            return Err(McpBackendError::Transport("backend stdin closed".into()));
        }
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

        {
            let mut stdin_guard = self.stdin.lock().unwrap_or_else(|e| e.into_inner());
            let stdin = stdin_guard
                .as_mut()
                .ok_or_else(|| McpBackendError::Transport("backend stdin closed".into()))?;
            stdin
                .write_all(line.as_bytes())
                .and_then(|_| stdin.flush())
                .map_err(|e| {
                    McpBackendError::Transport(format!("backend stdin write failed: {e}"))
                })?;
        }

        let deadline = Instant::now() + self.request_timeout;
        let mut skipped = 0usize;
        let result = {
            let mut rx_guard = self.rx.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if self.closed.load(Ordering::Acquire) {
                    rx_guard.take();
                    break Err(McpBackendError::Transport(
                        "backend MCP client closed".into(),
                    ));
                }
                let Some(rx) = rx_guard.as_ref() else {
                    break Err(McpBackendError::Transport(
                        "backend MCP client closed".into(),
                    ));
                };
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    drop(rx_guard);
                    self.close();
                    break Err(McpBackendError::Transport(format!(
                        "backend MCP server timed out after {}ms",
                        self.request_timeout.as_millis()
                    )));
                };
                match rx.recv_timeout(remaining) {
                    Ok(RpcLineOutcome::Line(resp_line)) => {
                        let trimmed = resp_line.trim_matches([' ', '\t', '\r', '\n']);
                        if trimmed.is_empty() {
                            skipped += 1;
                            if skipped > MAX_SKIPPED_BACKEND_FRAMES {
                                drop(rx_guard);
                                self.close();
                                break Err(McpBackendError::Transport(
                                    "backend MCP server exceeded non-response frame limit".into(),
                                ));
                            }
                            continue;
                        }
                        let resp = match parse_canonical_json(trimmed.as_bytes()) {
                            Ok(v) => v,
                            Err(_) => {
                                break Err(McpBackendError::Transport(
                                    "invalid JSON from backend MCP server".into(),
                                ));
                            }
                        };
                        if resp.get("id").and_then(|v| v.as_u64()) == Some(req_id) {
                            if resp["jsonrpc"] != "2.0"
                                || resp.get("result").is_some() == resp.get("error").is_some()
                            {
                                break Err(McpBackendError::Transport(
                                    "invalid backend JSON-RPC envelope".into(),
                                ));
                            }
                            if let Some(err) = resp.get("error") {
                                break Err(McpBackendError::UpstreamJsonRpc(err.clone()));
                            }
                            break Ok(resp.get("result").cloned().unwrap_or(Value::Null));
                        }
                        skipped += 1;
                        if skipped > MAX_SKIPPED_BACKEND_FRAMES {
                            drop(rx_guard);
                            self.close();
                            break Err(McpBackendError::Transport(
                                "backend MCP server exceeded non-response frame limit".into(),
                            ));
                        }
                    }
                    Ok(RpcLineOutcome::OversizedDrained { hit_eof }) => {
                        if hit_eof {
                            drop(rx_guard);
                            self.close();
                        }
                        break Err(McpBackendError::Transport(
                            "backend stdout read failed: MCP message too large".into(),
                        ));
                    }
                    Ok(RpcLineOutcome::Eof) | Err(RecvTimeoutError::Disconnected) => {
                        if self.closed.load(Ordering::Acquire) {
                            rx_guard.take();
                            break Err(McpBackendError::Transport(
                                "backend MCP client closed".into(),
                            ));
                        }
                        let code = self
                            .child
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .as_mut()
                            .and_then(|c| c.try_wait().ok().flatten())
                            .and_then(|s| s.code());
                        break Err(McpBackendError::Transport(format!(
                            "backend MCP server exited unexpectedly (code={code:?})"
                        )));
                    }
                    Ok(RpcLineOutcome::Fatal(err)) => {
                        drop(rx_guard);
                        self.close();
                        break Err(McpBackendError::Transport(format!(
                            "backend stdout read failed: {err}"
                        )));
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        drop(rx_guard);
                        self.close();
                        break Err(McpBackendError::Transport(format!(
                            "backend MCP server timed out after {}ms",
                            self.request_timeout.as_millis()
                        )));
                    }
                }
            }
        };
        if self.closed.load(Ordering::Acquire) {
            if let Ok(mut rx_guard) = self.rx.try_lock() {
                rx_guard.take();
            }
        }
        result
    }

    pub fn notify(&self, method: &str, params: Value) -> Result<(), McpBackendError> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut stdin_guard = self.stdin.lock().unwrap_or_else(|e| e.into_inner());
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        });
        let mut line = serde_json::to_string(&msg)
            .map_err(|e| McpBackendError::Transport(format!("serialize error: {e}")))?;
        line.push('\n');
        if let Some(stdin) = stdin_guard.as_mut() {
            let _ = stdin.write_all(line.as_bytes());
            let _ = stdin.flush();
        }
        Ok(())
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Ok(mut stdin_guard) = self.stdin.try_lock() {
            stdin_guard.take();
        }
        let child = self
            .child
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.stdin
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        // Drop `rx` if uncontended so a reader thread parked on `sync_channel::send`
        // unblocks immediately with `SendError` and exits cleanly.
        if let Ok(mut rx_guard) = self.rx.try_lock() {
            rx_guard.take();
        }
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
        let res = (|| -> std::io::Result<()> {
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
            Ok(())
        })();
        self.close();
        res
    }

    pub fn close(&self) {
        self.backend.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct SyntheticFrameReader {
        oversized_remaining: usize,
        emit_newline_after_oversized: bool,
        tail: &'static [u8],
        tail_pos: usize,
    }

    impl SyntheticFrameReader {
        const CHUNK: [u8; 64 * 1024] = [b'A'; 64 * 1024];
    }

    impl Read for SyntheticFrameReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let avail = self.fill_buf()?;
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for SyntheticFrameReader {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            if self.oversized_remaining > 0 {
                let n = self.oversized_remaining.min(Self::CHUNK.len());
                Ok(&Self::CHUNK[..n])
            } else if self.emit_newline_after_oversized {
                Ok(b"\n")
            } else {
                Ok(&self.tail[self.tail_pos..])
            }
        }

        fn consume(&mut self, amt: usize) {
            if self.oversized_remaining > 0 {
                self.oversized_remaining -= amt;
            } else if self.emit_newline_after_oversized && amt > 0 {
                self.emit_newline_after_oversized = false;
            } else {
                self.tail_pos += amt;
            }
        }
    }

    #[test]
    fn read_rpc_line_drains_oversized_frame_and_preserves_next_frame() {
        let next_frame = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n";
        let mut reader = SyntheticFrameReader {
            oversized_remaining: MAX_RPC_BYTES + 512 * 1024,
            emit_newline_after_oversized: true,
            tail: next_frame,
            tail_pos: 0,
        };
        let mut line = String::new();
        let err = read_rpc_line(&mut reader, &mut line).unwrap_err();
        assert!(err.to_string().contains("MCP message too large"), "got: {err}");
        assert!(line.is_empty());

        let n = read_rpc_line(&mut reader, &mut line).unwrap();
        assert_eq!(n, next_frame.len());
        assert_eq!(line.as_bytes(), next_frame);
    }

    #[test]
    fn read_rpc_line_fails_fatally_when_drain_cap_exceeded() {
        let mut reader = SyntheticFrameReader {
            oversized_remaining: MAX_RPC_BYTES + MAX_DRAIN_BYTES + 128,
            emit_newline_after_oversized: true,
            tail: b"",
            tail_pos: 0,
        };
        let mut line = String::new();
        let err = read_rpc_line(&mut reader, &mut line).unwrap_err();
        assert!(err.to_string().contains("drain limit"), "got: {err}");
    }

    #[test]
    fn read_rpc_line_reports_oversized_on_eof_mid_drain_and_invalid_utf8() {
        let mut eof_reader = SyntheticFrameReader {
            oversized_remaining: MAX_RPC_BYTES + 2048,
            emit_newline_after_oversized: false,
            tail: b"",
            tail_pos: 0,
        };
        let mut line = String::new();
        let err = read_rpc_line(&mut eof_reader, &mut line).unwrap_err();
        assert!(err.to_string().contains("MCP message too large"), "got: {err}");

        let mut bad_utf8 = Cursor::new(b"\xff\xfe\xfd\n".to_vec());
        let utf8_err = read_rpc_line(&mut bad_utf8, &mut line).unwrap_err();
        assert!(utf8_err.to_string().contains("UTF-8"), "got: {utf8_err}");
    }
}
