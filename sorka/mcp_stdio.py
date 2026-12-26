"""Drop-in STDIO MCP JSON-RPC 2.0 Proxy wrapping any unmodified local MCP server."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import threading
from typing import Any, TextIO

from .canonical import CanonicalParseError, parse_canonical_json
from .lattice import ScopePredicate
from .membrane import MCPServerBinding, VeilCapBroker, VeilCapError
from .reflection import seal_response_object

MAX_MCP_FRAME_BYTES = 8 * 1024 * 1024  # 8 MiB (matches Rust src/mcp.rs MAX_RPC_BYTES)
MAX_SKIPPED_FRAMES = 1024  # matches Rust src/mcp.rs MAX_SKIPPED_BACKEND_FRAMES


class _StdioUpstreamMCPError(Exception):
    """Carries raw upstream STDIO JSON-RPC error payload for Invariant I5 quarantine."""

    def __init__(self, error_obj: Any) -> None:
        self.error_obj = error_obj
        super().__init__("backend MCP error")

_COMBINATOR_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "veil_concat",
        "description": "Concatenate sealed VeilCap handles and literal strings inside the Broker TCB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "parts": {"type": "array", "items": {"type": "string"}},
                "separator": {"type": "string"},
            },
            "required": ["parts"],
        },
    },
    {
        "name": "veil_template",
        "description": "Render a template with sealed VeilCap handle bindings inside the Broker TCB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "template": {"type": "string"},
                "bindings": {"type": "object"},
            },
            "required": ["template", "bindings"],
        },
    },
    {
        "name": "veil_project",
        "description": "Project a nested key path from a Broker-sealed structural JSON Data cell.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "handle": {"type": "string"},
                "path": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["handle", "path"],
        },
    },
    {
        "name": "veil_predicate",
        "description": "Evaluate a bounded 1-bit predicate (is_non_empty/equals/startswith/contains/endswith) on a sealed Data handle.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "handle": {"type": "string"},
                "op": {"type": "string"},
                "arg": {"type": "string"},
            },
            "required": ["handle", "op"],
        },
    },
    {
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
                "oracle_budget_bits": {"type": "integer"},
            },
            "required": ["handle", "to_agent"],
        },
    },
    {
        "name": "veil_revoke",
        "description": "Revoke a handle and cascade-revoke all transitive child handles in the delegation DAG.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "handle": {"type": "string"},
            },
            "required": ["handle"],
        },
    },
]


def _read_bounded_mcp_line(stream: Any, max_bytes: int | None = None) -> bytes:
    """Read one newline-delimited MCP frame capped strictly at `max_bytes` UTF-8 bytes."""
    cap = MAX_MCP_FRAME_BYTES if max_bytes is None else max_bytes
    if isinstance(stream, io.TextIOBase) or hasattr(stream, "encoding"):
        raw_text = stream.readline(cap + 1)
        if not raw_text:
            return b""
        raw_bytes = raw_text.encode("utf-8", errors="surrogateescape")
    else:
        raw_bytes = bytes(stream.readline(cap + 1))
        if not raw_bytes:
            return b""
    if len(raw_bytes) > cap:
        raise VeilCapError("I4_RESPONSE_TOO_LARGE", f"MCP frame exceeded {cap} bytes")
    return raw_bytes


def _write_mcp_line(stream: Any, line: str) -> None:
    if isinstance(stream, io.TextIOBase) or hasattr(stream, "encoding"):
        stream.write(line)
    else:
        stream.write(line.encode("utf-8"))
    stream.flush()


class _StdioBackendClient:
    """Thread-safe newline-delimited JSON-RPC 2.0 client over a child MCP server's stdio pipes."""

    def __init__(self, command: list[str], *, env: dict[str, str] | None = None) -> None:
        self._proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            env=env,
        )
        self._lock = threading.Lock()
        self._next_id = 100_000

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        with self._lock:
            req_id = self._next_id
            self._next_id += 1
            msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
            assert self._proc.stdin is not None and self._proc.stdout is not None
            _write_mcp_line(self._proc.stdin, json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n")

            skipped = 0
            while True:
                raw_line = _read_bounded_mcp_line(self._proc.stdout)
                if not raw_line:
                    rc = self._proc.poll()
                    raise RuntimeError(f"backend MCP server exited unexpectedly (code={rc})")
                trimmed = raw_line.strip(b" \t\r\n")
                if not trimmed:
                    skipped += 1
                    if skipped > MAX_SKIPPED_FRAMES:
                        raise RuntimeError("backend MCP server exceeded non-response frame limit")
                    continue
                resp = parse_canonical_json(trimmed)
                if not isinstance(resp, dict):
                    raise CanonicalParseError("backend MCP JSON-RPC response must be a JSON object")
                resp_id = resp.get("id")
                if not isinstance(resp_id, bool) and isinstance(resp_id, int) and resp_id == req_id:
                    if resp.get("jsonrpc") != "2.0" or ("result" in resp) == ("error" in resp):
                        raise CanonicalParseError("invalid backend JSON-RPC envelope")
                    if "error" in resp:
                        raise _StdioUpstreamMCPError(resp["error"])
                    return resp.get("result")
                skipped += 1
                if skipped > MAX_SKIPPED_FRAMES:
                    raise RuntimeError("backend MCP server exceeded non-response frame limit")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        with self._lock:
            msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
            assert self._proc.stdin is not None
            _write_mcp_line(self._proc.stdin, json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n")

    def close(self) -> None:
        try:
            if self._proc.stdin:
                self._proc.stdin.close()
        except Exception:
            pass
        try:
            if self._proc.stdout:
                self._proc.stdout.close()
        except Exception:
            pass
        try:
            self._proc.terminate()
            self._proc.wait(timeout=2.0)
        except Exception:
            try:
                self._proc.kill()
                self._proc.wait(timeout=2.0)
            except Exception:
                pass


def _try_parse_json_str(val: Any) -> tuple[Any, bool]:
    if not isinstance(val, str):
        return val, False
    txt = val.lstrip("\ufeff").lstrip()
    if txt.startswith(("{", "[")):
        try:
            return parse_canonical_json(txt), True
        except CanonicalParseError:
            pass
    return val, False


def _unpack_mcp_text_content(result: Any) -> tuple[Any, dict[str, Any]]:
    """Unpack JSON-encoded strings inside MCP CallToolResult `content[*].text` and `structuredContent.*`."""
    meta: dict[str, Any] = {"content_indices": [], "structured_keys": []}
    if not isinstance(result, dict):
        return result, meta

    cloned = dict(result)
    content = result.get("content")
    if isinstance(content, list):
        new_content = list(content)
        for idx, item in enumerate(content):
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                parsed, ok = _try_parse_json_str(item["text"])
                if ok:
                    new_item = dict(item)
                    new_item["text"] = parsed
                    new_content[idx] = new_item
                    meta["content_indices"].append(idx)
        if meta["content_indices"]:
            cloned["content"] = new_content

    sc = result.get("structuredContent")
    if isinstance(sc, dict):
        new_sc = dict(sc)
        for k, v in sc.items():
            parsed, ok = _try_parse_json_str(v)
            if ok:
                new_sc[k] = parsed
                meta["structured_keys"].append(k)
        if meta["structured_keys"]:
            cloned["structuredContent"] = new_sc

    return cloned, meta


def _repack_mcp_text_content(sealed: Any, unpack_meta: dict[str, Any] | bool) -> Any:
    """Re-serialize unpacked JSON strings inside MCP CallToolResult `content[*].text` and `structuredContent.*`."""
    if not unpack_meta or not isinstance(sealed, dict):
        return sealed
    if isinstance(unpack_meta, bool):
        unpack_meta = {"content_indices": [0], "structured_keys": []}

    content_indices = unpack_meta.get("content_indices") or []
    structured_keys = unpack_meta.get("structured_keys") or []
    if not content_indices and not structured_keys:
        return sealed

    cloned = dict(sealed)
    if content_indices and isinstance(sealed.get("content"), list):
        new_content = list(sealed["content"])
        for idx in content_indices:
            if 0 <= idx < len(new_content) and isinstance(new_content[idx], dict):
                txt_val = new_content[idx].get("text")
                if not isinstance(txt_val, str):
                    new_item = dict(new_content[idx])
                    new_item["text"] = json.dumps(txt_val, ensure_ascii=False)
                    new_content[idx] = new_item
        cloned["content"] = new_content

    if structured_keys and isinstance(sealed.get("structuredContent"), dict):
        new_sc = dict(sealed["structuredContent"])
        for k in structured_keys:
            if k in new_sc and not isinstance(new_sc[k], str):
                new_sc[k] = json.dumps(new_sc[k], ensure_ascii=False)
        cloned["structuredContent"] = new_sc

    return cloned


class VeilCapStdioMCPProxy:
    """Drop-in STDIO JSON-RPC 2.0 proxy enforcing VeilCap Invariants I1-I6 over an unmodified MCP server."""

    def __init__(
        self,
        broker: VeilCapBroker,
        backend_command: list[str],
        *,
        server_id: str = "stdio_backend",
        backend_env: dict[str, str] | None = None,
        advertise_combinators: bool = True,
    ) -> None:
        self.broker = broker
        self.server_id = server_id
        self.advertise_combinators = advertise_combinators
        self._backend = _StdioBackendClient(backend_command, env=backend_env)
        self._attached = False
        self._initialized = False
        self._last_unpacked_text_json = False

    def _ensure_attached(self) -> None:
        if self._attached:
            return

        def _list_tools() -> list[dict[str, Any]]:
            res = self._backend.request("tools/list", {})
            tools = res.get("tools", []) if isinstance(res, dict) else []
            return list(tools)

        def _call_tool(name: str, arguments: dict[str, Any]) -> Any:
            raw_res = self._backend.request("tools/call", {"name": name, "arguments": arguments})
            unpacked, did_unpack = _unpack_mcp_text_content(raw_res)
            self._last_unpacked_text_json = did_unpack
            return unpacked

        self.broker.attach_mcp_server(MCPServerBinding(self.server_id, _list_tools, _call_tool))
        self._attached = True

    def handle_line(self, raw_line: str) -> dict[str, Any] | None:
        """Process one incoming newline-delimited JSON-RPC 2.0 message from the MCP client."""
        try:
            msg = parse_canonical_json(raw_line)
        except CanonicalParseError as exc:
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32700,
                    "message": f"[I4_CANONICAL_PARSE] {exc}",
                    "data": {"veilcap_code": "I4_CANONICAL_PARSE"},
                },
            }

        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {
                    "code": -32600,
                    "message": "[I4_INVALID_ENVELOPE] invalid JSON-RPC 2.0 envelope",
                    "data": {"veilcap_code": "I4_INVALID_ENVELOPE"},
                },
            }

        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params", {})

        # Notifications (no id) such as notifications/initialized
        if req_id is None:
            if method == "notifications/initialized":
                notif_params = params if isinstance(params, dict) else {}
                if not self.broker.store.find_handles_in_text(json.dumps(params, ensure_ascii=False)):
                    self._backend.notify(method, notif_params)
            return None

        # Handshake / ping passthrough (one-shot initialize, fixes R3-12)
        if method == "initialize":
            if self._initialized:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": "[I6_REPEATED_INITIALIZE] MCP session already initialized",
                        "data": {"veilcap_code": "I6_REPEATED_INITIALIZE"},
                    },
                }
            init_params = params if isinstance(params, dict) else {}
            if self.broker.store.find_handles_in_text(json.dumps(params, ensure_ascii=False)):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": "[I3_HANDLE_IN_HANDSHAKE] sealed handles forbidden in initialize params",
                        "data": {"veilcap_code": "I3_HANDLE_IN_HANDSHAKE"},
                    },
                }
            try:
                res = self._backend.request("initialize", init_params)
                self._initialized = True
            except _StdioUpstreamMCPError as exc:
                err_payload = exc.error_obj if isinstance(exc.error_obj, dict) else {"code": -32000, "message": str(exc.error_obj)}
                sealed_err = seal_response_object(
                    err_payload,
                    store=self.broker.store,
                    policy=self.broker.policy,
                    sink=None,
                    used_cells=[],
                    origin_scope=ScopePredicate.bottom(),
                )
                return {"jsonrpc": "2.0", "id": req_id, "error": sealed_err}
            except VeilCapError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": str(exc),
                        "data": {"veilcap_code": exc.code},
                    },
                }
            except (CanonicalParseError, RuntimeError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": f"[I6_BACKEND_ERROR] {exc}",
                        "data": {"veilcap_code": "I6_BACKEND_ERROR"},
                    },
                }
            sealed_res = (
                seal_response_object(
                    res,
                    store=self.broker.store,
                    policy=self.broker.policy,
                    sink=None,
                    used_cells=[],
                    origin_scope=ScopePredicate.bottom(),
                )
                if isinstance(res, (dict, list))
                else res
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": sealed_res}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        try:
            self._ensure_attached()
            self._last_unpacked_text_json = False
            resp = self.broker.handle_mcp_jsonrpc(raw_line)
            if method == "tools/list" and self.advertise_combinators:
                tools = list(resp["result"]["tools"]) + list(_COMBINATOR_TOOL_SCHEMAS)
                resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}
            elif method == "tools/call":
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _repack_mcp_text_content(resp["result"], self._last_unpacked_text_json),
                }
            return resp
        except _StdioUpstreamMCPError as exc:
            err_payload = exc.error_obj if isinstance(exc.error_obj, dict) else {"code": -32000, "message": str(exc.error_obj)}
            sealed_err = seal_response_object(
                err_payload,
                store=self.broker.store,
                policy=self.broker.policy,
                sink=None,
                used_cells=[],
                origin_scope=ScopePredicate.bottom(),
            )
            return {"jsonrpc": "2.0", "id": req_id, "error": sealed_err}
        except VeilCapError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32001,
                    "message": str(exc),
                    "data": {"veilcap_code": exc.code},
                },
            }
        except (CanonicalParseError, RuntimeError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32001,
                    "message": f"[I6_BACKEND_ERROR] {exc}",
                    "data": {"veilcap_code": "I6_BACKEND_ERROR"},
                },
            }

    def serve(self, in_stream: TextIO = sys.stdin, out_stream: TextIO = sys.stdout) -> None:
        """Run the STDIO proxy loop until client EOF."""
        try:
            while True:
                raw = _read_bounded_mcp_line(in_stream)
                if not raw:
                    break
                stripped = raw.strip(b" \t\r\n")
                if not stripped:
                    continue
                try:
                    text_line = stripped.decode("utf-8", errors="strict")
                except UnicodeDecodeError as exc:
                    resp: dict[str, Any] | None = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32700,
                            "message": f"[I4_CANONICAL_PARSE] invalid UTF-8 in JSON payload: {exc}",
                            "data": {"veilcap_code": "I4_CANONICAL_PARSE"},
                        },
                    }
                else:
                    resp = self.handle_line(text_line)
                if resp is not None:
                    out_stream.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
                    out_stream.flush()
        finally:
            self.close()

    def close(self) -> None:
        self._backend.close()
