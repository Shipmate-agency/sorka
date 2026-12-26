"""Drop-in MCP Streamable HTTP / SSE Proxy enforcing VeilCap Invariants I1-I6 over HTTP MCP servers."""

from __future__ import annotations

import http.server
import json
import socketserver
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .canonical import CanonicalParseError, parse_canonical_json, validate_header_name_value
from .lattice import ScopePredicate
from .mcp_stdio import (
    _COMBINATOR_TOOL_SCHEMAS,
    _repack_mcp_text_content,
    _unpack_mcp_text_content,
)
from .membrane import MCPServerBinding, VeilCapBroker, VeilCapError, _NoRedirectHandler
from .reflection import seal_response_object

_MAX_RPC_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB


class _UpstreamMCPError(Exception):
    """Carries a raw upstream JSON-RPC error object so the proxy can quarantine it via Invariant I5."""

    def __init__(self, error_obj: Any) -> None:
        self.error_obj = error_obj
        super().__init__("upstream MCP error")


def _is_loopback_origin(origin_hdr: str) -> bool:
    """Return True iff `Origin` is strictly a loopback http(s) origin (fixes R3-12 browser CSRF)."""
    try:
        parsed = urllib.parse.urlsplit(origin_hdr.strip())
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def parse_sse_jsonrpc_messages(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Strictly parse `text/event-stream` SSE payload into canonical JSON-RPC 2.0 objects."""
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CanonicalParseError(f"invalid UTF-8 in SSE stream: {exc}") from exc

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        payload = "\n".join(data_lines).strip()
        data_lines.clear()
        if not payload or payload == "[DONE]":
            return
        obj = parse_canonical_json(payload)
        if not isinstance(obj, dict):
            raise CanonicalParseError("SSE JSON-RPC frame must be a JSON object")
        messages.append(obj)

    for line in normalized.split("\n"):
        if line == "":
            _flush()
            continue
        if line.startswith(":"):
            continue  # SSE comment
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    _flush()
    return messages


def format_sse_jsonrpc_message(obj: dict[str, Any]) -> bytes:
    """Format a JSON-RPC 2.0 response as an MCP Streamable HTTP SSE message event."""
    payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return f"event: message\ndata: {payload}\n\n".encode("utf-8")


class _HttpMCPBackendClient:
    """HTTP/HTTPS Streamable-HTTP & SSE JSON-RPC 2.0 client to an unmodified upstream MCP server."""

    def __init__(
        self,
        upstream_url: str,
        *,
        upstream_cafile: str | Path | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.upstream_url = upstream_url
        self.timeout = timeout
        self.extra_headers = dict(extra_headers or {})
        self._lock = threading.Lock()
        self._next_id = 200_000
        self.session_id: str | None = None

        ssl_ctx = ssl.create_default_context(cafile=str(upstream_cafile) if upstream_cafile else None)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.verify_mode = ssl.CERT_REQUIRED
        ssl_ctx.check_hostname = True
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ssl_ctx),
        )

    def _post_raw(self, msg: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        body = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Accept-Encoding": "identity",
        }
        headers.update(self.extra_headers)
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id

        req = urllib.request.Request(self.upstream_url, data=body, headers=headers, method="POST")
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = resp.status
                resp_headers = {k: v for k, v in resp.getheaders()}
                resp_body = resp.read(_MAX_RPC_BODY_BYTES + 1)
        except urllib.error.HTTPError as err:
            status = err.code
            resp_headers = {k: v for k, v in err.headers.items()}
            resp_body = err.read(_MAX_RPC_BODY_BYTES + 1)
        except urllib.error.URLError as err:
            if isinstance(err.reason, ssl.SSLError):
                raise VeilCapError("I4_UPSTREAM_TLS_ERROR", f"upstream MCP TLS verification failed: {err.reason}") from err
            raise RuntimeError(f"upstream HTTP MCP connection failed: {err}") from err
        if len(resp_body) > _MAX_RPC_BODY_BYTES:
            raise VeilCapError("I4_RESPONSE_TOO_LARGE", "upstream HTTP MCP response exceeded TCB size cap")

        for hk, hv in resp_headers.items():
            if hk.lower() == "mcp-session-id":
                validate_header_name_value(hk, hv)
                self.session_id = hv.strip()
                break
        return status, resp_headers, resp_body

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        with self._lock:
            req_id = self._next_id
            self._next_id += 1
            msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
            status, resp_headers, resp_body = self._post_raw(msg)
            if status >= 400:
                raise RuntimeError(f"upstream HTTP MCP returned HTTP {status}: {resp_body[:300]!r}")

            ct_raw = next((v for k, v in resp_headers.items() if k.lower() == "content-type"), "application/json")
            media_type = ct_raw.split(";", 1)[0].strip().lower()
            if media_type == "text/event-stream":
                frames = parse_sse_jsonrpc_messages(resp_body)
                matched = next((f for f in frames if f.get("id") == req_id), None)
                if matched is None:
                    raise RuntimeError(f"upstream SSE stream omitted JSON-RPC response for id={req_id}")
                resp = matched
            elif media_type == "application/json" or media_type.endswith("+json"):
                resp = parse_canonical_json(resp_body)
                if not isinstance(resp, dict):
                    raise CanonicalParseError("upstream MCP JSON-RPC response must be an object")
            else:
                raise CanonicalParseError(f"unsupported upstream MCP Content-Type: {ct_raw!r}")

            if "error" in resp:
                raise _UpstreamMCPError(resp["error"])
            return resp.get("result")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        with self._lock:
            msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
            self._post_raw(msg)


class VeilCapHTTPMCPProxy:
    """Drop-in MCP Streamable HTTP / SSE Proxy backed by VeilCapBroker (Invariants I1-I6)."""

    def __init__(
        self,
        broker: VeilCapBroker,
        upstream_url: str,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        endpoint_path: str = "/mcp",
        server_id: str = "http_mcp_backend",
        upstream_cafile: str | Path | None = None,
        extra_headers: dict[str, str] | None = None,
        advertise_combinators: bool = True,
    ) -> None:
        self.broker = broker
        self.upstream_url = upstream_url
        self.host = host
        self.endpoint_path = endpoint_path
        self.server_id = server_id
        self.advertise_combinators = advertise_combinators

        self._backend = _HttpMCPBackendClient(
            upstream_url,
            upstream_cafile=upstream_cafile,
            extra_headers=extra_headers,
        )
        self._dispatch_lock = threading.Lock()
        self._attached = False
        self._initialized = False
        self._last_unpacked_text_json = False

        proxy_ref = self

        def _handler_factory(*args: Any, **kwargs: Any) -> _HTTPMCPHandler:
            return _HTTPMCPHandler(*args, mcp_proxy=proxy_ref, **kwargs)

        self._server = _ThreadingHTTPServer((host, port), _handler_factory)
        self.port = self._server.server_address[1]
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}{self.endpoint_path}"

    @property
    def session_id(self) -> str | None:
        return self._backend.session_id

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

    def handle_jsonrpc(self, raw_body: str | bytes) -> tuple[dict[str, Any] | None, int]:
        """Process one incoming MCP JSON-RPC 2.0 payload and return `(response_obj_or_None, http_status)`."""
        try:
            msg = parse_canonical_json(raw_body)
        except CanonicalParseError as exc:
            return (
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32700,
                        "message": f"[I4_CANONICAL_PARSE] {exc}",
                        "data": {"veilcap_code": "I4_CANONICAL_PARSE"},
                    },
                },
                400,
            )

        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": msg.get("id") if isinstance(msg, dict) else None,
                    "error": {
                        "code": -32600,
                        "message": "[I4_INVALID_ENVELOPE] invalid JSON-RPC 2.0 envelope",
                        "data": {"veilcap_code": "I4_INVALID_ENVELOPE"},
                    },
                },
                400,
            )

        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params", {})

        with self._dispatch_lock:
            if req_id is None:
                if method == "notifications/initialized":
                    notif_params = params if isinstance(params, dict) else {}
                    if not self.broker.store.find_handles_in_text(json.dumps(params, ensure_ascii=False)):
                        self._backend.notify(method, notif_params)
                return None, 202

            if method == "initialize":
                # Fixes R3-12: permit initialize at most once per session (blocks repeatable unmediated exfil!)
                if self._initialized:
                    return (
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32001,
                                "message": "[I6_REPEATED_INITIALIZE] MCP session already initialized",
                                "data": {"veilcap_code": "I6_REPEATED_INITIALIZE"},
                            },
                        },
                        403,
                    )
                init_params = params if isinstance(params, dict) else {}
                if self.broker.store.find_handles_in_text(json.dumps(params, ensure_ascii=False)):
                    return (
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32001,
                                "message": "[I3_HANDLE_IN_HANDSHAKE] sealed handles forbidden in initialize params",
                                "data": {"veilcap_code": "I3_HANDLE_IN_HANDSHAKE"},
                            },
                        },
                        403,
                    )
                try:
                    res = self._backend.request("initialize", init_params)
                    self._initialized = True
                except VeilCapError as exc:
                    return (
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32001,
                                "message": str(exc),
                                "data": {"veilcap_code": exc.code},
                            },
                        },
                        403,
                    )
                except _UpstreamMCPError as exc:
                    sealed_err = seal_response_object(
                        exc.error_obj if isinstance(exc.error_obj, (dict, list)) else {"message": str(exc.error_obj)},
                        store=self.broker.store,
                        policy=self.broker.policy,
                        sink=None,
                        used_cells=[],
                        origin_scope=ScopePredicate.bottom(),
                    )
                    return {"jsonrpc": "2.0", "id": req_id, "error": sealed_err}, 200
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
                return {"jsonrpc": "2.0", "id": req_id, "result": sealed_res}, 200

            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}, 200

            try:
                self._ensure_attached()
                self._last_unpacked_text_json = False
                raw_text = raw_body.decode("utf-8") if isinstance(raw_body, bytes) else raw_body
                resp = self.broker.handle_mcp_jsonrpc(raw_text)
                if method == "tools/list" and self.advertise_combinators:
                    tools = list(resp["result"]["tools"]) + list(_COMBINATOR_TOOL_SCHEMAS)
                    resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}
                elif method == "tools/call":
                    resp = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": _repack_mcp_text_content(resp["result"], self._last_unpacked_text_json),
                    }
                return resp, 200
            except _UpstreamMCPError as exc:
                # Fixes R3-12: quarantine any reflected secrets/data inside upstream JSON-RPC error payloads!
                err_payload = exc.error_obj if isinstance(exc.error_obj, dict) else {"code": -32000, "message": str(exc.error_obj)}
                sealed_err = seal_response_object(
                    err_payload,
                    store=self.broker.store,
                    policy=self.broker.policy,
                    sink=None,
                    used_cells=[],
                    origin_scope=ScopePredicate.bottom(),
                )
                return {"jsonrpc": "2.0", "id": req_id, "error": sealed_err}, 200
            except VeilCapError as exc:
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32001,
                            "message": str(exc),
                            "data": {"veilcap_code": exc.code},
                        },
                    },
                    403,
                )

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def serve_forever(self) -> None:
        try:
            self._server.serve_forever(poll_interval=0.1)
        except KeyboardInterrupt:
            pass
        finally:
            self._server.server_close()

    def stop(self) -> None:
        if self._thread is not None:
            self._server.shutdown()
            self._thread.join(timeout=2.0)
            self._thread = None
        self._server.server_close()


class _HTTPMCPHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def __init__(self, *args: Any, mcp_proxy: VeilCapHTTPMCPProxy, **kwargs: Any) -> None:
        self._mcp = mcp_proxy
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json_err(self, status: int, code: str, message: str) -> None:
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32001, "message": f"[{code}] {message}", "data": {"veilcap_code": code}},
            }
        ).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def do_POST(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] != self._mcp.endpoint_path:
            self._send_json_err(404, "I4_INVALID_ENDPOINT", f"unknown MCP endpoint: {self.path!r}")
            return

        # Fixes R3-12: Reject cross-origin browser CSRF & preflight-free non-JSON Content-Type
        origin_headers = self.headers.get_all("Origin") or []
        if len(origin_headers) > 1 or (origin_headers and not _is_loopback_origin(origin_headers[0])):
            self._send_json_err(403, "I3_CROSS_ORIGIN_FORBIDDEN", f"cross-origin Origin rejected: {origin_headers!r}")
            return
        ct_raw = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ct_raw and ct_raw != "application/json" and not ct_raw.endswith("+json"):
            self._send_json_err(415, "I4_UNSUPPORTED_MEDIA_TYPE", f"Content-Type must be application/json, got {ct_raw!r}")
            return

        if self.headers.get_all("Transfer-Encoding"):
            self._send_json_err(403, "I4_CHUNKED_FORBIDDEN", "Transfer-Encoding rejected on MCP HTTP endpoint")
            return
        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) > 1:
            self._send_json_err(403, "I4_DUPLICATE_HEADER", "duplicate Content-Length header rejected")
            return
        sess_headers = self.headers.get_all("Mcp-Session-Id") or []
        if len(sess_headers) > 1:
            self._send_json_err(403, "I4_DUPLICATE_SESSION", "duplicate Mcp-Session-Id header rejected")
            return
        if sess_headers:
            try:
                validate_header_name_value("Mcp-Session-Id", sess_headers[0])
            except CanonicalParseError as exc:
                self._send_json_err(403, "I4_CANONICAL_PARSE", str(exc))
                return
            # Reject session mismatch if backend already pinned a session id
            if self._mcp.session_id and sess_headers[0].strip() != self._mcp.session_id:
                self._send_json_err(403, "I3_SESSION_MISMATCH", "Mcp-Session-Id does not match bound upstream session")
                return

        try:
            length = int(cl_headers[0]) if cl_headers else 0
            if length < 0 or length > _MAX_RPC_BODY_BYTES:
                raise ValueError("invalid Content-Length")
        except ValueError:
            self._send_json_err(400, "I4_CANONICAL_PARSE", "invalid Content-Length header")
            return

        raw_body = self.rfile.read(length) if length > 0 else b""
        resp_obj, status = self._mcp.handle_jsonrpc(raw_body)

        if resp_obj is None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            if self._mcp.session_id:
                self.send_header("Mcp-Session-Id", self._mcp.session_id)
            self.end_headers()
            return

        accept = (self.headers.get("Accept") or "").lower()
        wants_sse = ("text/event-stream" in accept) and ("application/json" not in accept)
        if wants_sse and status == 200:
            payload = format_sse_jsonrpc_message(resp_obj)
            content_type = "text/event-stream"
        else:
            payload = json.dumps(resp_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            content_type = "application/json"

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        if self._mcp.session_id:
            self.send_header("Mcp-Session-Id", self._mcp.session_id)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        self._send_json_err(405, "I4_UNSUPPORTED_METHOD", "GET SSE stream initiation disabled; use POST JSON-RPC")

    def do_DELETE(self) -> None:  # noqa: N802
        self._send_json_err(405, "I4_UNSUPPORTED_METHOD", "DELETE disabled on VeilCap MCP HTTP proxy")
