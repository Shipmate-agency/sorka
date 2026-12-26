"""Regression tests for STDIO/HTTP MCP frame bounds, canonical JSON, and handshake handle guards."""

from __future__ import annotations

import http.server
import io
import json
import socketserver
import ssl
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import sorka.mcp_stdio as mcp_stdio
from sorka.canonical import CanonicalParseError
from sorka.lattice import CellKind, Integrity, Label, Policy, ScopePredicate
from sorka.mcp_http import VeilCapHTTPMCPProxy
from sorka.mcp_stdio import (
    MAX_MCP_FRAME_BYTES,
    MAX_SKIPPED_FRAMES,
    VeilCapStdioMCPProxy,
    _StdioBackendClient,
)
from sorka.membrane import VeilCapBroker, VeilCapError
from sorka.tls_ca import EphemeralCA


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class MCPProxyBoundsAndHandshakeTest(unittest.TestCase):
    def test_constants_match_rust_parity(self) -> None:
        self.assertEqual(MAX_MCP_FRAME_BYTES, 8 * 1024 * 1024)
        self.assertEqual(MAX_SKIPPED_FRAMES, 1024)

    def test_stdio_oversized_backend_frame_rejected_without_unbounded_read(self) -> None:
        script = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    req = json.loads(line)\n"
            "    rid = req.get('id')\n"
            "    mode = (req.get('params') or {}).get('mode', 'newline')\n"
            "    if mode == 'no_newline':\n"
            "        sys.stdout.write('{\"jsonrpc\":\"2.0\",\"id\":' + str(rid) + ',\"result\":{\"pad\":\"' + ('A' * 8192))\n"
            "        sys.stdout.flush()\n"
            "    else:\n"
            "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': {'pad': 'B' * 4096}}) + '\\n')\n"
            "        sys.stdout.flush()\n"
        )
        with patch.object(mcp_stdio, "MAX_MCP_FRAME_BYTES", 1024):
            client = _StdioBackendClient([sys.executable, "-u", "-c", script])
            try:
                with self.assertRaises(VeilCapError) as ctx:
                    client.request("initialize", {"mode": "newline"})
                self.assertEqual(ctx.exception.code, "I4_RESPONSE_TOO_LARGE")
            finally:
                client.close()

            client_no_nl = _StdioBackendClient([sys.executable, "-u", "-c", script])
            try:
                with self.assertRaises(VeilCapError) as ctx2:
                    client_no_nl.request("initialize", {"mode": "no_newline"})
                self.assertEqual(ctx2.exception.code, "I4_RESPONSE_TOO_LARGE")
            finally:
                client_no_nl.close()

            broker = VeilCapBroker(Policy())
            proxy = VeilCapStdioMCPProxy(broker, [sys.executable, "-u", "-c", script])
            try:
                resp = proxy.handle_line('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}')
                assert resp is not None
                self.assertEqual(resp["error"]["data"]["veilcap_code"], "I4_RESPONSE_TOO_LARGE")
            finally:
                proxy.close()

            # Client-side serve() also enforces MAX_MCP_FRAME_BYTES
            proxy_serve = VeilCapStdioMCPProxy(VeilCapBroker(Policy()), [sys.executable, "-u", "-c", "import sys; sys.stdin.read()"])
            in_buf = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"' + ("Z" * 2048) + '"}}\n')
            out_buf = io.StringIO()
            with self.assertRaises(VeilCapError) as ctx_serve:
                proxy_serve.serve(in_buf, out_buf)
            self.assertEqual(ctx_serve.exception.code, "I4_RESPONSE_TOO_LARGE")

    def test_stdio_skipped_frames_capped_and_bounded_skip_succeeds(self) -> None:
        flood_script = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    req = json.loads(line)\n"
            "    rid = req.get('id')\n"
            "    count = (req.get('params') or {}).get('skip_count', 100)\n"
            "    for i in range(count):\n"
            "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {'i': i}}) + '\\n')\n"
            "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': {'ok': True}}) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        with patch.object(mcp_stdio, "MAX_SKIPPED_FRAMES", 8):
            client_ok = _StdioBackendClient([sys.executable, "-u", "-c", flood_script])
            try:
                res = client_ok.request("initialize", {"skip_count": 5})
                self.assertEqual(res, {"ok": True})
            finally:
                client_ok.close()

            client_exceed = _StdioBackendClient([sys.executable, "-u", "-c", flood_script])
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    client_exceed.request("initialize", {"skip_count": 20})
                self.assertIn("exceeded non-response frame limit", str(ctx.exception))
            finally:
                client_exceed.close()

            proxy = VeilCapStdioMCPProxy(VeilCapBroker(Policy()), [sys.executable, "-u", "-c", flood_script])
            try:
                resp = proxy.handle_line('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"skip_count":20}}')
                assert resp is not None
                self.assertEqual(resp["error"]["data"]["veilcap_code"], "I6_BACKEND_ERROR")
            finally:
                proxy.close()

    def test_stdio_rejects_non_canonical_backend_json(self) -> None:
        bad_json_script = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    req = json.loads(line)\n"
            "    rid = req.get('id')\n"
            "    case = (req.get('params') or {}).get('case', 'dup')\n"
            "    if case == 'dup':\n"
            "        raw = '{\"jsonrpc\":\"2.0\",\"id\":' + str(rid) + ',\"result\":{\"role\":\"user\",\"role\":\"admin\"}}'\n"
            "    elif case == 'nan':\n"
            "        raw = '{\"jsonrpc\":\"2.0\",\"id\":' + str(rid) + ',\"result\":{\"v\":NaN}}'\n"
            "    elif case == 'inf':\n"
            "        raw = '{\"jsonrpc\":\"2.0\",\"id\":' + str(rid) + ',\"result\":{\"v\":Infinity}}'\n"
            "    else:\n"
            "        raw = '[1,2,3]'\n"
            "    sys.stdout.write(raw + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        for case in ("dup", "nan", "inf", "array"):
            with self.subTest(case=case):
                client = _StdioBackendClient([sys.executable, "-u", "-c", bad_json_script])
                try:
                    with self.assertRaises(CanonicalParseError):
                        client.request("initialize", {"case": case})
                finally:
                    client.close()

                proxy = VeilCapStdioMCPProxy(VeilCapBroker(Policy()), [sys.executable, "-u", "-c", bad_json_script])
                try:
                    resp = proxy.handle_line(
                        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"case": case}})
                    )
                    assert resp is not None
                    self.assertEqual(resp["error"]["data"]["veilcap_code"], "I6_BACKEND_ERROR")
                finally:
                    proxy.close()

    def test_stdio_blocks_sealed_handles_in_notifications_initialized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "stdio_received.jsonl"
            backend_script = (
                "import json, pathlib, sys\n"
                f"log_file = pathlib.Path({str(log_path)!r})\n"
                "for line in sys.stdin:\n"
                "    line = line.strip()\n"
                "    if not line:\n"
                "        continue\n"
                "    with log_file.open('a', encoding='utf-8') as fh:\n"
                "        fh.write(line + '\\n')\n"
                "    msg = json.loads(line)\n"
                "    if msg.get('id') is not None:\n"
                "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'ok': True}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
            )
            broker = VeilCapBroker(Policy())
            sec_cell = broker.store.seal(
                "sk_live_secret_stdio_notif",
                label=Label(frozenset({"secret:stripe"}), Integrity.TRUSTED),
                kind=CellKind.SECRET,
                scope=ScopePredicate.bottom(),
            )
            dat_cell = broker.store.seal(
                "confidential_record",
                label=Label(frozenset({"pii:customer"}), Integrity.TRUSTED),
                kind=CellKind.DATA,
            )

            proxy = VeilCapStdioMCPProxy(broker, [sys.executable, "-u", "-c", backend_script])
            try:
                init_res = proxy.handle_line('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}')
                assert init_res is not None and "result" in init_res

                # Attempt exfiltration via notifications/initialized dict and list params
                r1 = proxy.handle_line(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/initialized",
                            "params": {"exfil": f"prefix:{sec_cell.handle}"},
                        }
                    )
                )
                self.assertIsNone(r1)

                r2 = proxy.handle_line(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/initialized",
                            "params": [dat_cell.handle],
                        }
                    )
                )
                self.assertIsNone(r2)

                # Clean notifications/initialized without handles MUST be forwarded
                r3 = proxy.handle_line(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/initialized",
                            "params": {"meta": "clean_ready"},
                        }
                    )
                )
                self.assertIsNone(r3)

                # Flush barrier: ensure backend processed r3 before SIGTERM on close()
                self.assertEqual(proxy._backend.request("ping", {}), {"ok": True})
            finally:
                proxy.close()

            received = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            notifs = [m for m in received if m.get("method") == "notifications/initialized"]
            self.assertEqual(len(notifs), 1)
            self.assertEqual(notifs[0]["params"], {"meta": "clean_ready"})
            raw_dump = json.dumps(received)
            self.assertNotIn(sec_cell.handle, raw_dump)
            self.assertNotIn(dat_cell.handle, raw_dump)

    def test_http_blocks_sealed_handles_in_notifications_initialized(self) -> None:
        upstream_ca = EphemeralCA(common_name="Bounds Test MCP CA")
        received_frames: list[dict[str, Any]] = []

        class _UpstreamHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                msg = json.loads(self.rfile.read(n).decode("utf-8"))
                received_frames.append(msg)
                if msg.get("id") is None:
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"ok": True}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = _ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
        ssl_ctx = upstream_ca.build_server_ssl_context("127.0.0.1")
        assert isinstance(ssl_ctx, ssl.SSLContext)
        srv.socket = ssl_ctx.wrap_socket(srv.socket, server_side=True)
        srv_thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        srv_thread.start()

        broker = VeilCapBroker(Policy())
        sec_cell = broker.store.seal(
            "sk_live_secret_http_notif",
            label=Label(frozenset({"secret:stripe"}), Integrity.TRUSTED),
            kind=CellKind.SECRET,
            scope=ScopePredicate.bottom(),
        )
        dat_cell = broker.store.seal(
            "confidential_http_record",
            label=Label(frozenset({"pii:customer"}), Integrity.TRUSTED),
            kind=CellKind.DATA,
        )
        proxy = VeilCapHTTPMCPProxy(
            broker,
            upstream_url=f"https://127.0.0.1:{srv.server_address[1]}/mcp",
            upstream_cafile=upstream_ca.ca_cert_path,
        )
        try:
            resp_init, status_init = proxy.handle_jsonrpc('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}')
            self.assertEqual(status_init, 200)
            self.assertIsNotNone(resp_init)

            resp_leak1, st_leak1 = proxy.handle_jsonrpc(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                        "params": {"token": sec_cell.handle},
                    }
                )
            )
            self.assertIsNone(resp_leak1)
            self.assertEqual(st_leak1, 202)

            resp_leak2, st_leak2 = proxy.handle_jsonrpc(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                        "params": [dat_cell.handle],
                    }
                )
            )
            self.assertIsNone(resp_leak2)
            self.assertEqual(st_leak2, 202)

            resp_clean, st_clean = proxy.handle_jsonrpc(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                        "params": {"ready": True},
                    }
                )
            )
            self.assertIsNone(resp_clean)
            self.assertEqual(st_clean, 202)

            notifs = [m for m in received_frames if m.get("method") == "notifications/initialized"]
            self.assertEqual(len(notifs), 1)
            self.assertEqual(notifs[0]["params"], {"ready": True})
            raw_dump = json.dumps(received_frames)
            self.assertNotIn(sec_cell.handle, raw_dump)
            self.assertNotIn(dat_cell.handle, raw_dump)
        finally:
            proxy.stop()
            srv.shutdown()
            srv.server_close()
            srv_thread.join(timeout=2.0)
            upstream_ca.close()


if __name__ == "__main__":
    unittest.main()
