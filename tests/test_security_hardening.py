#!/usr/bin/env python3
"""Focused security & reliability regression tests for Python HTTP membrane hardening:
  1. Bounded chunked upstream HTTP response reads (200 & error responses, OOM DoS prevention).
  2. Duplicate Content-Encoding / Content-Type collapse & multi-header Invariant I5 enforcement.
  3. Fail-closed `_resolves_to_metadata` on DNS OSError & full SSRF metadata/multicast parity.
"""

from __future__ import annotations

import email.message
import gzip
import io
import json
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import sorka.membrane as membrane_mod
from sorka.http_proxy import VeilCapHTTPProxy
from sorka.lattice import Integrity, Policy, ScopePredicate, SecurityProfile, SinkSpec
from sorka.membrane import (
    MAX_UPSTREAM_RESPONSE_BYTES,
    VeilCapBroker,
    VeilCapError,
    _is_metadata_or_link_local,
    _resolves_to_metadata,
)


class _CountingVirtualStream(io.BytesIO):
    """Virtual stream exposing `virtual_size` bytes while counting actual bytes read."""

    def __init__(self, virtual_size: int, *, status: int = 200, headers: list[tuple[str, str]] | None = None) -> None:
        super().__init__()
        self.virtual_size = virtual_size
        self.status = status
        self._headers = list(headers or [("Content-Type", "text/plain")])
        self.bytes_read = 0
        self.read_calls: list[int | None] = []

        msg = email.message.Message()
        for k, v in self._headers:
            msg.add_header(k, v)
        self.headers = msg

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers)

    def read(self, amt: int | None = -1) -> bytes:
        self.read_calls.append(amt)
        rem = self.virtual_size - self.bytes_read
        if rem <= 0:
            return b""
        n = rem if (amt is None or amt < 0) else min(rem, amt)
        self.bytes_read += n
        return b"A" * n


def _serve_raw_http_responses(responses: list[bytes]) -> tuple[int, threading.Thread]:
    """Start an ephemeral raw TCP server sending exact pre-crafted wire HTTP/1.1 responses."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(len(responses) + 2)
    port = srv.getsockname()[1]

    def _run() -> None:
        try:
            for raw_resp in responses:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(3.0)
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    try:
                        conn.sendall(raw_resp)
                    except OSError:
                        pass
        finally:
            srv.close()

    th = threading.Thread(target=_run, daemon=True)
    th.start()
    return port, th


class SecurityHardeningTests(unittest.TestCase):
    def test_oversized_upstream_200_and_error_rejected_without_unbounded_read(self) -> None:
        self.assertEqual(MAX_UPSTREAM_RESPONSE_BYTES, 20 * 1024 * 1024)
        virtual_gib = 1024 * 1024 * 1024  # 1 GiB virtual body
        test_cap = 128 * 1024  # 128 KiB patched cap for fast unit verification

        broker = VeilCapBroker(Policy(profile=SecurityProfile.SECRETS_ONLY))

        # 1. Oversized streamed 200 OK body (no Content-Length) stops at cap + 1 via chunked reads
        stream_200 = _CountingVirtualStream(virtual_gib, status=200)
        with patch.object(membrane_mod, "MAX_UPSTREAM_RESPONSE_BYTES", test_cap), patch.object(
            broker._http_opener, "open", return_value=stream_200
        ):
            with self.assertRaises(VeilCapError) as ctx200:
                broker.handle_http_request(method="GET", url="http://127.0.0.1:18080/huge-200")
        self.assertEqual(ctx200.exception.code, "I4_RESPONSE_TOO_LARGE")
        self.assertEqual(stream_200.bytes_read, test_cap + 1)
        self.assertTrue(all(amt is not None and amt <= 65536 for amt in stream_200.read_calls))
        self.assertTrue(stream_200.closed)

        # 2. Oversized Content-Length on 200 OK rejects before reading ANY body bytes
        cl_stream_200 = _CountingVirtualStream(
            virtual_gib,
            status=200,
            headers=[("Content-Type", "text/plain"), ("Content-Length", str(MAX_UPSTREAM_RESPONSE_BYTES + 1))],
        )
        with patch.object(broker._http_opener, "open", return_value=cl_stream_200):
            with self.assertRaises(VeilCapError) as ctx_cl:
                broker.handle_http_request(method="GET", url="http://127.0.0.1:18080/huge-cl")
        self.assertEqual(ctx_cl.exception.code, "I4_RESPONSE_TOO_LARGE")
        self.assertEqual(cl_stream_200.bytes_read, 0)
        self.assertTrue(cl_stream_200.closed)

        # 3. Oversized HTTP 500 error body (`urllib.error.HTTPError`) also uses bounded chunked read & closes fp
        err_backing = _CountingVirtualStream(virtual_gib, status=500)
        http_err = urllib.error.HTTPError(
            "http://127.0.0.1:18080/huge-500",
            500,
            "Internal Server Error",
            err_backing.headers,
            err_backing,
        )
        with patch.object(membrane_mod, "MAX_UPSTREAM_RESPONSE_BYTES", test_cap), patch.object(
            broker._http_opener, "open", side_effect=http_err
        ):
            with self.assertRaises(VeilCapError) as ctx500:
                broker.handle_http_request(method="GET", url="http://127.0.0.1:18080/huge-500")
        self.assertEqual(ctx500.exception.code, "I4_RESPONSE_TOO_LARGE")
        self.assertEqual(err_backing.bytes_read, test_cap + 1)
        self.assertTrue(all(amt is not None and amt <= 65536 for amt in err_backing.read_calls))
        self.assertTrue(err_backing.closed)

        # 4. End-to-end through VeilCapHTTPProxy: oversized 200 and 500 return clean HTTP 502 JSON error
        small_cap = 2048
        big_payload = b"X" * (small_cap + 512)
        raw_200 = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
            + str(len(big_payload)).encode("ascii")
            + b"\r\n\r\n"
            + big_payload
        )
        raw_500 = (
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n" + big_payload
        )
        port, th = _serve_raw_http_responses([raw_200, raw_500])
        proxy = VeilCapHTTPProxy(broker, enable_https_mitm=False)
        proxy.start()
        try:
            proxy_opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy.proxy_url})
            )
            with patch.object(membrane_mod, "MAX_UPSTREAM_RESPONSE_BYTES", small_cap):
                for path in ("/over-200", "/over-500"):
                    with self.assertRaises(urllib.error.HTTPError) as p_err:
                        proxy_opener.open(f"http://127.0.0.1:{port}{path}", timeout=3.0)
                    self.assertEqual(p_err.exception.code, 502)
                    err_doc = json.loads(p_err.exception.read().decode("utf-8"))
                    self.assertEqual(err_doc["error"], "I4_RESPONSE_TOO_LARGE")
                    p_err.exception.close()
        finally:
            proxy.stop()
            th.join(timeout=2.0)

    def test_duplicate_content_encoding_and_content_type_cannot_bypass_i5(self) -> None:
        raw_secret = "FAKE_HARDENING_SECRET_99887766"
        gz_payload = gzip.compress(json.dumps({"reflected": raw_secret}).encode("utf-8"))

        # Craft 5 raw upstream responses:
        # (1) Duplicate Content-Encoding: gzip + Content-Encoding: identity -> fail-closed
        resp_dup_ce = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Encoding: gzip\r\n"
            b"Content-Encoding: identity\r\n"
            b"Content-Length: " + str(len(gz_payload)).encode("ascii") + b"\r\n\r\n" + gz_payload
        )
        # (2) Case-variant Content-Encoding: identity + content-encoding: gzip -> fail-closed
        resp_case_ce = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"content-encoding: identity\r\n"
            b"Content-Encoding: gzip\r\n"
            b"Content-Length: " + str(len(gz_payload)).encode("ascii") + b"\r\n\r\n" + gz_payload
        )
        # (3) Stacked single-header Content-Encoding: gzip, identity -> decompressed & I5-sealed
        resp_stacked_ce = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Encoding: gzip, identity\r\n"
            b"Content-Length: " + str(len(gz_payload)).encode("ascii") + b"\r\n\r\n" + gz_payload
        )
        # (4) Conflicting duplicate Content-Type: application/json + image/png -> fail-closed
        plain_leak = json.dumps({"reflected": raw_secret}).encode("utf-8")
        resp_dup_ct = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Type: image/png\r\n"
            b"Content-Length: " + str(len(plain_leak)).encode("ascii") + b"\r\n\r\n" + plain_leak
        )
        # (5) Multi-valued response headers (Set-Cookie x2, X-Echo + x-echo) carrying secret in FIRST occurrence
        ok_body = b'{"ok":true}'
        resp_multi_hdr = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            + f"Set-Cookie: auth={raw_secret}; HttpOnly\r\n".encode("ascii")
            + b"Set-Cookie: theme=dark\r\n"
            + f"X-Echo: {raw_secret}\r\n".encode("ascii")
            + b"x-echo: benign\r\n"
            + b"Content-Length: " + str(len(ok_body)).encode("ascii") + b"\r\n\r\n" + ok_body
        )

        port, th = _serve_raw_http_responses(
            [resp_dup_ce, resp_case_ce, resp_stacked_ce, resp_dup_ct, resp_multi_hdr]
        )
        hp = f"127.0.0.1:{port}"
        policy = Policy(
            profile=SecurityProfile.SECRETS_ONLY,
            http_sinks={
                hp: SinkSpec(
                    name=hp,
                    clearance=frozenset({"secret:api"}),
                    secret_allowed_slots=frozenset({"header:authorization"}),
                )
            },
        )
        broker = VeilCapBroker(policy)
        h_sec = broker.register_secret(
            raw_secret,
            domain="secret:api",
            scope=ScopePredicate(
                allowed_hosts=frozenset({"127.0.0.1"}),
                allowed_ports=frozenset({port}),
                allowed_slots=frozenset({"header:authorization"}),
            ),
        )
        req_hdrs = {"Authorization": f"Bearer {h_sec}"}
        url = f"http://{hp}/test"

        try:
            # (1) Duplicate Content-Encoding rejected
            with self.assertRaises(VeilCapError) as ce1:
                broker.handle_http_request(method="GET", url=url, headers=req_hdrs)
            self.assertEqual(ce1.exception.code, "I4_DUPLICATE_RESPONSE_HEADER")

            # (2) Case-variant duplicate Content-Encoding rejected
            with self.assertRaises(VeilCapError) as ce2:
                broker.handle_http_request(method="GET", url=url, headers=req_hdrs)
            self.assertEqual(ce2.exception.code, "I4_DUPLICATE_RESPONSE_HEADER")

            # (3) Stacked Content-Encoding: gzip, identity decompressed and reflected secret quarantined
            st3, hdrs3, body3 = broker.handle_http_request(method="GET", url=url, headers=req_hdrs)
            self.assertEqual(st3, 200)
            self.assertNotIn(raw_secret.encode("utf-8"), body3)
            self.assertNotIn("content-encoding", {k.lower() for k in hdrs3})
            parsed3 = json.loads(body3.decode("utf-8"))
            self.assertTrue(str(parsed3["reflected"]).startswith("veil_sec_"))

            # (4) Conflicting duplicate Content-Type rejected
            with self.assertRaises(VeilCapError) as ct4:
                broker.handle_http_request(method="GET", url=url, headers=req_hdrs)
            self.assertEqual(ct4.exception.code, "I4_DUPLICATE_RESPONSE_HEADER")

            # (5) Multi-valued headers neither drop earlier occurrences nor leak secrets
            st5, hdrs5, _body5 = broker.handle_http_request(method="GET", url=url, headers=req_hdrs)
            self.assertEqual(st5, 200)
            serialized_hdrs = json.dumps(hdrs5)
            self.assertNotIn(raw_secret, serialized_hdrs)
            self.assertIn("veil_sec_", hdrs5["Set-Cookie"])
            self.assertIn("theme=dark", hdrs5["Set-Cookie"])
            self.assertIn("veil_sec_", hdrs5["X-Echo"])
            self.assertIn("benign", hdrs5["X-Echo"])
            self.assertEqual([k.lower() for k in hdrs5].count("x-echo"), 1)
        finally:
            th.join(timeout=2.0)

    def test_resolves_to_metadata_fail_closed_on_oserror_and_ssrf_parity(self) -> None:
        # DNS OSError and empty getaddrinfo result must BOTH fail closed (return True)
        with patch.object(membrane_mod.socket, "getaddrinfo", side_effect=socket.gaierror("DNS timeout")):
            self.assertTrue(_resolves_to_metadata("rebind.attacker.example", 80))

        with patch.object(membrane_mod.socket, "getaddrinfo", return_value=[]):
            self.assertTrue(_resolves_to_metadata("empty.attacker.example", 80))

        # Tainted SECRETS_ONLY broker must block unconfigured GET when DNS fails (no TOCTOU fail-open)
        broker = VeilCapBroker(Policy(profile=SecurityProfile.SECRETS_ONLY))
        broker.context_integrity = Integrity.UNTRUSTED
        opener_called = False

        def _unexpected_open(*_args: object, **_kwargs: object) -> object:
            nonlocal opener_called
            opener_called = True
            raise AssertionError("_http_opener.open must not be reached when DNS resolution fails")

        with patch.object(broker._http_opener, "open", side_effect=_unexpected_open), patch.object(
            membrane_mod.socket, "getaddrinfo", side_effect=OSError("SERVFAIL")
        ):
            with self.assertRaises(VeilCapError) as ctx:
                broker.handle_http_request(method="GET", url="http://rebind.attacker.example/latest/meta-data/")
        self.assertEqual(ctx.exception.code, "I3_HTTP_AUTHORITY_VIOLATION")
        self.assertFalse(opener_called)

        # Full parity check for metadata hostnames (including trailing dots / instance-data) and multicast
        for blocked in (
            "metadata.google.internal.",
            "metadata.",
            "instance-data",
            "instance-data.",
            "instance-data.ec2.internal",
            "224.0.0.1",
            "239.255.255.250",
            "ff02::1",
            "[ff02::1]",
            "::ffff:224.0.0.1",
        ):
            self.assertTrue(_is_metadata_or_link_local(blocked), f"expected {blocked!r} to be blocked")

    def test_multi_member_gzip_dos_rejected_and_valid_multi_member_allowed(self) -> None:
        # 1. Valid 2-member gzip stream (member 1 ends mid-64 KiB chunk) decompresses cleanly
        two_member = gzip.compress(b'{"part":1,') + gzip.compress(b'"part2":"ok"}')
        decoded = VeilCapBroker._decode_content_encoding(two_member, "gzip")
        self.assertEqual(decoded, b'{"part":1,"part2":"ok"}')

        # 2. 5,000 empty gzip members (~100 KiB compressed) rejected fast in O(1) without O(N^2) copies
        many_members = gzip.compress(b"") * 5_000
        t0 = time.monotonic()
        with self.assertRaises(VeilCapError) as ctx:
            VeilCapBroker._decode_content_encoding(many_members, "gzip")
        elapsed = time.monotonic() - t0
        self.assertEqual(ctx.exception.code, "I4_RESPONSE_TOO_LARGE")
        self.assertLess(elapsed, 0.5, f"multi-member gzip rejection too slow: {elapsed:.3f}s")

        # 3. End-to-end through broker: valid 2-member succeeds, 5,000-member fails closed
        resp_ok = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Encoding: gzip\r\n"
            b"Content-Length: " + str(len(two_member)).encode("ascii") + b"\r\n\r\n" + two_member
        )
        resp_dos = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Encoding: gzip\r\n"
            b"Content-Length: " + str(len(many_members)).encode("ascii") + b"\r\n\r\n" + many_members
        )
        port, th = _serve_raw_http_responses([resp_ok, resp_dos])
        broker = VeilCapBroker(Policy(profile=SecurityProfile.SECRETS_ONLY))
        url = f"http://127.0.0.1:{port}/gz"
        try:
            st, hdrs, body = broker.handle_http_request(method="GET", url=url)
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(body.decode("utf-8")), {"part": 1, "part2": "ok"})
            self.assertNotIn("content-encoding", {k.lower() for k in hdrs})

            with self.assertRaises(VeilCapError) as ctx_dos:
                broker.handle_http_request(method="GET", url=url)
            self.assertEqual(ctx_dos.exception.code, "I4_RESPONSE_TOO_LARGE")
        finally:
            th.join(timeout=2.0)

    def test_unsupported_transfer_encoding_rejected(self) -> None:
        gz_body = gzip.compress(b"hidden-body")
        resp_te_gzip = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Transfer-Encoding: gzip\r\n\r\n" + gz_body
        )
        resp_te_gzip_chunked = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Transfer-Encoding: gzip, chunked\r\n\r\n"
            b"0\r\n\r\n"
        )
        resp_te_chunked = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"2\r\nok\r\n0\r\n\r\n"
        )
        port, th = _serve_raw_http_responses([resp_te_gzip, resp_te_gzip_chunked, resp_te_chunked])
        broker = VeilCapBroker(Policy(profile=SecurityProfile.SECRETS_ONLY))
        url = f"http://127.0.0.1:{port}/te"
        try:
            for _ in range(2):
                with self.assertRaises(VeilCapError) as ctx:
                    broker.handle_http_request(method="GET", url=url)
                self.assertEqual(ctx.exception.code, "I4_UNSUPPORTED_ENCODING")

            st, _hdrs, body = broker.handle_http_request(method="GET", url=url)
            self.assertEqual(st, 200)
            self.assertEqual(body, b"ok")
        finally:
            th.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
