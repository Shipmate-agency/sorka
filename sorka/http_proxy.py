"""Local HTTP + Ephemeral-CA HTTPS MITM forward proxy server backed by VeilCapBroker."""

from __future__ import annotations

import http.client
import http.server
import ipaddress
import json
import socket
import socketserver
import ssl
import threading
import urllib.parse
from pathlib import Path
from typing import Any

from .canonical import CanonicalParseError, canonicalize_hostname
from .membrane import VeilCapBroker, VeilCapError
from .tls_ca import EphemeralCA

_MAX_HEADER_LINE = 65536
_MAX_BODY_BYTES = 20 * 1024 * 1024  # 20 MiB
_TUNNEL_ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_UPSTREAM_BAD_GATEWAY_CODES = frozenset(
    {
        "I4_RESPONSE_TOO_LARGE",
        "I4_DECOMPRESSION_BOMB",
        "I4_BAD_COMPRESSION",
        "I4_UNSUPPORTED_ENCODING",
        "I4_DUPLICATE_RESPONSE_HEADER",
        "I4_INVALID_RESPONSE_HEADER",
        "I4_AMBIGUOUS_RESPONSE_FRAMING",
        "I4_UPSTREAM_IO",
    }
)


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _parse_connect_authority(authority: str) -> tuple[str, int]:
    """Strictly parse `CONNECT host:port` (or `[ipv6]:port`) authority target."""
    raw = authority.strip()
    if not raw or any(ch in raw for ch in (" ", "\t", "\r", "\n", "\x00", "/", "?", "#", "@")):
        raise CanonicalParseError(f"invalid CONNECT authority: {authority!r}")

    if raw.startswith("["):
        end = raw.find("]")
        if end == -1 or end + 1 >= len(raw) or raw[end + 1] != ":":
            raise CanonicalParseError(f"invalid IPv6 CONNECT authority: {authority!r}")
        raw_host = raw[1:end]
        port_str = raw[end + 2 :]
        try:
            ipaddress.IPv6Address(raw_host)
        except ValueError as exc:
            raise CanonicalParseError(f"bracketed CONNECT host must be valid IPv6: {authority!r}") from exc
    else:
        if raw.count(":") != 1:
            raise CanonicalParseError(f"CONNECT authority must be host:port, got {authority!r}")
        raw_host, port_str = raw.split(":", 1)

    if not raw_host or not port_str.isdigit():
        raise CanonicalParseError(f"invalid CONNECT host/port: {authority!r}")
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise CanonicalParseError(f"CONNECT port out of range: {port}")

    canon_host = canonicalize_hostname(raw_host)
    return canon_host, port


def _format_url_authority(host: str, port: int) -> str:
    url_host = f"[{host}]" if ":" in host else host
    return f"{url_host}:{port}"


def _matches_authority(host_header: str, expected_host: str, expected_port: int, *, default_port: int = 443) -> bool:
    raw = host_header.strip()
    if not raw:
        return False
    try:
        parsed = urllib.parse.urlsplit(f"https://{raw}")
        if not parsed.hostname or parsed.username is not None or parsed.password is not None:
            return False
        hdr_host = canonicalize_hostname(parsed.hostname)
        hdr_port = parsed.port or default_port
    except (CanonicalParseError, ValueError):
        return False
    return hdr_host == expected_host and hdr_port == expected_port


class VeilCapHTTPProxy:
    """Real local HTTP + HTTPS MITM proxy bound to 127.0.0.1 backed by VeilCapBroker."""

    def __init__(
        self,
        broker: VeilCapBroker,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        enable_https_mitm: bool = True,
        ca: EphemeralCA | None = None,
    ) -> None:
        self.broker = broker
        self.host = host
        self.enable_https_mitm = enable_https_mitm
        self._ca: EphemeralCA | None = ca
        self._owns_ca: bool = ca is None
        self._ca_lock = threading.Lock()

        proxy_ref = self

        def _handler_factory(*args: Any, **kwargs: Any) -> _ProxyHandler:
            return _ProxyHandler(*args, proxy=proxy_ref, broker=broker, **kwargs)

        self._server = _ThreadingHTTPServer((host, port), _handler_factory)
        self.port = self._server.server_address[1]
        self._thread: threading.Thread | None = None

    def ensure_ca(self) -> EphemeralCA:
        """Lazily initialize the ephemeral per-session CA when HTTPS MITM is enabled."""
        if not self.enable_https_mitm:
            raise RuntimeError("HTTPS MITM is disabled on this proxy instance")
        with self._ca_lock:
            if self._ca is None:
                self._ca = EphemeralCA()
                self._owns_ca = True
            return self._ca

    @property
    def ca_cert_path(self) -> Path:
        return self.ensure_ca().ca_cert_path

    @property
    def ca_bundle_path(self) -> Path:
        return self.ensure_ca().ca_bundle_path

    @property
    def ca_private_dir(self) -> Path:
        return self.ensure_ca().private_dir

    @property
    def proxy_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        with self._ca_lock:
            if self._ca is not None and self._owns_ca:
                self._ca.close()
                self._ca = None


class _ProxyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def __init__(self, *args: Any, proxy: VeilCapHTTPProxy, broker: VeilCapBroker, **kwargs: Any) -> None:
        self._proxy = proxy
        self._broker = broker
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return  # quiet during benchmarks

    def _send_deny(self, code: str, detail: str, *, status: int = 403, record: bool = True) -> None:
        if record:
            self._broker._record("http_proxy", str(getattr(self, "path", "") or ""), "DENY", code, detail)
        err_payload = json.dumps({"error": code, "detail": detail}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(err_payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(err_payload)
        self.close_connection = True

    @staticmethod
    def _write_tunnel_response(
        wfile: Any,
        status: int,
        headers: dict[str, str] | list[tuple[str, str]],
        body: bytes,
        *,
        head_only: bool = False,
        close: bool = False,
    ) -> None:
        reason = http.client.responses.get(status, "OK")
        lines = [f"HTTP/1.1 {status} {reason}\r\n".encode("ascii")]
        raw_pairs = getattr(headers, "raw_pairs", None)
        items = raw_pairs if raw_pairs is not None else (headers.items() if isinstance(headers, dict) else headers)
        for k, v in items:
            if k.lower() in ("transfer-encoding", "content-length", "connection"):
                continue
            lines.append(f"{k}: {v}\r\n".encode("latin-1"))
        lines.append(f"Content-Length: {len(body)}\r\n".encode("ascii"))
        if close:
            lines.append(b"Connection: close\r\n")
        lines.append(b"\r\n")
        wfile.write(b"".join(lines))
        if not head_only and body:
            wfile.write(body)
        wfile.flush()

    def _write_tunnel_deny(self, wfile: Any, code: str, detail: str, *, status: int = 403) -> None:
        payload = json.dumps({"error": code, "detail": detail}).encode("utf-8")
        self._write_tunnel_response(
            wfile,
            status,
            {"Content-Type": "application/json"},
            payload,
            close=True,
        )

    def _dispatch(self) -> None:
        # Reject Transfer-Encoding & duplicate Content-Length to prevent HTTP/1.1 smuggling (fixes R1-09)
        te_headers = self.headers.get_all("Transfer-Encoding") or []
        if te_headers:
            self._send_deny("I4_CHUNKED_FORBIDDEN", "Transfer-Encoding framing rejected at proxy boundary")
            return

        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) > 1:
            self._send_deny("I4_DUPLICATE_HEADER", "duplicate Content-Length header rejected")
            return

        # Reject duplicate Host headers to prevent virtual-host smuggling (fixes R2-11)
        host_headers = self.headers.get_all("Host") or []
        if len(host_headers) > 1:
            self._send_deny("I4_DUPLICATE_HOST", "duplicate Host header rejected at proxy boundary")
            return

        try:
            length = int(cl_headers[0]) if cl_headers else 0
            if length < 0 or length > _MAX_BODY_BYTES:
                raise ValueError("Content-Length out of bounds")
        except ValueError:
            self._send_deny("I4_CANONICAL_PARSE", "invalid Content-Length header")
            return

        body = self.rfile.read(length) if length > 0 else b""
        # Preserve raw (k, v) header pairs (including Host on absolute-URI requests!) so Broker
        # enforces both duplicate case-variant header checks and Host-vs-URI authority binding (R1-08b, R2-11)
        req_headers = [
            (k, v)
            for k, v in self.headers.items()
            if k.lower() not in ("proxy-connection", "content-length", "connection")
        ]
        url = self.path
        if not url.startswith(("http://", "https://")):
            host_hdr = host_headers[0] if host_headers else ""
            url = f"http://{host_hdr}{url}"

        try:
            status, resp_headers, resp_body = self._broker.handle_http_request(
                method=self.command,
                url=url,
                headers=req_headers,
                body=body,
            )
        except VeilCapError as exc:
            deny_status = 502 if exc.code in _UPSTREAM_BAD_GATEWAY_CODES else 403
            self._send_deny(exc.code, exc.message, status=deny_status, record=False)
            return

        self.send_response(status)
        header_items = getattr(resp_headers, "raw_pairs", None)
        if header_items is None:
            header_items = resp_headers.items()
        for k, v in header_items:
            if k.lower() in ("transfer-encoding", "content-length", "connection"):
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(resp_body)

    def do_CONNECT(self) -> None:  # noqa: N802
        """Real Ephemeral-CA HTTPS CONNECT MITM with SNI verification & strict tunnel authority binding."""
        if not self._proxy.enable_https_mitm:
            self._reject_verb()
            return

        try:
            connect_host, connect_port = _parse_connect_authority(self.path)
        except CanonicalParseError as exc:
            self._broker._record("http", f"CONNECT {self.path}", "DENY", "I4_INVALID_CONNECT", str(exc))
            self._send_deny("I4_INVALID_CONNECT", str(exc))
            return

        # Verify Host header on CONNECT matches CONNECT target if present
        host_headers = self.headers.get_all("Host") or []
        if len(host_headers) > 1:
            self._broker._record("http", f"CONNECT {self.path}", "DENY", "I4_DUPLICATE_HOST", "duplicate Host on CONNECT")
            self._send_deny("I4_DUPLICATE_HOST", "duplicate Host header on CONNECT")
            return
        if host_headers and not _matches_authority(host_headers[0], connect_host, connect_port, default_port=connect_port):
            self._broker._record(
                "http",
                f"CONNECT {self.path}",
                "DENY",
                "I3_HOST_MISMATCH",
                f"CONNECT Host header {host_headers[0]!r} mismatches authority {connect_host}:{connect_port}",
            )
            self._send_deny("I3_HOST_MISMATCH", "CONNECT Host header does not match CONNECT authority")
            return

        # Build per-host leaf certificate SSLContext with strict SNI-vs-CONNECT binding
        ca = self._proxy.ensure_ca()

        def _check_sni(
            _sock: ssl.SSLSocket,
            server_name: str | None,
            _ctx: ssl.SSLContext,
        ) -> int | None:
            if server_name is None:
                return None
            try:
                canon_sni = canonicalize_hostname(server_name)
            except CanonicalParseError:
                self._broker._record(
                    "http",
                    f"CONNECT {connect_host}:{connect_port}",
                    "DENY",
                    "I3_SNI_MISMATCH",
                    f"invalid TLS SNI {server_name!r}",
                )
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            if canon_sni != connect_host:
                self._broker._record(
                    "http",
                    f"CONNECT {connect_host}:{connect_port}",
                    "DENY",
                    "I3_SNI_MISMATCH",
                    f"TLS SNI {canon_sni!r} does not match CONNECT host {connect_host!r}",
                )
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            return None

        ssl_ctx = ca.build_server_ssl_context(connect_host, sni_callback=_check_sni)

        # Acknowledge CONNECT tunnel establishment, then immediately upgrade to TLS
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        self.close_connection = True

        try:
            tls_sock = ssl_ctx.wrap_socket(self.connection, server_side=True)
        except (ssl.SSLError, OSError):
            return

        try:
            self._serve_https_tunnel(tls_sock, connect_host, connect_port)
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass

    def _serve_https_tunnel(self, tls_sock: ssl.SSLSocket, connect_host: str, connect_port: int) -> None:
        """Parse & mediate HTTP/1.1 requests inside an authenticated TLS CONNECT tunnel."""
        rfile = tls_sock.makefile("rb")
        wfile = tls_sock.makefile("wb")
        authority_str = _format_url_authority(connect_host, connect_port)
        try:
            while True:
                raw_req_line = rfile.readline(_MAX_HEADER_LINE + 1)
                if not raw_req_line:
                    break
                if len(raw_req_line) > _MAX_HEADER_LINE:
                    self._write_tunnel_deny(wfile, "I4_CANONICAL_PARSE", "request line too long")
                    break
                try:
                    req_line = raw_req_line.decode("latin-1").rstrip("\r\n")
                except UnicodeDecodeError:
                    self._write_tunnel_deny(wfile, "I4_CANONICAL_PARSE", "invalid request line encoding")
                    break
                if not req_line:
                    continue

                parts = req_line.split(" ")
                if len(parts) != 3:
                    self._write_tunnel_deny(wfile, "I4_CANONICAL_PARSE", f"malformed HTTP request line: {req_line!r}")
                    break
                method, target, version = parts
                method_up = method.upper()
                if version not in ("HTTP/1.1", "HTTP/1.0"):
                    self._write_tunnel_deny(wfile, "I4_CANONICAL_PARSE", f"unsupported HTTP version: {version!r}")
                    break
                if method_up not in _TUNNEL_ALLOWED_METHODS:
                    self._write_tunnel_deny(
                        wfile,
                        "I4_UNSUPPORTED_METHOD",
                        f"HTTP verb {method_up!r} forbidden inside HTTPS tunnel",
                    )
                    break

                try:
                    headers = http.client.parse_headers(rfile)
                except Exception as exc:
                    self._write_tunnel_deny(wfile, "I4_CANONICAL_PARSE", f"malformed tunnel headers: {exc}")
                    break

                # Strict framing & smuggling defenses inside TLS tunnel
                if headers.get_all("Transfer-Encoding"):
                    self._write_tunnel_deny(wfile, "I4_CHUNKED_FORBIDDEN", "Transfer-Encoding forbidden inside tunnel")
                    break
                cl_headers = headers.get_all("Content-Length") or []
                if len(cl_headers) > 1:
                    self._write_tunnel_deny(wfile, "I4_DUPLICATE_HEADER", "duplicate Content-Length inside tunnel")
                    break
                host_headers = headers.get_all("Host") or []
                if len(host_headers) > 1:
                    self._write_tunnel_deny(wfile, "I4_DUPLICATE_HOST", "duplicate Host header inside tunnel")
                    break
                if version == "HTTP/1.1" and not host_headers:
                    self._write_tunnel_deny(wfile, "I4_MISSING_HOST", "missing Host header in HTTP/1.1 tunnel request")
                    break
                if host_headers and not _matches_authority(host_headers[0], connect_host, connect_port, default_port=443):
                    self._broker._record(
                        "http",
                        f"{method_up} {authority_str}{target}",
                        "DENY",
                        "I3_TUNNEL_HOST_MISMATCH",
                        f"inner Host {host_headers[0]!r} mismatches CONNECT tunnel {authority_str!r}",
                    )
                    self._write_tunnel_deny(
                        wfile,
                        "I3_TUNNEL_HOST_MISMATCH",
                        f"Host header {host_headers[0]!r} does not match CONNECT tunnel {authority_str!r}",
                    )
                    break

                # Bind request-target strictly to HTTPS tunnel origin (reject scheme downgrade or cross-host target)
                if target.startswith(("http://", "https://")):
                    if not target.lower().startswith("https://"):
                        self._broker._record(
                            "http",
                            target,
                            "DENY",
                            "I3_TUNNEL_SCHEME_DOWNGRADE",
                            "plain http:// absolute-URI forbidden inside HTTPS CONNECT tunnel",
                        )
                        self._write_tunnel_deny(
                            wfile,
                            "I3_TUNNEL_SCHEME_DOWNGRADE",
                            "plain http:// target forbidden inside HTTPS tunnel",
                        )
                        break
                    parsed_target = urllib.parse.urlsplit(target)
                    try:
                        t_host = canonicalize_hostname(parsed_target.hostname or "")
                        t_port = parsed_target.port or 443
                    except (CanonicalParseError, ValueError):
                        self._write_tunnel_deny(wfile, "I4_CANONICAL_PARSE", f"invalid absolute target: {target!r}")
                        break
                    if t_host != connect_host or t_port != connect_port:
                        self._broker._record(
                            "http",
                            target,
                            "DENY",
                            "I3_TUNNEL_HOST_MISMATCH",
                            f"absolute URI {t_host}:{t_port} mismatches CONNECT tunnel {authority_str}",
                        )
                        self._write_tunnel_deny(
                            wfile,
                            "I3_TUNNEL_HOST_MISMATCH",
                            f"absolute URI authority mismatches CONNECT tunnel {authority_str}",
                        )
                        break
                    url = target
                else:
                    if not target.startswith("/"):
                        self._write_tunnel_deny(wfile, "I4_CANONICAL_PARSE", f"invalid tunnel request-target: {target!r}")
                        break
                    url = f"https://{authority_str}{target}"

                try:
                    length = int(cl_headers[0]) if cl_headers else 0
                    if length < 0 or length > _MAX_BODY_BYTES:
                        raise ValueError("Content-Length out of bounds")
                except ValueError:
                    self._write_tunnel_deny(wfile, "I4_CANONICAL_PARSE", "invalid Content-Length inside tunnel")
                    break

                body = rfile.read(length) if length > 0 else b""
                if len(body) != length:
                    break

                req_headers = [
                    (k, v)
                    for k, v in headers.items()
                    if k.lower() not in ("proxy-connection", "content-length", "connection")
                ]

                conn_hdr = (headers.get("Connection") or "").lower()
                should_close = (version == "HTTP/1.0" and "keep-alive" not in conn_hdr) or ("close" in conn_hdr)

                try:
                    status, resp_headers, resp_body = self._broker.handle_http_request(
                        method=method_up,
                        url=url,
                        headers=req_headers,
                        body=body,
                    )
                except VeilCapError as exc:
                    deny_status = 502 if exc.code in _UPSTREAM_BAD_GATEWAY_CODES else 403
                    self._write_tunnel_deny(wfile, exc.code, exc.message, status=deny_status)
                    break

                self._write_tunnel_response(
                    wfile,
                    status,
                    resp_headers,
                    resp_body,
                    head_only=(method_up == "HEAD"),
                    close=should_close,
                )
                if should_close:
                    break
        except (OSError, ssl.SSLError, socket.timeout):
            pass
        finally:
            try:
                rfile.close()
            except Exception:
                pass
            try:
                wfile.close()
            except Exception:
                pass

    def _reject_verb(self) -> None:
        self._send_deny("I4_UNSUPPORTED_METHOD", f"HTTP verb {self.command!r} forbidden at proxy boundary")

    do_GET = _dispatch
    do_HEAD = _dispatch
    do_OPTIONS = _dispatch
    do_POST = _dispatch
    do_PUT = _dispatch
    do_PATCH = _dispatch
    do_DELETE = _dispatch
    do_TRACE = _reject_verb
