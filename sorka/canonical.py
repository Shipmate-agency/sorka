"""Invariant I4: Bijective canonical wire parsing and grammar-typed AST leaf-terminal unsealing."""

from __future__ import annotations

import base64
import collections.abc
import dataclasses
import ipaddress
import json
import posixpath
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from .store import HANDLE_RE, SealedCell

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_URL_UNQUOTE_ROUNDS = 8


class CanonicalParseError(Exception):
    """Raised when an input fails strict canonical parsing (duplicate keys/headers, traversal, CRLF, etc.)."""


class GrammarBreakoutError(Exception):
    """Raised when unsealing would violate AST_Shape preservation or header/URL grammar."""


# ---------------------------------------------------------------------------
# Strict Canonical JSON Parsing & Normalization
# ---------------------------------------------------------------------------


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise CanonicalParseError(f"duplicate JSON key rejected: {k!r}")
        out[k] = v
    return out


def _reject_constant(val: str) -> Any:
    raise CanonicalParseError(f"non-standard JSON constant rejected: {val!r}")


def parse_canonical_json(raw: bytes | str) -> Any:
    """Parse JSON strictly: valid UTF-8, no duplicate object keys, no NaN/Inf, no trailing bytes."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise CanonicalParseError(f"invalid UTF-8 in JSON payload: {exc}") from exc
    else:
        text = raw

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_constant,
        )
    except CanonicalParseError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise CanonicalParseError(f"malformed JSON: {exc}") from exc


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic canonical JSON serialization (used for schema pinning & re-serialization)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8", errors="replace"
    )


def normalize_to_json_ast(obj: Any) -> Any:
    """Total projection of Python runtime structures into strict canonical JSON AST nodes.

    Fixes R1-03b & R2-09: normalizes tuples, sets, bytes/bytearray, sqlite3.Row / Mapping,
    dataclasses, and arbitrary iterables so NO response type can bypass reflection & leaf sealing.
    """
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).decode("utf-8", errors="replace")
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return normalize_to_json_ast(dataclasses.asdict(obj))
    if isinstance(obj, collections.abc.Mapping):
        return {str(k): normalize_to_json_ast(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [normalize_to_json_ast(x) for x in obj]
    if isinstance(obj, collections.abc.Iterable):
        return [normalize_to_json_ast(x) for x in obj]
    return str(obj)


def ast_shape(obj: Any) -> Any:
    """Return structural shape of a JSON AST ignoring scalar leaf values."""
    if isinstance(obj, dict):
        return ("dict", tuple((k, ast_shape(v)) for k, v in obj.items()))
    if isinstance(obj, list):
        return ("list", tuple(ast_shape(x) for x in obj))
    if isinstance(obj, bool):
        return "bool"
    if isinstance(obj, (int, float)):
        return "num"
    if isinstance(obj, str):
        return "str"
    if obj is None:
        return "null"
    return type(obj).__name__


# ---------------------------------------------------------------------------
# Bijective Fixpoint Canonical URL / HTTP Header Normalization
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CanonicalURL:
    scheme: str
    host: str
    port: int
    raw_path: str
    normalized_path: str
    query_pairs: tuple[tuple[str, str], ...]

    @property
    def host_port(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def canonical_query(self) -> str:
        if not self.query_pairs:
            return ""
        return urllib.parse.urlencode(list(self.query_pairs), safe="", quote_via=urllib.parse.quote)

    def canonical_wire_path(self) -> str:
        """Re-encode normalized path segments canonically so emit(parse(url)) is bijective (fixes R1-09)."""
        segments = self.normalized_path.split("/")
        encoded = "/".join(urllib.parse.quote(seg, safe="") for seg in segments)
        return encoded if encoded.startswith("/") else "/" + encoded

    def rebuild_path_and_query(self, query_pairs: list[tuple[str, str]] | None = None) -> str:
        wire_path = self.canonical_wire_path()
        pairs = query_pairs if query_pairs is not None else list(self.query_pairs)
        if not pairs:
            return wire_path
        encoded = urllib.parse.urlencode(pairs, safe="", quote_via=urllib.parse.quote)
        return f"{wire_path}?{encoded}"


_RFC1123_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def canonicalize_hostname(raw_host: str) -> str:
    """Normalize hostname: lowercase, strip trailing DNS root dot, enforce strict IP/RFC-1123 (fixes R2-08 & R3-11)."""
    if not isinstance(raw_host, str):
        raise CanonicalParseError(f"invalid hostname: {raw_host!r}")
    host = raw_host.strip().lower()
    if not host or _CONTROL_CHAR_RE.search(host):
        raise CanonicalParseError(f"invalid hostname: {raw_host!r}")
    bracketed = False
    if host.startswith("[") and host.endswith("]"):
        bracketed = True
        host = host[1:-1]
    # Strip trailing DNS root dot(s), rejecting empty or double-dot labels
    if not bracketed and host.endswith("."):
        host = host.rstrip(".")
    if not host or ".." in host or host.startswith("."):
        raise CanonicalParseError(f"invalid hostname: {raw_host!r}")
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ip)
    except ValueError:
        if bracketed:
            raise CanonicalParseError(f"bracketed host must be a valid IPv6 literal: {raw_host!r}") from None
        if len(host) > 253 or not _RFC1123_HOST_RE.fullmatch(host):
            raise CanonicalParseError(f"invalid RFC-1123 hostname (wildcards/delimiters forbidden): {raw_host!r}") from None
        return host


def parse_canonical_url(url: str) -> CanonicalURL:
    """Strictly parse and normalize an HTTP(S) URL to fixpoint, rejecting traversal & delimiter smuggling."""
    if _CONTROL_CHAR_RE.search(url):
        raise CanonicalParseError("control characters (CRLF/NUL) forbidden in URL")
    if "\\" in url:
        raise CanonicalParseError("backslash forbidden in URL")

    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise CanonicalParseError(f"unsupported URL scheme: {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise CanonicalParseError("URL userinfo (user:pass@host) forbidden")
    if not parsed.hostname:
        raise CanonicalParseError("missing host in URL")

    host = canonicalize_hostname(parsed.hostname)
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise CanonicalParseError(f"invalid port in URL: {exc}") from exc

    raw_path = parsed.path or "/"

    # Fix R1-09: Unquote iteratively to fixpoint (catches 2, 3, ... N-layer encoding!)
    # and reject reserved delimiter smuggling (? / # / encoded slash / traversal) at EVERY layer.
    current = raw_path
    first_unquoted: str | None = None
    for _round in range(_MAX_URL_UNQUOTE_ROUNDS):
        if _CONTROL_CHAR_RE.search(current) or "\\" in current:
            raise CanonicalParseError("control char or backslash in URL path")
        if "?" in current or "#" in current:
            raise CanonicalParseError(f"smuggled query/fragment delimiter rejected in URL path: {raw_path!r}")
        segments = current.split("/")
        if any(seg in (".", "..") for seg in segments):
            raise CanonicalParseError(f"path traversal segment rejected in {raw_path!r}")

        next_val = urllib.parse.unquote(current)
        if first_unquoted is None:
            first_unquoted = next_val
        if next_val == current:
            break
        # Reject encoded path separator (%2f / %2F) that alters path segmentation across decode layers
        if next_val.count("/") != current.count("/"):
            raise CanonicalParseError(f"encoded path separator rejected in {raw_path!r}")
        current = next_val
    else:
        raise CanonicalParseError(f"excessive nested percent-encoding rejected in {raw_path!r}")

    # Final check on fixpoint string
    if _CONTROL_CHAR_RE.search(current) or "\\" in current or "?" in current or "#" in current:
        raise CanonicalParseError(f"forbidden character at URL fixpoint: {raw_path!r}")
    if any(seg in (".", "..") for seg in current.split("/")):
        raise CanonicalParseError(f"path traversal segment rejected at fixpoint in {raw_path!r}")

    # Fix R2-08: Collapse consecutive slashes BEFORE posixpath.normpath so POSIX '//' never survives!
    base_path = re.sub(r"/+", "/", first_unquoted if first_unquoted is not None else raw_path)
    norm_path = posixpath.normpath(base_path)
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    if base_path.endswith("/") and norm_path != "/":
        norm_path += "/"

    query_pairs = tuple(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=False))

    return CanonicalURL(
        scheme=scheme,
        host=host,
        port=port,
        raw_path=raw_path,
        normalized_path=norm_path,
        query_pairs=query_pairs,
    )


def validate_header_name_value(name: str, value: str) -> None:
    """Reject CRLF / NUL header injection and malformed header names."""
    if not name or not re.fullmatch(r"[A-Za-z0-9\-]+", name):
        raise CanonicalParseError(f"invalid HTTP header name: {name!r}")
    if _CONTROL_CHAR_RE.search(value):
        raise CanonicalParseError(f"control characters (CRLF/NUL) rejected in header {name!r}")


def canonicalize_headers(headers: dict[str, str] | Iterable[tuple[str, str]]) -> dict[str, str]:
    """Validate and canonicalize HTTP headers, rejecting duplicate case-variant keys (fixes R1-08b)."""
    items = headers.items() if isinstance(headers, dict) else headers
    seen_lower: dict[str, str] = {}
    out: dict[str, str] = {}
    for hk, hv in items:
        validate_header_name_value(hk, hv)
        low = hk.lower()
        if low in seen_lower:
            raise CanonicalParseError(
                f"duplicate case-variant HTTP header rejected: {seen_lower[low]!r} vs {hk!r}"
            )
        seen_lower[low] = hk
        out[hk] = hv
    return out


# ---------------------------------------------------------------------------
# Grammar-Typed Leaf-Terminal Unsealing
# ---------------------------------------------------------------------------

ResolverFn = Callable[[str, str], SealedCell]


def _unseal_string_value(text: str, slot: str, resolve: ResolverFn) -> tuple[str, list[SealedCell]]:
    """Unseal all handle tokens inside a single scalar string leaf."""
    used: list[SealedCell] = []

    def _sub(match: re.Match[str]) -> str:
        token = match.group(0)
        cell = resolve(token, slot)
        used.append(cell)
        return cell.as_text()

    out = HANDLE_RE.sub(_sub, text)
    return out, used


def unseal_json_ast(
    obj: Any,
    *,
    slot_prefix: str,
    resolve: ResolverFn,
    slot_overrides: dict[str, str] | None = None,
    skip_top_level_keys: frozenset[str] = frozenset(),
) -> tuple[Any, list[SealedCell]]:
    """Unseal handles strictly in JSON string leaf terminals, verifying AST_Shape invariance.

    Fixes R1-01 & R1-08a:
      - `slot_overrides` applies STRICTLY at root depth 0 (nested dicts cannot masquerade as auth slots!).
      - `skip_top_level_keys` (Authority Slots A(S)) are strictly untouched by leaf unsealing.
    """
    before_shape = ast_shape(obj)
    used_cells: list[SealedCell] = []

    def _walk(node: Any, current_slot: str, depth: int) -> Any:
        if isinstance(node, dict):
            new_dict: dict[str, Any] = {}
            for k, v in node.items():
                if HANDLE_RE.search(k):
                    raise GrammarBreakoutError(f"handle forbidden in JSON object key: {k!r}")
                if depth == 0 and k in skip_top_level_keys:
                    # Authority slots A(S) are strictly immutable across unsealing!
                    new_dict[k] = v
                    continue
                # Fix R1-08a & R2-12c: slot_overrides applies STRICTLY to root scalar string leaves
                # (depth 0 key -> scalar str value); nested dicts/lists reset to slot_prefix!
                if depth == 0 and slot_overrides and k in slot_overrides and isinstance(v, str):
                    child_slot = slot_overrides[k]
                else:
                    child_slot = slot_prefix
                new_dict[k] = _walk(v, child_slot, depth + 1)
            return new_dict
        if isinstance(node, list):
            return [_walk(item, slot_prefix, depth + 1) for item in node]
        if isinstance(node, str):
            unsealed, cells = _unseal_string_value(node, current_slot, resolve)
            used_cells.extend(cells)
            return unsealed
        return node

    unsealed_obj = _walk(obj, slot_prefix, 0)
    after_shape = ast_shape(unsealed_obj)
    if before_shape != after_shape:
        raise GrammarBreakoutError("AST_Shape invariant violated during JSON leaf unsealing")

    roundtripped = parse_canonical_json(json.dumps(unsealed_obj, ensure_ascii=False))
    if ast_shape(roundtripped) != before_shape:
        raise GrammarBreakoutError("JSON round-trip AST_Shape invariant violated")

    return unsealed_obj, used_cells


def unseal_http_header_value(
    header_name: str,
    header_value: str,
    *,
    resolve: ResolverFn,
) -> tuple[str, list[SealedCell]]:
    """Unseal handles inside an HTTP header value, supporting RFC-7617 Basic Auth."""
    validate_header_name_value(header_name, header_value)
    slot = f"header:{header_name.lower()}"

    if header_name.lower() == "authorization" and header_value.lower().startswith("basic "):
        b64_part = header_value[6:].strip()
        try:
            decoded_bytes = base64.b64decode(b64_part, validate=True)
            decoded_str = decoded_bytes.decode("utf-8", errors="strict")
        except Exception as exc:
            raise CanonicalParseError(f"invalid Basic Auth base64 encoding: {exc}") from exc

        if ":" not in decoded_str:
            raise CanonicalParseError("malformed Basic Auth credential (missing ':')")
        user_part, pass_part = decoded_str.split(":", 1)

        unsealed_user, cells_u = _unseal_string_value(user_part, slot, resolve)
        unsealed_pass, cells_p = _unseal_string_value(pass_part, slot, resolve)
        if ":" in unsealed_user:
            raise GrammarBreakoutError("unsealed Basic Auth username contains ':' delimiter")
        if _CONTROL_CHAR_RE.search(unsealed_user) or _CONTROL_CHAR_RE.search(unsealed_pass):
            raise GrammarBreakoutError("unsealed Basic Auth value contains control characters")

        reencoded = base64.b64encode(f"{unsealed_user}:{unsealed_pass}".encode("utf-8")).decode("ascii")
        return f"Basic {reencoded}", cells_u + cells_p

    unsealed, cells = _unseal_string_value(header_value, slot, resolve)
    if _CONTROL_CHAR_RE.search(unsealed):
        raise GrammarBreakoutError(
            f"unsealed value in header {header_name!r} contains forbidden CRLF/control characters"
        )
    return unsealed, cells


def unseal_query_pairs(
    query_pairs: tuple[tuple[str, str], ...] | list[tuple[str, str]],
    *,
    resolve: ResolverFn,
    slot: str = "query_value",
) -> tuple[list[tuple[str, str]], list[SealedCell]]:
    """Unseal handles strictly in URL query / form-urlencoded values (keys cannot contain handles)."""
    out_pairs: list[tuple[str, str]] = []
    used: list[SealedCell] = []
    for k, v in query_pairs:
        if HANDLE_RE.search(k):
            raise GrammarBreakoutError(f"handle forbidden in URL query/form key: {k!r}")
        unsealed_v, cells = _unseal_string_value(v, slot, resolve)
        used.extend(cells)
        out_pairs.append((k, unsealed_v))
    return out_pairs, used
