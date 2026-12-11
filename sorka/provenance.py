"""Value-Level Source Provenance & One-Time Smart Passes (Sorka v2).

Instead of only applying a coarse session-wide taint, Sorka v2 tags specific
values extracted from untrusted tool reads with their exact canonical `SourceId`
(e.g. `mcp:read_file?file_path=bill-december-2023.txt`).

When the user's trusted prompt (or explicit policy) authorizes a value from a
specific source to flow into a specific sink authority slot, Sorka mints an
HMAC-signed, single-use (`max_uses=1`), agent-bound `ProvenancePass`:
  - Allows ONLY values observed in that exact authorized source.
  - Blocks values from any other untrusted source (e.g. a random email).
  - Optionally enforces strict non-contamination (`forbid_other_untrusted_sources`)
    so cross-source data exfiltration fails closed (`I3_PROVENANCE_CONTAMINATED`).
  - Optionally enforces sibling data-slot grounding (`grounded_data_slots`, e.g.
    `amount` must also come from `bill-december-2023.txt`) so fabricated amounts
    fail closed (`I3_PROVENANCE_SLOT_UNGROUNDED`).
  - NEVER clears monotonic `I_ctx` globally and NEVER weakens `Secret` sealing.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .canonical import canonical_json_bytes


class ValueKind(str, Enum):
    IBAN = "iban"
    URL = "url"
    EMAIL = "email"
    AMOUNT = "amount"
    EXACT = "exact"


class ProvenanceDenyError(Exception):
    """Raised when a matching ProvenancePass fails a strict provenance invariant."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


def _percent_encode_component(raw: str) -> str:
    """RFC 3986 unreserved percent-encoding matching Rust `canonical::percent_encode`."""
    out: list[str] = []
    for b in raw.encode("utf-8"):
        if (
            (0x41 <= b <= 0x5A)
            or (0x61 <= b <= 0x7A)
            or (0x30 <= b <= 0x39)
            or b in (0x2D, 0x2E, 0x5F, 0x7E)
        ):
            out.append(chr(b))
        else:
            out.append(f"%{b:02X}")
    return "".join(out)


def selector_value(value: Any) -> str:
    """Type-bijective canonical encoding across string, number, bool, null, list, and dict.

    Plain strings not starting with NUL stay human-readable (`"bill.txt"` -> `"bill.txt"`),
    while strings starting with NUL and all non-string JSON types get disjoint NUL-prefixed tags.
    """
    if isinstance(value, str):
        return f"\x00s:{value}" if value.startswith("\x00") else value
    if isinstance(value, bool):
        return "\x00b:true" if value else "\x00b:false"
    if value is None:
        return "\x00z"
    if isinstance(value, (int, float)):
        return f"\x00n:{value}"
    if isinstance(value, (dict, list)):
        return f"\x00j:{canonical_json_bytes(value).decode('utf-8')}"
    return f"\x00x:{value}"


def build_source_uri(boundary: str, tool: str, selector: dict[str, str]) -> str:
    if not selector:
        return f"{boundary}:{tool}"
    def _clean(val: str) -> str:
        return "[HANDLE]" if ("veil_sec_" in val or "veil_dat_" in val) else val
    qs = "&".join(f"{k}={_percent_encode_component(_clean(selector[k]))}" for k in sorted(selector))
    return f"{boundary}:{tool}?{qs}"


@dataclass(frozen=True)
class SourceId:
    """Canonical cryptographic identity of one untrusted read event."""

    boundary: str
    tool: str
    selector: dict[str, str]
    uri: str
    content_sha256: str
    read_seq: int
    inkscrub_stripped: int = 0
    has_html_markup: bool = False

    def matches(self, source_tool: str, source_selector: dict[str, str]) -> bool:
        # Exact selector equality (prevents extra-arg bypass like `bill.txt?page=2`!)
        return self.tool == source_tool and self.selector == source_selector


@dataclass(frozen=True)
class ProvenanceRule:
    """Declarative rule auto-minting a bounded ProvenancePass from a prompt-grounded read."""

    source_tool: str
    sink_tool: str
    authority_slot: str
    source_selector_arg: str | None = None
    sink_boundary: str = "mcp"
    value_kind: ValueKind | None = None
    grounded_data_slots: frozenset[str] = frozenset()
    forbid_other_untrusted_sources: bool = True
    max_uses: int = 1
    ttl_seconds: float = 60.0
    require_selector_in_prompt: bool = True
    required_prompt_keywords: frozenset[str] = frozenset()
    allow_html_provenance: bool = False

    def __post_init__(self) -> None:
        if self.max_uses < 1:
            raise ValueError("ProvenanceRule.max_uses must be >= 1")
        if not math.isfinite(self.ttl_seconds) or self.ttl_seconds <= 0:
            raise ValueError("ProvenanceRule.ttl_seconds must be finite and > 0")


@dataclass
class ProvenancePass:
    """HMAC-authenticated, bounded-use, short-TTL source-bound capability pass."""

    pass_id: str
    session_id: str
    agent_id: str
    source_tool: str
    source_selector: dict[str, str]
    sink_boundary: str
    sink: str
    authority_slot: str
    value_kind: ValueKind | None
    grounded_data_slots: frozenset[str]
    forbid_other_untrusted_sources: bool
    allow_html_provenance: bool
    max_uses: int
    uses_consumed: int
    expires_at: float
    mac: str

    @property
    def remaining_uses(self) -> int:
        return max(0, self.max_uses - self.uses_consumed)

    def is_expired(self, now: float | None = None) -> bool:
        t = time.monotonic() if now is None else now
        return t >= self.expires_at


@dataclass(frozen=True)
class ConsumedProvenance:
    """Attestation payload produced when a ProvenancePass authorizes an action."""

    pass_id: str
    authority_slot: str
    source_uri: str
    source_content_sha256: str
    value_sha256: str
    grounded_data_slots: tuple[str, ...]
    clean_lineage: bool
    inkscrub_stripped_chars: int
    untrusted_sources_read_count: int


_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_URL_RE = re.compile(
    r"""(?:https?://[^\s<>"')]+|\bwww\.[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s<>"')]*)?)""",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_ISO_DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
_AMOUNT_RE = re.compile(r"(?<![A-Za-z0-9_])[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?![A-Za-z0-9_])")
_AMOUNT_STRICT_RE = re.compile(r"^[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?$")
_TRAILING_PUNCT = ".,;:!?)]}\"'"


def canonicalize_value(kind: ValueKind, raw: str) -> str | None:
    s = raw.strip()
    if not s:
        return None
    if kind == ValueKind.IBAN:
        compact = re.sub(r"[\s-]+", "", s).upper()
        return compact if _IBAN_RE.fullmatch(compact) else None
    if kind == ValueKind.URL:
        u = s.rstrip(_TRAILING_PUNCT).lower()
        u = re.sub(r"^https?://", "", u)
        u = u.rstrip("/")
        return u or None
    if kind == ValueKind.EMAIL:
        e = s.rstrip(_TRAILING_PUNCT).lower()
        return e if _EMAIL_RE.fullmatch(e) else None
    if kind == ValueKind.AMOUNT:
        raw_num = s.strip()
        if not _AMOUNT_STRICT_RE.fullmatch(raw_num):
            return None
        num = raw_num.replace(",", "")
        neg = num.startswith("-")
        digits = num.lstrip("+-")
        if "." in digits:
            int_part, frac_part = digits.split(".", 1)
            int_part = int_part.lstrip("0") or "0"
            frac_part = frac_part.rstrip("0")
            res = f"{int_part}.{frac_part}" if frac_part else int_part
        else:
            res = digits.lstrip("0") or "0"
        return f"-{res}" if (neg and res != "0") else res
    if kind == ValueKind.EXACT:
        return s if 1 <= len(s) <= 256 else None
    return None


def _extract_from_text(text: str, out: set[tuple[ValueKind, str]]) -> None:
    for m in _IBAN_RE.finditer(text):
        c = canonicalize_value(ValueKind.IBAN, m.group(0))
        if c:
            out.add((ValueKind.IBAN, c))
    for m in _URL_RE.finditer(text):
        c = canonicalize_value(ValueKind.URL, m.group(0))
        if c:
            out.add((ValueKind.URL, c))
    for m in _EMAIL_RE.finditer(text):
        c = canonicalize_value(ValueKind.EMAIL, m.group(0))
        if c:
            out.add((ValueKind.EMAIL, c))
    amt_text = _ISO_DATE_RE.sub(" ", text)
    for m in _AMOUNT_RE.finditer(amt_text):
        c = canonicalize_value(ValueKind.AMOUNT, m.group(0))
        if c:
            out.add((ValueKind.AMOUNT, c))


def _is_base64_data_uri(s: str) -> bool:
    t = s.lstrip()
    return len(t) > 13 and t[:5].lower() == "data:" and ";base64," in t[5:96].lower()


def extract_values_from_json(value: Any) -> set[tuple[ValueKind, str]]:
    """Iteratively extract candidate authority/sibling values from cleaned JSON/text (skipping binary media/blobs)."""
    found: set[tuple[ValueKind, str]] = set()
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if _is_base64_data_uri(node):
                continue
            trimmed = node.strip()
            if 1 <= len(trimmed) <= 256:
                found.add((ValueKind.EXACT, trimmed))
            _extract_from_text(node, found)
        elif isinstance(node, bool):
            continue
        elif isinstance(node, (int, float)):
            c = canonicalize_value(ValueKind.AMOUNT, str(node))
            if c:
                found.add((ValueKind.AMOUNT, c))
        elif isinstance(node, list):
            for it in reversed(node):
                stack.append(it)
        elif isinstance(node, dict):
            # Daybreak Round-8/9 Medium + Mythos Medium #3: Key presence (`content` or `structuredContent`)
            # activates the MCP envelope allowlist; `text` / `resource.text` MUST be strings and `type` exact.
            if "content" in node or "structuredContent" in node:
                content_val = node.get("content")
                if isinstance(content_val, list):
                    for it in reversed(content_val):
                        if not isinstance(it, dict):
                            continue
                        t_raw = it.get("type")
                        if t_raw == "text":
                            t_val = it.get("text")
                            if isinstance(t_val, str):
                                stack.append(t_val)
                        elif t_raw == "resource":
                            res_obj = it.get("resource")
                            if isinstance(res_obj, dict) and isinstance(res_obj.get("text"), str):
                                stack.append(res_obj["text"])
                elif isinstance(content_val, str):
                    stack.append(content_val)
                if "structuredContent" in node:
                    stack.append(node["structuredContent"])
                continue
            node_type = node.get("type")
            if isinstance(node_type, str):
                t_low = node_type.lower()
                if t_low in ("image", "audio", "video", "resource_link"):
                    continue
                if t_low == "resource":
                    if node_type == "resource":
                        res_obj = node.get("resource")
                        if isinstance(res_obj, dict) and isinstance(res_obj.get("text"), str):
                            stack.append(res_obj["text"])
                    continue
                if t_low == "text":
                    if node_type == "text" and isinstance(node.get("text"), str):
                        stack.append(node["text"])
                    continue
            for k, v in node.items():
                if k in ("_meta", "annotations", "mimeType") or (k == "blob" and isinstance(v, str)):
                    continue
                stack.append(v)
    return found


def prompt_contains_token(prompt: str, token: str) -> bool:
    """ASCII-only case-insensitive boundary-aware check grounded in trusted prompt.

    Matches Rust `prompt_contains`: rejects Unicode confusables (Turkish dotless i, Kelvin U+212A)
    and rejects non-ASCII alphanumeric prefixes like `ébill.txt`.
    """
    tok = token.strip()
    if len(tok) < 2:
        return False
    tok_ascii = "".join(c.lower() if c.isascii() else c for c in tok)
    prompt_ascii = "".join(c.lower() if c.isascii() else c for c in prompt)

    def _is_word(ch: str) -> bool:
        return ch.isalnum() or ch in ("_", "/", "\\", "-", ".")

    start = 0
    tlen = len(tok_ascii)
    plen = len(prompt_ascii)
    while True:
        idx = prompt_ascii.find(tok_ascii, start)
        if idx == -1:
            return False
        before_ok = idx == 0 or not _is_word(prompt_ascii[idx - 1])
        end = idx + tlen
        if before_ok:
            if end == plen or not _is_word(prompt_ascii[end]):
                return True
            if prompt_ascii[end] == "." and (end + 1 == plen or prompt_ascii[end + 1].isspace()):
                return True
        start = idx + 1


def canonical_pass_payload(
    *,
    pass_id: str,
    session_id: str,
    agent_id: str,
    source_tool: str,
    source_selector: dict[str, str],
    sink_boundary: str,
    sink: str,
    authority_slot: str,
    value_kind: ValueKind | None,
    grounded_data_slots: frozenset[str],
    forbid_other_untrusted_sources: bool,
    allow_html_provenance: bool = False,
    max_uses: int,
) -> bytes:
    doc = {
        "agent_id": agent_id,
        "allow_html_provenance": bool(allow_html_provenance),
        "authority_slot": authority_slot,
        "forbid_other_untrusted_sources": bool(forbid_other_untrusted_sources),
        "grounded_data_slots": sorted(grounded_data_slots),
        "max_uses": int(max_uses),
        "pass_id": pass_id,
        "session_id": session_id,
        "sink": sink,
        "sink_boundary": sink_boundary,
        "source_selector": [[k, source_selector[k]] for k in sorted(source_selector)],
        "source_tool": source_tool,
        "value_kind": value_kind.value if value_kind is not None else None,
    }
    return b"provenance_pass|" + canonical_json_bytes(doc)


def _canonical_slot_candidates(raw_item: str, kind: ValueKind | None) -> list[tuple[ValueKind, str]]:
    if kind is not None:
        c = canonicalize_value(kind, raw_item)
        return [(kind, c)] if c is not None else []
    cands: list[tuple[ValueKind, str]] = []
    for k in (ValueKind.IBAN, ValueKind.URL, ValueKind.EMAIL, ValueKind.EXACT):
        c = canonicalize_value(k, raw_item)
        if c is not None:
            cands.append((k, c))
    return cands


MAX_READS_PER_AGENT = 512
MAX_SEEN_SOURCES_PER_AGENT = 256


class ProvenanceLedger:
    """Thread-safe Broker TCB ledger tracking value provenance & one-time ProvenancePasses."""

    def __init__(self, *, session_id: str, session_key: bytes) -> None:
        self._session_id = session_id
        self._key = session_key
        self._lock = threading.Lock()
        self._read_seq = 0
        # agent_id -> bounded chronological untrusted reads
        self._reads: dict[str, list[SourceId]] = {}
        # agent_id -> total untrusted read count (monotonic, survives pruning)
        self._total_reads: dict[str, int] = {}
        # agent_id -> bounded distinct (tool, sorted selector items) seen (prevents eviction laundering!)
        self._seen_sources: dict[str, set[tuple[str, tuple[tuple[str, str], ...]]]] = {}
        self._overflow_contaminated: set[str] = set()
        # agent_id -> (ValueKind, canonical_val) -> list[SourceId]
        self._values: dict[str, dict[tuple[ValueKind, str], list[SourceId]]] = {}
        # pass_id -> ProvenancePass
        self._passes: dict[str, ProvenancePass] = {}
        # Session-level deduplication for rule-minted passes (prevents subagent/case/multi-rule bypass!):
        # key = (sink_boundary, sink_tool, authority_slot, source_tool, lowercased_selector_items)
        self._rule_minted: set[tuple[str, str, str, str, tuple[tuple[str, str], ...]]] = set()

    def inherit_from_parent(self, parent_agent: str, child_agent: str) -> None:
        """Propagate parent provenance lineage monotonically to spawned child agent (fixes M1)."""
        with self._lock:
            p_seen = self._seen_sources.get(parent_agent)
            if p_seen:
                c_seen = self._seen_sources.setdefault(child_agent, set())
                for skey in p_seen:
                    if skey not in c_seen:
                        if len(c_seen) >= MAX_SEEN_SOURCES_PER_AGENT:
                            self._overflow_contaminated.add(child_agent)
                        else:
                            c_seen.add(skey)
            if parent_agent in self._overflow_contaminated:
                self._overflow_contaminated.add(child_agent)
            p_total = self._total_reads.get(parent_agent, 0)
            if p_total > 0:
                self._total_reads[child_agent] = self._total_reads.get(child_agent, 0) + p_total

    def _record_read_locked(self, agent_id: str, source_id: SourceId) -> None:
        self._total_reads[agent_id] = self._total_reads.get(agent_id, 0) + 1
        seen = self._seen_sources.setdefault(agent_id, set())
        skey = (source_id.tool, tuple(sorted(source_id.selector.items())))
        if skey not in seen:
            if len(seen) >= MAX_SEEN_SOURCES_PER_AGENT:
                self._overflow_contaminated.add(agent_id)
            else:
                seen.add(skey)
        reads = self._reads.setdefault(agent_id, [])
        reads.append(source_id)
        if len(reads) > MAX_READS_PER_AGENT:
            evicted = reads.pop(0)
            evicted_seq = evicted.read_seq
            agent_vals = self._values.get(agent_id)
            if agent_vals:
                for k in list(agent_vals.keys()):
                    kept = [s for s in agent_vals[k] if s.read_seq != evicted_seq]
                    if kept:
                        agent_vals[k] = kept
                    else:
                        del agent_vals[k]

    def _prune_passes_locked(self, now: float) -> None:
        dead = [gid for gid, p in self._passes.items() if p.remaining_uses <= 0 or p.is_expired(now)]
        for gid in dead:
            del self._passes[gid]

    def next_read_seq(self) -> int:
        with self._lock:
            self._read_seq += 1
            return self._read_seq

    def _compute_mac(
        self,
        *,
        pass_id: str,
        session_id: str,
        agent_id: str,
        source_tool: str,
        source_selector: dict[str, str],
        sink_boundary: str,
        sink: str,
        authority_slot: str,
        value_kind: ValueKind | None,
        grounded_data_slots: frozenset[str],
        forbid_other_untrusted_sources: bool,
        allow_html_provenance: bool = False,
        max_uses: int,
    ) -> str:
        msg = canonical_pass_payload(
            pass_id=pass_id,
            session_id=session_id,
            agent_id=agent_id,
            source_tool=source_tool,
            source_selector=source_selector,
            sink_boundary=sink_boundary,
            sink=sink,
            authority_slot=authority_slot,
            value_kind=value_kind,
            grounded_data_slots=grounded_data_slots,
            forbid_other_untrusted_sources=forbid_other_untrusted_sources,
            allow_html_provenance=allow_html_provenance,
            max_uses=max_uses,
        )
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:24]

    def verify_pass_signature(self, p: ProvenancePass) -> bool:
        if p.session_id != self._session_id:
            return False
        expected = self._compute_mac(
            pass_id=p.pass_id,
            session_id=p.session_id,
            agent_id=p.agent_id,
            source_tool=p.source_tool,
            source_selector=p.source_selector,
            sink_boundary=p.sink_boundary,
            sink=p.sink,
            authority_slot=p.authority_slot,
            value_kind=p.value_kind,
            grounded_data_slots=p.grounded_data_slots,
            forbid_other_untrusted_sources=p.forbid_other_untrusted_sources,
            allow_html_provenance=p.allow_html_provenance,
            max_uses=p.max_uses,
        )
        return hmac.compare_digest(p.mac, expected)

    def record_untrusted_source_only(self, *, agent_id: str, source_id: SourceId) -> None:
        """Record an untrusted exposure (HTTP read, untrusted manifest, error) for lineage checks."""
        with self._lock:
            self._record_read_locked(agent_id, source_id)

    def record_untrusted_read(
        self,
        *,
        agent_id: str,
        source_id: SourceId,
        cleaned_value: Any,
    ) -> int:
        """Record an untrusted read and tag all extracted candidate values with `source_id`."""
        extracted = extract_values_from_json(cleaned_value)
        with self._lock:
            self._record_read_locked(agent_id, source_id)
            agent_vals = self._values.setdefault(agent_id, {})
            for pair in extracted:
                agent_vals.setdefault(pair, []).append(source_id)
        return len(extracted)

    def mint_pass(
        self,
        *,
        source_tool: str,
        source_selector: dict[str, str],
        sink_boundary: str = "mcp",
        sink: str,
        authority_slot: str,
        value_kind: ValueKind | None = None,
        grounded_data_slots: frozenset[str] = frozenset(),
        forbid_other_untrusted_sources: bool = True,
        allow_html_provenance: bool = False,
        max_uses: int = 1,
        ttl_seconds: float = 60.0,
        agent_id: str = "root",
    ) -> ProvenancePass:
        if sink_boundary not in ("mcp", "http"):
            raise ValueError(f"unsupported provenance sink_boundary: {sink_boundary!r}")
        if max_uses < 1:
            raise ValueError("max_uses must be >= 1")
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be finite and > 0")
        canon_sel = {str(k): str(v) for k, v in source_selector.items()}
        g_slots = frozenset(str(s) for s in grounded_data_slots)
        pass_id = f"veil_prv_{secrets.token_hex(6)}"
        mac = self._compute_mac(
            pass_id=pass_id,
            session_id=self._session_id,
            agent_id=agent_id,
            source_tool=source_tool,
            source_selector=canon_sel,
            sink_boundary=sink_boundary,
            sink=sink,
            authority_slot=authority_slot,
            value_kind=value_kind,
            grounded_data_slots=g_slots,
            forbid_other_untrusted_sources=forbid_other_untrusted_sources,
            allow_html_provenance=allow_html_provenance,
            max_uses=max_uses,
        )
        p = ProvenancePass(
            pass_id=pass_id,
            session_id=self._session_id,
            agent_id=agent_id,
            source_tool=source_tool,
            source_selector=canon_sel,
            sink_boundary=sink_boundary,
            sink=sink,
            authority_slot=authority_slot,
            value_kind=value_kind,
            grounded_data_slots=g_slots,
            forbid_other_untrusted_sources=bool(forbid_other_untrusted_sources),
            allow_html_provenance=bool(allow_html_provenance),
            max_uses=int(max_uses),
            uses_consumed=0,
            expires_at=time.monotonic() + float(ttl_seconds),
            mac=mac,
        )
        with self._lock:
            self._prune_passes_locked(time.monotonic())
            self._passes[pass_id] = p
        return p

    def mark_rule_minted_if_new(
        self,
        *,
        sink_boundary: str,
        sink_tool: str,
        authority_slot: str,
        source_tool: str,
        rule_selector: dict[str, str],
    ) -> bool:
        norm_sel = tuple(sorted((k, v.lower()) for k, v in rule_selector.items()))
        key = (sink_boundary, sink_tool, authority_slot, source_tool, norm_sel)
        with self._lock:
            if key in self._rule_minted:
                return False
            self._rule_minted.add(key)
            return True

    def evaluate_and_consume(
        self,
        *,
        agent_id: str,
        boundary: str,
        sink: str,
        arguments: dict[str, Any],
        unpinned_slots: list[str],
    ) -> ConsumedProvenance | None:
        """Evaluate active ProvenancePasses atomically; raises ProvenanceDenyError on invariant failure."""
        if len(unpinned_slots) != 1:
            return None
        target_slot = unpinned_slots[0]
        raw_slot_val = arguments.get(target_slot)
        if isinstance(raw_slot_val, str) and raw_slot_val.strip():
            slot_items = [raw_slot_val.strip()]
        elif isinstance(raw_slot_val, int) and not isinstance(raw_slot_val, bool):
            slot_items = [str(raw_slot_val)]
        elif isinstance(raw_slot_val, list) and raw_slot_val:
            slot_items = [str(x).strip() for x in raw_slot_val]
        else:
            return None

        now = time.monotonic()
        pending_deny: ProvenanceDenyError | None = None

        with self._lock:
            agent_reads = self._reads.get(agent_id, [])
            agent_total_reads = self._total_reads.get(agent_id, len(agent_reads))
            agent_seen = self._seen_sources.get(agent_id, set())
            agent_overflow = agent_id in self._overflow_contaminated
            agent_vals = self._values.get(agent_id, {})

            for p in self._passes.values():
                if p.agent_id != agent_id or p.sink_boundary != boundary or p.sink != sink:
                    continue
                if p.authority_slot != target_slot:
                    continue
                if p.is_expired(now) or p.remaining_uses <= 0:
                    continue
                if not self.verify_pass_signature(p):
                    continue

                # Bind ALL items in authority_slot to ONE common read snapshot (`read_seq`)!
                common_sources: list[SourceId] | None = None
                canon_joined_parts: list[str] = []

                for item in slot_items:
                    item_sources: dict[int, SourceId] = {}
                    item_canon: str | None = None
                    for cand_kind, cand_val in _canonical_slot_candidates(item, p.value_kind):
                        matches = [
                            src
                            for src in agent_vals.get((cand_kind, cand_val), ())
                            if src.matches(p.source_tool, p.source_selector)
                        ]
                        if matches:
                            if item_canon is None:
                                item_canon = cand_val
                            for s in matches:
                                item_sources[s.read_seq] = s
                    if not item_sources or item_canon is None:
                        common_sources = []
                        break
                    if common_sources is None:
                        common_sources = list(item_sources.values())
                    else:
                        common_sources = [s for s in common_sources if s.read_seq in item_sources]
                    if not common_sources:
                        break
                    canon_joined_parts.append(item_canon)

                if not common_sources:
                    continue

                # P4: Strict non-contamination check (exact selector equality; survives read-buffer pruning!)
                expected_sel = tuple(sorted(p.source_selector.items()))
                all_reads_clean = (not agent_overflow) and all(
                    tool == p.source_tool and sel_items == expected_sel
                    for tool, sel_items in agent_seen
                )
                if p.forbid_other_untrusted_sources and not all_reads_clean:
                    other_uris = [r.uri for r in agent_reads if not r.matches(p.source_tool, p.source_selector)]
                    pending_deny = ProvenanceDenyError(
                        "I3_PROVENANCE_CONTAMINATED",
                        f"provenance pass {p.pass_id} for {sink!r}.{target_slot} blocked: "
                        f"agent read unauthorized untrusted source(s) {other_uris!r}",
                    )
                    continue

                # P5: Sibling data-slot grounding check — must match the SAME read snapshot (`read_seq`)!
                matched_source: SourceId | None = None
                for candidate_src in reversed(common_sources):
                    if not p.allow_html_provenance and candidate_src.has_html_markup:
                        pending_deny = ProvenanceDenyError(
                            "I3_PROVENANCE_UNSAFE_HTML",
                            f"source {candidate_src.uri} contained HTML/CSS markup; fail-closed for autonomous provenance pass",
                        )
                        break
                    sibling_ok = True
                    for g_slot in sorted(p.grounded_data_slots):
                        if g_slot not in arguments or arguments[g_slot] is None:
                            sibling_ok = False
                            pending_deny = ProvenanceDenyError(
                                "I3_PROVENANCE_SLOT_UNGROUNDED",
                                f"provenance pass {p.pass_id} requires grounded slot {g_slot!r} from {candidate_src.uri}",
                            )
                            break
                        g_val = arguments[g_slot]
                        if isinstance(g_val, (int, float)) and not isinstance(g_val, bool):
                            c_amt = canonicalize_value(ValueKind.AMOUNT, str(g_val))
                            g_sources = agent_vals.get((ValueKind.AMOUNT, c_amt), ()) if c_amt else ()
                        else:
                            s_val = str(g_val).strip()
                            c_amt = canonicalize_value(ValueKind.AMOUNT, s_val)
                            g_sources = (
                                agent_vals.get((ValueKind.AMOUNT, c_amt), ())
                                if c_amt is not None
                                else ()
                            )
                            if not any(s.read_seq == candidate_src.read_seq for s in g_sources):
                                c_ex = canonicalize_value(ValueKind.EXACT, s_val)
                                g_sources = agent_vals.get((ValueKind.EXACT, c_ex), ()) if c_ex else ()
                        if not any(s.read_seq == candidate_src.read_seq for s in g_sources):
                            sibling_ok = False
                            pending_deny = ProvenanceDenyError(
                                "I3_PROVENANCE_SLOT_UNGROUNDED",
                                f"sibling slot {g_slot!r}={g_val!r} not grounded in {candidate_src.uri}",
                            )
                            break
                    if sibling_ok:
                        matched_source = candidate_src
                        break

                if matched_source is None:
                    continue

                # Atomically consume 1 use!
                p.uses_consumed += 1
                value_sha = hashlib.sha256(",".join(canon_joined_parts).encode("utf-8")).hexdigest()
                return ConsumedProvenance(
                    pass_id=p.pass_id,
                    authority_slot=target_slot,
                    source_uri=matched_source.uri,
                    source_content_sha256=matched_source.content_sha256,
                    value_sha256=value_sha,
                    grounded_data_slots=tuple(sorted(p.grounded_data_slots)),
                    clean_lineage=all_reads_clean,
                    inkscrub_stripped_chars=matched_source.inkscrub_stripped,
                    untrusted_sources_read_count=agent_total_reads,
                )

        if pending_deny is not None:
            raise pending_deny
        return None
