"""Cryptographically Scoped Step-Up Endorsements (VeilCap v0.5, SUDP/Prudentia-inspired).

When `I_ctx == UNTRUSTED` and an agent attempts a consequential action on an unpinned Authority Slot,
a Scoped Endorsement Grant authorizes ONLY the exact `(session_id, boundary, sink, canonical_authority_slots)`
tuple for bounded `max_uses` and short `ttl_seconds`, signed with the Broker's session HMAC key.

Security invariants preserved:
  - NEVER clears `I_ctx` globally (`I_ctx` remains monotonically `UNTRUSTED`).
  - NEVER unseals `Secret` cells to unauthorized sinks or non-secret slots.
  - Replay past `max_uses` or `expires_at` fails closed atomically under a lock.
  - Any mutation of sink, HTTP method, path, or MCP authority slot invalidates the grant.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .lattice import Integrity, ScopePredicate


class EndorsementError(Exception):
    """Raised when an endorsement grant is forged, expired, exhausted, or mismatched."""


@dataclass(frozen=True)
class EndorsementRequest:
    """Canonical authority-slot endorsement prompt presented to a user or approval callback."""

    boundary: str  # "mcp" | "http"
    sink: str  # MCP tool name or canonical HTTP host:port
    authority_slots: dict[str, str]  # Exact canonical authority slot values
    context_integrity: Integrity
    reason: str
    requested_data_clearance: frozenset[str] = frozenset()
    agent_id: str = "root"


@dataclass
class EndorsementGrant:
    """HMAC-authenticated, bounded-use, short-TTL authority grant bound strictly to one session, principal & target."""

    grant_id: str
    session_id: str
    boundary: str
    sink: str
    authority_slots: dict[str, str]
    mac: str
    expires_at: float  # time.monotonic() deadline
    max_uses: int = 1
    uses_consumed: int = 0
    scope: ScopePredicate | None = None
    # Explicit opt-in if human authorizes confidential DATA flow (NEVER Secret!) to this endorsed target
    allow_data_clearance: bool = False
    # Principal binding (fixes R3-10): grant minted for agent A can NEVER be consumed by subagent B!
    agent_id: str = "root"

    @property
    def remaining_uses(self) -> int:
        return max(0, self.max_uses - self.uses_consumed)

    def is_expired(self, now: float | None = None) -> bool:
        t = time.monotonic() if now is None else now
        return t >= self.expires_at


EndorsementCallback = Callable[[EndorsementRequest], bool | dict[str, Any] | EndorsementGrant | None]


def canonical_authority_payload(
    *,
    grant_id: str,
    session_id: str,
    boundary: str,
    sink: str,
    authority_slots: dict[str, str],
    max_uses: int,
    allow_data_clearance: bool,
    agent_id: str = "root",
) -> bytes:
    """Deterministic canonical encoding signed under the Broker's session HMAC key."""
    doc = {
        "grant_id": grant_id,
        "session_id": session_id,
        "agent_id": agent_id,
        "boundary": boundary,
        "sink": sink,
        "authority_slots": [[k, authority_slots[k]] for k in sorted(authority_slots)],
        "max_uses": int(max_uses),
        "allow_data_clearance": bool(allow_data_clearance),
    }
    return b"endorse|" + json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class EndorsementLedger:
    """Thread-safe Broker TCB ledger for minting, verifying, and atomically consuming Scoped Endorsements."""

    def __init__(self, *, session_id: str, session_key: bytes) -> None:
        self._session_id = session_id
        self._key = session_key
        self._lock = threading.Lock()
        self._grants: dict[str, EndorsementGrant] = {}

    def _compute_mac(
        self,
        *,
        grant_id: str,
        session_id: str,
        boundary: str,
        sink: str,
        authority_slots: dict[str, str],
        max_uses: int,
        allow_data_clearance: bool,
        agent_id: str = "root",
    ) -> str:
        msg = canonical_authority_payload(
            grant_id=grant_id,
            session_id=session_id,
            boundary=boundary,
            sink=sink,
            authority_slots=authority_slots,
            max_uses=max_uses,
            allow_data_clearance=allow_data_clearance,
            agent_id=agent_id,
        )
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:24]

    def mint(
        self,
        *,
        boundary: str,
        sink: str,
        authority_slots: dict[str, str],
        max_uses: int = 1,
        ttl_seconds: float = 60.0,
        scope: ScopePredicate | None = None,
        allow_data_clearance: bool = False,
        agent_id: str = "root",
    ) -> EndorsementGrant:
        """Mint and register a new HMAC-signed Scoped Endorsement Grant inside the Broker TCB."""
        if boundary not in ("mcp", "http"):
            raise ValueError(f"unsupported endorsement boundary: {boundary!r}")
        if max_uses < 1:
            raise ValueError("max_uses must be >= 1")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        canon_slots = {str(k): str(v) for k, v in authority_slots.items()}
        grant_id = f"veil_end_{secrets.token_hex(6)}"
        mac = self._compute_mac(
            grant_id=grant_id,
            session_id=self._session_id,
            boundary=boundary,
            sink=sink,
            authority_slots=canon_slots,
            max_uses=max_uses,
            allow_data_clearance=allow_data_clearance,
            agent_id=agent_id,
        )
        grant = EndorsementGrant(
            grant_id=grant_id,
            session_id=self._session_id,
            boundary=boundary,
            sink=sink,
            authority_slots=canon_slots,
            mac=mac,
            expires_at=time.monotonic() + float(ttl_seconds),
            max_uses=int(max_uses),
            uses_consumed=0,
            scope=scope,
            allow_data_clearance=bool(allow_data_clearance),
            agent_id=agent_id,
        )
        with self._lock:
            self._grants[grant_id] = grant
        return grant

    def verify_grant_signature(self, grant: EndorsementGrant) -> bool:
        """Verify grant HMAC, session binding, and principal binding in constant time."""
        if grant.session_id != self._session_id:
            return False
        expected = self._compute_mac(
            grant_id=grant.grant_id,
            session_id=grant.session_id,
            boundary=grant.boundary,
            sink=grant.sink,
            authority_slots=grant.authority_slots,
            max_uses=grant.max_uses,
            allow_data_clearance=grant.allow_data_clearance,
            agent_id=grant.agent_id,
        )
        return hmac.compare_digest(grant.mac, expected)

    def _matches(
        self,
        grant: EndorsementGrant,
        *,
        boundary: str,
        sink: str,
        authority_slots: dict[str, str],
        http_context: tuple[str, int, str, str] | tuple[str, int, str, str, str] | None = None,
        agent_id: str = "root",
    ) -> bool:
        if grant.agent_id != agent_id:
            return False
        if grant.boundary != boundary or grant.sink != sink:
            return False
        if boundary == "http":
            # Always bind canonical query (defaulting omitted query to "" so ?exfil=... is NEVER smuggled!)
            # and bind scheme whenever explicitly specified on the grant (all callback-minted grants bind scheme).
            g_slots = dict(grant.authority_slots)
            g_slots.setdefault("query", "")
            req_slots = dict(authority_slots)
            req_slots.setdefault("query", "")
            if "scheme" not in g_slots and "scheme" in req_slots:
                req_slots.pop("scheme")
            if g_slots != req_slots:
                return False
        elif grant.authority_slots != authority_slots:
            return False
        if grant.scope is not None:
            if boundary == "mcp":
                ok, _ = grant.scope.matches_mcp(sink_name=sink, slot="mcp:authority")
                if not ok:
                    return False
            elif boundary == "http" and http_context is not None:
                if len(http_context) == 5:
                    host, port, norm_path, method, scheme = http_context
                else:
                    host, port, norm_path, method = http_context
                    scheme = None
                ok, _ = grant.scope.matches_http(
                    host=host,
                    port=port,
                    normalized_path=norm_path,
                    method=method,
                    slot="http:authority",
                    scheme=scheme,
                )
                if not ok:
                    return False
        return True

    def consume_matching(
        self,
        *,
        boundary: str,
        sink: str,
        authority_slots: dict[str, str],
        http_context: tuple[str, int, str, str] | tuple[str, int, str, str, str] | None = None,
        agent_id: str = "root",
    ) -> EndorsementGrant | None:
        """Atomically locate, verify, and consume 1 use of a matching active EndorsementGrant."""
        now = time.monotonic()
        with self._lock:
            for gid, grant in list(self._grants.items()):
                if grant.is_expired(now) or grant.remaining_uses <= 0:
                    continue
                if not self.verify_grant_signature(grant):
                    continue
                if self._matches(
                    grant,
                    boundary=boundary,
                    sink=sink,
                    authority_slots=authority_slots,
                    http_context=http_context,
                    agent_id=agent_id,
                ):
                    grant.uses_consumed += 1
                    return grant
        return None

    def revoke(self, grant_id: str) -> bool:
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None:
                return False
            grant.uses_consumed = grant.max_uses
            return True


def interactive_cli_endorser(req: EndorsementRequest) -> bool:
    """Interactive terminal step-up approval prompt (`--endorse interactive`). Fails closed on non-TTY/EOF."""
    if not sys.stdin.isatty():
        return False
    print(
        f"\n[VeilCap Step-Up Endorsement Required]\n"
        f"  Boundary : {req.boundary}\n"
        f"  Sink     : {req.sink}\n"
        f"  Authority: {json.dumps(req.authority_slots, sort_keys=True)}\n"
        f"  I_ctx    : {req.context_integrity.name}\n"
        f"  Reason   : {req.reason}\n"
        f"Approve SINGLE-USE grant for this exact target? [y/N]: ",
        end="",
        file=sys.stderr,
        flush=True,
    )
    try:
        answer = input().strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")
