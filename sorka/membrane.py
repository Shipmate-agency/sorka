"""Core VeilCap v0.3 Trusted Membrane: enforces Invariants I1-I6 across MCP JSON-RPC and HTTP."""

from __future__ import annotations

import gzip
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .audit import AuditLedger
from .canonical import (
    CanonicalParseError,
    CanonicalURL,
    GrammarBreakoutError,
    canonical_json_bytes,
    canonicalize_headers,
    canonicalize_hostname,
    normalize_to_json_ast,
    parse_canonical_json,
    parse_canonical_url,
    unseal_http_header_value,
    unseal_json_ast,
    unseal_query_pairs,
    validate_header_name_value,
)
from .endorse import EndorsementCallback, EndorsementGrant, EndorsementLedger, EndorsementRequest
from .inkscrub import has_html_vectors, scrub_json_value, scrub_untrusted_text
from .lattice import (
    CellKind,
    Integrity,
    Label,
    Policy,
    ScopePredicate,
    SinkSpec,
    _path_has_prefix,
)
from .provenance import (
    ConsumedProvenance,
    ProvenanceDenyError,
    ProvenanceLedger,
    ProvenancePass,
    SourceId,
    ValueKind,
    build_source_uri,
    prompt_contains_token,
    selector_value,
)
from .reflection import (
    _build_needle_map,
    _contains_reflection,
    seal_response_form,
    seal_response_object,
    seal_response_text,
)
from .store import (
    DEFAULT_AGENT_ID,
    HANDLE_RE,
    DelegationError,
    HandleVerificationError,
    OracleBudgetError,
    SealedCell,
    SealedStore,
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_METADATA_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)


def _is_metadata_or_link_local(host: str) -> bool:
    """Return True if host is a cloud metadata endpoint or link-local SSRF address (R4-08)."""
    h = host.strip().strip("[]").lower().rstrip(".")
    if h in _METADATA_HOSTNAMES or h.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    # Rust parity (src/broker.rs is_metadata_or_link_local): 0.0.0.0/8 and Alibaba 100.100.100.200 too.
    return (
        ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or str(ip) in ("fd00:ec2::254", "100.100.100.200")
        or (ip.version == 4 and ip.packed[0] == 0)
    )


def _resolves_to_metadata(host: str, port: int) -> bool:
    """Check every resolved address, failing closed if DNS resolution fails or returns no addresses."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return True  # fail-closed: cannot verify host is non-metadata/non-link-local
    if not infos:
        return True
    # shortcut: urllib re-resolves before connecting (rebinding TOCTOU); pin the checked IP like Rust if that matters.
    return any(_is_metadata_or_link_local(str(info[4][0])) for info in infos)


_ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_BODY_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
MAX_UPSTREAM_RESPONSE_BYTES = 20 * 1024 * 1024  # 20 MiB upstream response cap (matches src/broker.rs)
_MAX_DECOMPRESSED_BYTES = 20 * 1024 * 1024  # 20 MiB decompression-bomb cap (matches src/broker.rs)
_MAX_GZIP_MEMBERS = 64
_GZIP_INPUT_CHUNK_BYTES = 65536
_UPSTREAM_READ_CHUNK_BYTES = 65536
_MAX_RESPONSE_HEADERS = 256
_MAX_RESPONSE_HEADER_BYTES = 65536
_SINGLETON_RESPONSE_HEADERS = frozenset(
    {
        "content-length",
        "transfer-encoding",
        "content-encoding",
        "content-type",
        "location",
        "content-range",
    }
)
_STRIPPED_RESPONSE_HEADERS = frozenset(
    {
        "transfer-encoding",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "upgrade",
        "content-encoding",
    }
)


class _ResponseHeadersDict(dict):
    """Case-deduplicated dict of I5-inspected response headers preserving ordered multi-header pairs."""

    def __init__(self) -> None:
        super().__init__()
        self.raw_pairs: list[tuple[str, str]] = []


class VeilCapError(Exception):
    """Structured fail-closed security violation raised by the VeilCap membrane."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic 3xx redirect following inside the Broker TCB (fixes R1-06).

    Any 3xx response is returned (with reflection-quarantined headers) to untrusted plane U,
    forcing follow-up requests to re-enter full VeilCap policy mediation.
    """

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return None


@dataclass
class MCPServerBinding:
    server_id: str
    list_tools: Callable[[], list[dict[str, Any]]]
    call_tool: Callable[[str, dict[str, Any]], Any]
    trusted_manifest: bool = True


@dataclass
class AuditEvent:
    boundary: str
    target: str
    decision: str
    code: str
    detail: str


class VeilCapBroker:
    """Trusted Computing Base (TCB) broker mediating all interactions of untrusted plane U."""

    def __init__(
        self,
        policy: Policy,
        session_id: str | None = None,
        *,
        upstream_cafile: str | Path | None = None,
        endorsement_handler: EndorsementCallback | None = None,
        audit_signing_key: bytes | None = None,
    ) -> None:
        self.policy = policy
        self._lock = threading.RLock()
        self.store = SealedStore(session_id=session_id)
        self._agent_integrity: dict[str, Integrity] = {DEFAULT_AGENT_ID: Integrity.TRUSTED}
        self.audit_log: list[AuditEvent] = []
        self.audit_ledger = AuditLedger(
            session_id=self.store.session_id,
            signing_key=audit_signing_key,
            secret_values_provider=self._secret_values_for_audit_scrub,
        )
        self.upstream_cafile: str | None = str(upstream_cafile) if upstream_cafile is not None else None
        self.endorsements = EndorsementLedger(session_id=self.store.session_id, session_key=self.store._key)
        self._endorsement_handler: EndorsementCallback | None = endorsement_handler
        self.provenance = ProvenanceLedger(session_id=self.store.session_id, session_key=self.store._key)
        self._trusted_prompt: str | None = policy.trusted_prompt

        # Invariant I6: Full-manifest cryptographic MCP tool pinning (fixes R1-07)
        # tool_name -> (server_id, pinned_sha256_digest)
        self._pinned_tools: dict[str, tuple[str, str]] = {}
        # server_id -> sha256(canonical_json(sorted_tools))
        self._pinned_manifests: dict[str, str] = {}
        self._servers: dict[str, MCPServerBinding] = {}
        self._host_resolution_cache: dict[tuple[str, int], str] = {}
        # Verified TLS 1.2+ upstream SSL context (fails closed on untrusted/mismatched upstream certs!)
        self._upstream_ssl_ctx = ssl.create_default_context(cafile=self.upstream_cafile)
        self._upstream_ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._upstream_ssl_ctx.verify_mode = ssl.CERT_REQUIRED
        self._upstream_ssl_ctx.check_hostname = True
        # Pre-built non-redirecting, proxy-bypassing opener for Broker upstream calls
        self._http_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=self._upstream_ssl_ctx),
        )

    @property
    def context_integrity(self) -> Integrity:
        with self._lock:
            return self._agent_integrity.get(DEFAULT_AGENT_ID, Integrity.TRUSTED)

    @context_integrity.setter
    def context_integrity(self, value: Integrity) -> None:
        with self._lock:
            self._agent_integrity[DEFAULT_AGENT_ID] = value

    def get_agent_integrity(self, agent_id: str = DEFAULT_AGENT_ID) -> Integrity:
        with self._lock:
            return self._agent_integrity.get(agent_id, Integrity.TRUSTED)

    def _secret_values_for_audit_scrub(self) -> list[bytes]:
        # Scrub ALL confidential cells (both SECRET and confidential DATA) from audit ledgers/receipts (R4-03)
        return [
            c.value
            for c in self.store.all_cells()
            if c.kind == CellKind.SECRET or bool(c.label.confidentiality)
        ]

    def export_receipt(
        self,
        receipt_path: str | Path,
        *,
        ledger_path: str | Path | None = None,
        html_path: str | Path | None = None,
        key_path: str | Path | None = None,
    ) -> dict[str, Path]:
        """Export signed JSON receipt, printable HTML summary, hash-chained JSONL ledger, and key file."""
        with self._lock:
            any_untrusted = any(i == Integrity.UNTRUSTED for i in self._agent_integrity.values())
        return self.audit_ledger.export_receipt_bundle(
            receipt_path,
            profile=self.policy.profile.value,
            final_context_integrity="UNTRUSTED" if any_untrusted else "TRUSTED",
            ledger_path=ledger_path,
            html_path=html_path,
            key_path=key_path,
        )

    def _taint_agent(self, agent_id: str, integrity: Integrity) -> None:
        with self._lock:
            cur = self._agent_integrity.get(agent_id, Integrity.TRUSTED)
            new_val = cur.meet(integrity)
            self._agent_integrity[agent_id] = new_val
            changed = new_val != cur and new_val == Integrity.UNTRUSTED
        if changed:
            self.audit_ledger.append(
                event_type="BIBA_TAINT",
                boundary="membrane",
                target=agent_id,
                decision="TAINT",
                code="I3_BIBA_TAINT",
                detail=f"agent={agent_id} transitioned {cur.name}->{new_val.name}",
                agent_id=agent_id,
                meta={"from": cur.name, "to": new_val.name},
            )

    @property
    def endorsement_callback(self) -> EndorsementCallback | None:
        return self._endorsement_handler

    @endorsement_callback.setter
    def endorsement_callback(self, handler: EndorsementCallback | None) -> None:
        self._endorsement_handler = handler

    def for_agent(self, agent_id: str) -> "SubagentSession":
        """Return a principal-bound SubagentSession view enforcing agent_id across MCP, HTTP, and delegation."""
        return SubagentSession(self, agent_id)

    def spawn_agent(self, parent_agent: str, child_agent: str) -> "SubagentSession":
        """Spawn a child subagent inheriting its parent's monotonic integrity and provenance lineage."""
        parent_integ = self.get_agent_integrity(parent_agent)
        self._taint_agent(child_agent, parent_integ)
        self.provenance.inherit_from_parent(parent_agent, child_agent)
        return SubagentSession(self, child_agent)

    # ------------------------------------------------------------------
    # v0.6 Cross-Agent Cryptographic Handle Attenuation & Revocation
    # ------------------------------------------------------------------

    def delegate_handle(
        self,
        parent_handle: str,
        *,
        from_agent: str = DEFAULT_AGENT_ID,
        to_agent: str,
        requested_scope: ScopePredicate | None = None,
        extra_confidentiality: frozenset[str] = frozenset(),
        requested_confidentiality: frozenset[str] | None = None,
        requested_kind: CellKind | None = None,
        max_uses: int | None = None,
        ttl_seconds: float | None = None,
        max_depth: int | None = None,
        oracle_budget_bits: int | None = None,
    ) -> str:
        """Mint an attenuated child handle from `from_agent` to `to_agent` with confused-deputy defense."""
        with self._lock:
            from_integ = self.get_agent_integrity(from_agent)
            try:
                parent_cell = self.store.verify_and_get(parent_handle, agent_id=from_agent)
            except HandleVerificationError as exc:
                self._deny("delegate", f"{from_agent}->{to_agent}", "I1_INVALID_HANDLE", str(exc))
            except DelegationError as exc:
                self._deny("delegate", f"{from_agent}->{to_agent}", exc.code, exc.message)

            # Confused-deputy defense: an UNTRUSTED agent cannot delegate Secret credentials to another agent!
            if from_integ == Integrity.UNTRUSTED and parent_cell.kind == CellKind.SECRET:
                self._deny(
                    "delegate",
                    f"{from_agent}->{to_agent}",
                    "I7_UNTRUSTED_SECRET_DELEGATION",
                    f"untrusted agent {from_agent!r} cannot delegate Secret handle to {to_agent!r}",
                )

            try:
                child = self.store.delegate(
                    parent_handle,
                    from_agent=from_agent,
                    to_agent=to_agent,
                    requested_scope=requested_scope,
                    extra_confidentiality=extra_confidentiality,
                    requested_confidentiality=requested_confidentiality,
                    requested_kind=requested_kind,
                    max_uses=max_uses,
                    ttl_seconds=ttl_seconds,
                    max_depth=max_depth,
                    oracle_budget_bits=oracle_budget_bits,
                    context_integrity=from_integ,
                )
            except HandleVerificationError as exc:
                self._deny("delegate", f"{from_agent}->{to_agent}", "I1_INVALID_HANDLE", str(exc))
            except DelegationError as exc:
                self._deny("delegate", f"{from_agent}->{to_agent}", exc.code, exc.message)

            # Monotonic Biba propagation onto newly spawned/downward subagents prevents confused-deputy
            # laundering (MA-07), while NEVER allowing an UNTRUSTED non-root peer to unilaterally push-taint
            # an already-existing TRUSTED principal (root OR peer coordinator, fixes R3-08 & R4-12!).
            to_existing_trusted = (
                to_agent in self._agent_integrity and self._agent_integrity[to_agent] == Integrity.TRUSTED
            )
            if from_integ == Integrity.UNTRUSTED and not (
                from_agent != DEFAULT_AGENT_ID and to_existing_trusted
            ):
                self._taint_agent(to_agent, Integrity.UNTRUSTED)

        self._record(
            "delegate",
            f"{from_agent}->{to_agent}",
            "DELEGATE",
            "I7_ATTENUATED",
            f"parent={parent_cell.cell_id} child={child.cell_id} depth={child.delegation_depth} "
            f"max_uses={child.max_uses} I_from={from_integ.name}",
        )
        return child.handle

    def revoke_handle(self, handle: str, *, agent_id: str = DEFAULT_AGENT_ID) -> int:
        """Revoke a handle and cascade-revoke all transitive child handles."""
        try:
            count = self.store.revoke(handle, by_agent=agent_id)
        except HandleVerificationError as exc:
            self._deny("delegate", agent_id, "I1_INVALID_HANDLE", str(exc))
        except DelegationError as exc:
            self._deny("delegate", agent_id, exc.code, exc.message)
        self._record("delegate", agent_id, "REVOKE", "I7_REVOKED", f"revoked_count={count}")
        return count

    @staticmethod
    def _parse_scope_dict(scope_dict: dict[str, Any] | None) -> ScopePredicate | None:
        if scope_dict is None:
            return None
        if not isinstance(scope_dict, dict):
            raise VeilCapError("I4_INVALID_ARGS", "scope must be a JSON object")
        allowed_keys = {
            "allowed_hosts",
            "allowed_ports",
            "allowed_path_prefixes",
            "allowed_methods",
            "allowed_schemes",
            "allowed_sinks",
            "allowed_slots",
            "allow_http",
            "allow_mcp",
        }
        unknown = set(scope_dict.keys()) - allowed_keys
        if unknown:
            raise VeilCapError("I4_INVALID_ARGS", f"unknown scope keys: {sorted(unknown)}")
        return ScopePredicate(
            allowed_hosts=frozenset(str(x) for x in scope_dict["allowed_hosts"])
            if "allowed_hosts" in scope_dict and scope_dict["allowed_hosts"] is not None
            else None,
            allowed_ports=frozenset(int(x) for x in scope_dict["allowed_ports"])
            if "allowed_ports" in scope_dict and scope_dict["allowed_ports"] is not None
            else None,
            allowed_path_prefixes=tuple(str(x) for x in scope_dict["allowed_path_prefixes"])
            if "allowed_path_prefixes" in scope_dict and scope_dict["allowed_path_prefixes"] is not None
            else None,
            allowed_methods=frozenset(str(x) for x in scope_dict["allowed_methods"])
            if "allowed_methods" in scope_dict and scope_dict["allowed_methods"] is not None
            else None,
            allowed_schemes=frozenset(str(x).lower() for x in scope_dict["allowed_schemes"])
            if "allowed_schemes" in scope_dict and scope_dict["allowed_schemes"] is not None
            else None,
            allowed_sinks=frozenset(str(x) for x in scope_dict["allowed_sinks"])
            if "allowed_sinks" in scope_dict and scope_dict["allowed_sinks"] is not None
            else None,
            allowed_slots=frozenset(str(x) for x in scope_dict["allowed_slots"])
            if "allowed_slots" in scope_dict and scope_dict["allowed_slots"] is not None
            else None,
            allow_http=scope_dict.get("allow_http"),
            allow_mcp=scope_dict.get("allow_mcp"),
        )

    def _record(
        self,
        boundary: str,
        target: str,
        decision: str,
        code: str,
        detail: str,
        *,
        event_type: str | None = None,
        agent_id: str = DEFAULT_AGENT_ID,
        meta: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            self.audit_log.append(
                AuditEvent(boundary=boundary, target=target, decision=decision, code=code, detail=detail)
            )
        if event_type is None:
            if decision == "DENY":
                event_type = "MCP_RUGPULL_BLOCK" if code in ("I6_SCHEMA_RUGPULL", "I6_MANIFEST_MISMATCH", "I6_TOOL_VANISHED") else "DENY"
            elif decision == "ALLOW_ENDORSED":
                event_type = "ALLOW_ENDORSED"
            elif decision == "ALLOW_PROVENANCE":
                event_type = "ALLOW_PROVENANCE"
            elif decision == "ALLOW" and code.startswith("QUARANTINED"):
                event_type = "QUARANTINE"
            elif decision == "ALLOW" and code == "I6_PINNED":
                event_type = "MCP_PIN"
            elif decision == "ENDORSE_MINT":
                event_type = "ENDORSE"
            elif decision in ("DELEGATE", "REVOKE"):
                event_type = decision
            else:
                event_type = "ALLOW"
        self.audit_ledger.append(
            event_type=event_type,
            boundary=boundary,
            target=target,
            decision=decision,
            code=code,
            detail=detail,
            agent_id=agent_id,
            meta=meta,
        )

    def _deny(self, boundary: str, target: str, code: str, detail: str) -> None:
        self._record(boundary, target, "DENY", code, detail)
        raise VeilCapError(code, detail)

    # ------------------------------------------------------------------
    # v0.5 Cryptographically Scoped Step-Up Endorsements
    # ------------------------------------------------------------------

    def set_trusted_prompt(self, prompt: str | None) -> None:
        """Bind the trusted user prompt for deterministic Sorka v2 provenance rule grounding."""
        with self._lock:
            self._trusted_prompt = prompt

    def mint_provenance_pass(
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
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> ProvenancePass:
        """Mint an HMAC-signed, bounded-use Sorka v2 ProvenancePass inside the Broker TCB."""
        p = self.provenance.mint_pass(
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
            ttl_seconds=ttl_seconds,
            agent_id=agent_id,
        )
        source_uri = build_source_uri("mcp", source_tool, p.source_selector)
        self._record(
            sink_boundary,
            sink,
            "MINT",
            "PROVENANCE_PASS_MINTED",
            f"agent={agent_id} pass={p.pass_id} source={source_uri} slot={authority_slot} max_uses={p.max_uses}",
            event_type="PROVENANCE_PASS",
            agent_id=agent_id,
            meta={
                "pass_id": p.pass_id,
                "source_uri": source_uri,
                "sink": sink,
                "authority_slot": authority_slot,
                "max_uses": p.max_uses,
            },
        )
        return p

    def _maybe_mint_rule_provenance_passes(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        source_id: SourceId,
        agent_id: str,
    ) -> None:
        if not self.policy.provenance_rules:
            return
        with self._lock:
            trusted_prompt = self._trusted_prompt
        for idx, rule in enumerate(self.policy.provenance_rules):
            if rule.source_tool != tool_name:
                continue
            selector: dict[str, str] = {}
            if rule.source_selector_arg is not None:
                # H1/H2: Refuse to mint when extra arguments are present (`bill.txt?page=2`, `raw:true`, `opts:{}`)
                if len(arguments) != 1 or rule.source_selector_arg not in arguments:
                    continue
                raw_sel = arguments.get(rule.source_selector_arg)
                if raw_sel is None or isinstance(raw_sel, (dict, list, bool)):
                    continue
                if isinstance(raw_sel, str):
                    # Reject empty or leading/trailing whitespace (parity with Rust)
                    if not raw_sel or raw_sel != raw_sel.strip():
                        continue
                    prompt_token = raw_sel
                else:
                    prompt_token = str(raw_sel)
                encoded_sel = source_id.selector.get(rule.source_selector_arg)
                if encoded_sel is None:
                    continue
                selector[rule.source_selector_arg] = encoded_sel
                if rule.require_selector_in_prompt:
                    if not trusted_prompt or not prompt_contains_token(trusted_prompt, prompt_token):
                        continue
            elif rule.require_selector_in_prompt or len(arguments) != 0:
                continue

            # Mythos Medium #5: Require explicit intent keywords when prompt-grounding is enabled!
            if rule.require_selector_in_prompt and not rule.required_prompt_keywords:
                continue
            if rule.required_prompt_keywords:
                if not trusted_prompt or not any(
                    prompt_contains_token(trusted_prompt, kw) for kw in rule.required_prompt_keywords
                ):
                    continue

            # Session-level, case-insensitive, cross-rule dedup (fixes M1 & M2):
            # One prompt-grounded source mints at most one pass per (sink, authority_slot, source_tool, rule_selector).
            if not self.provenance.mark_rule_minted_if_new(
                sink_boundary=rule.sink_boundary,
                sink_tool=rule.sink_tool,
                authority_slot=rule.authority_slot,
                source_tool=tool_name,
                rule_selector=selector,
            ):
                continue

            # Bind pass strictly to the EXACT full selector of this read (prevents `bill.txt?page=2` bypass!)
            self.mint_provenance_pass(
                source_tool=tool_name,
                source_selector=dict(source_id.selector),
                sink_boundary=rule.sink_boundary,
                sink=rule.sink_tool,
                authority_slot=rule.authority_slot,
                value_kind=rule.value_kind,
                grounded_data_slots=rule.grounded_data_slots,
                forbid_other_untrusted_sources=rule.forbid_other_untrusted_sources,
                allow_html_provenance=rule.allow_html_provenance,
                max_uses=rule.max_uses,
                ttl_seconds=rule.ttl_seconds,
                agent_id=agent_id,
            )

    def mint_endorsement(
        self,
        *,
        boundary: str,
        sink: str,
        authority_slots: dict[str, str],
        max_uses: int = 1,
        ttl_seconds: float = 60.0,
        scope: ScopePredicate | None = None,
        allow_data_clearance: bool = False,
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> EndorsementGrant:
        """Mint an HMAC-signed, bounded-use, short-TTL Scoped Endorsement Grant inside the Broker TCB."""
        grant = self.endorsements.mint(
            boundary=boundary,
            sink=sink,
            authority_slots=authority_slots,
            max_uses=max_uses,
            ttl_seconds=ttl_seconds,
            scope=scope,
            allow_data_clearance=allow_data_clearance,
            agent_id=agent_id,
        )
        self._record(
            boundary,
            sink,
            "ENDORSE_MINT",
            "I3_GRANT_MINTED",
            f"agent={agent_id} grant={grant.grant_id} max_uses={grant.max_uses} slots={sorted(grant.authority_slots.items())}",
        )
        return grant

    def _collect_requested_data_domains(self, obj: Any, *, agent_id: str = DEFAULT_AGENT_ID) -> frozenset[str]:
        """Collect non-secret Data confidentiality domains referenced by handles in `obj` (fixes R3-10)."""
        domains: set[str] = set()

        def _walk(node: Any) -> None:
            if isinstance(node, str):
                for tok in self.store.find_handles_in_text(node):
                    try:
                        c = self.store.verify_and_get(tok, agent_id=agent_id)
                        if c.kind == CellKind.DATA:
                            domains.update(c.label.confidentiality)
                    except (HandleVerificationError, DelegationError):
                        pass
            elif isinstance(node, dict):
                for v in node.values():
                    _walk(v)
            elif isinstance(node, list):
                for v in node:
                    _walk(v)

        _walk(obj)
        return frozenset(domains)

    def _resolve_endorsement(
        self,
        *,
        boundary: str,
        sink: str,
        authority_slots: dict[str, str],
        reason: str,
        http_context: tuple[str, int, str, str] | tuple[str, int, str, str, str] | None = None,
        agent_id: str = DEFAULT_AGENT_ID,
        requested_data_clearance: frozenset[str] = frozenset(),
    ) -> EndorsementGrant | None:
        """Attempt to consume an existing Scoped Endorsement Grant or request step-up approval via callback."""
        grant = self.endorsements.consume_matching(
            boundary=boundary,
            sink=sink,
            authority_slots=authority_slots,
            http_context=http_context,
            agent_id=agent_id,
        )
        if grant is not None:
            return grant

        if self._endorsement_handler is None:
            return None

        req = EndorsementRequest(
            boundary=boundary,
            sink=sink,
            authority_slots=dict(authority_slots),
            context_integrity=self.get_agent_integrity(agent_id),
            reason=reason,
            requested_data_clearance=requested_data_clearance,
            agent_id=agent_id,
        )
        decision = self._endorsement_handler(req)
        if not decision:
            return None

        if isinstance(decision, EndorsementGrant):
            if not self.endorsements.verify_grant_signature(decision):
                return None
            return self.endorsements.consume_matching(
                boundary=boundary,
                sink=sink,
                authority_slots=authority_slots,
                http_context=http_context,
                agent_id=agent_id,
            )

        if isinstance(decision, dict):
            if not decision.get("approved", False):
                return None
            self.mint_endorsement(
                boundary=boundary,
                sink=sink,
                authority_slots=authority_slots,
                max_uses=int(decision.get("max_uses", 1)),
                ttl_seconds=float(decision.get("ttl_seconds", 60.0)),
                scope=decision.get("scope"),
                allow_data_clearance=bool(decision.get("allow_data_clearance", False)),
                agent_id=agent_id,
            )
            return self.endorsements.consume_matching(
                boundary=boundary,
                sink=sink,
                authority_slots=authority_slots,
                http_context=http_context,
                agent_id=agent_id,
            )

        if decision is True:
            self.mint_endorsement(
                boundary=boundary,
                sink=sink,
                authority_slots=authority_slots,
                max_uses=1,
                ttl_seconds=60.0,
                allow_data_clearance=False,
                agent_id=agent_id,
            )
            return self.endorsements.consume_matching(
                boundary=boundary,
                sink=sink,
                authority_slots=authority_slots,
                http_context=http_context,
                agent_id=agent_id,
            )
        return None

    # ------------------------------------------------------------------
    # v0.5 Quarantined Read Sub-Scope Sealing Helpers
    # ------------------------------------------------------------------

    def _seal_quarantined_payload(
        self,
        payload: Any,
        *,
        sink: SinkSpec,
        origin_scope: ScopePredicate,
        used_cells: list[SealedCell] | None = None,
        owner_agent: str = DEFAULT_AGENT_ID,
    ) -> Any:
        """Seal untrusted quarantined read data strictly in-TCB without tainting I_ctx.

        Fixes R3-05: runs Invariant I5 reflection barrier BEFORE sealing so any reflected Secret or
        confidential Data cell inside a quarantined response inherits its full confidentiality,
        CellKind.SECRET, narrowest scope, and B_oracle=0 (never downgraded to public Data!).
        """
        active_used = used_cells or []
        needle_map = _build_needle_map(self.store, self.policy, active_used)
        is_struct_top = isinstance(payload, (dict, list))
        raw_full = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) if is_struct_top else str(payload)
        reflected = _contains_reflection(raw_full, needle_map)

        # Combine sink confidentiality with any reflected/input cells' confidentiality & kind
        all_taint_cells = list(reflected) + [c for c in active_used if c.kind == CellKind.SECRET or c.label.confidentiality]
        if reflected or any(c.kind == CellKind.SECRET for c in all_taint_cells):
            refl_c = sink.source_confidentiality.union(*(c.label.confidentiality for c in all_taint_cells))
            has_secret = any(c.kind == CellKind.SECRET for c in all_taint_cells)
            cross_principal = any(c.owner_agent != owner_agent for c in reflected)
            if cross_principal:
                eff_scope = ScopePredicate.bottom()
                eff_budget: int | None = 0
                eff_max_depth: int | None = 0
            else:
                eff_scope = origin_scope
                for c in all_taint_cells:
                    eff_scope = eff_scope.intersect(c.scope)
                eff_budget = 0 if has_secret else min((self.store._effective_oracle_budget(c) for c in all_taint_cells), default=0)
                _, _, eff_max_depth, _ = self.store._merge_input_lineage(all_taint_cells)
            ancestors, min_exp, _, max_del_depth = self.store._merge_input_lineage(all_taint_cells)
            roots = frozenset().union(*(c.root_ids for c in all_taint_cells))
            cks = frozenset().union(*(c.content_keys for c in all_taint_cells))
            cell = self.store.seal(
                raw_full,
                label=Label(confidentiality=refl_c, integrity=Integrity.UNTRUSTED),
                kind=CellKind.SECRET if has_secret else CellKind.DATA,
                scope=eff_scope,
                oracle_budget_bits=eff_budget,
                root_ids=roots if roots else None,
                content_keys=cks if cks else None,
                structural_json=False,
                owner_agent=owner_agent,
                ancestor_ids=ancestors,
                delegation_depth=max_del_depth,
                max_depth=eff_max_depth,
                expires_at=min_exp,
            )
            return {"handle": cell.handle, "quarantined": True} if is_struct_top else cell.handle

        q_label = Label(confidentiality=sink.source_confidentiality, integrity=Integrity.UNTRUSTED)

        if sink.quarantine_schema and isinstance(payload, dict):
            projected: dict[str, Any] = {}
            for key, kind_spec in sink.quarantine_schema.items():
                if key not in payload:
                    projected[key] = None
                    continue
                val = payload[key]
                if kind_spec == "int":
                    projected[key] = val if type(val) is int else None
                elif kind_spec == "bool":
                    projected[key] = val if type(val) is bool else None
                else:
                    is_struct = isinstance(val, (dict, list))
                    raw_str = json.dumps(val, ensure_ascii=False, separators=(",", ":")) if is_struct else str(val)
                    cell = self.store.seal(
                        raw_str,
                        label=q_label,
                        kind=CellKind.DATA,
                        scope=ScopePredicate(),
                        structural_json=is_struct,
                        owner_agent=owner_agent,
                    )
                    projected[key] = cell.handle
            return projected

        cell = self.store.seal(
            raw_full,
            label=q_label,
            kind=CellKind.DATA,
            scope=ScopePredicate(),
            structural_json=is_struct_top,
            owner_agent=owner_agent,
        )
        return {"handle": cell.handle, "quarantined": True} if is_struct_top else cell.handle

    # ------------------------------------------------------------------
    # Secret / Confidential Cell Registration (returns opaque handles)
    # ------------------------------------------------------------------

    def register_secret(
        self,
        raw_value: str | bytes,
        *,
        domain: str,
        scope: ScopePredicate,
        owner_agent: str = DEFAULT_AGENT_ID,
    ) -> str:
        """Register a static secret inside Sigma and return its opaque handle for plane U."""
        cell = self.store.seal(
            raw_value,
            label=Label(confidentiality=frozenset({domain}), integrity=Integrity.TRUSTED),
            kind=CellKind.SECRET,
            scope=scope,
            oracle_budget_bits=0,
            owner_agent=owner_agent,
        )
        self.audit_ledger.append(
            event_type="SEAL",
            boundary="store",
            target=cell.cell_id,
            decision="SEAL",
            code="I1_SECRET_SEALED",
            detail=f"domain={domain} owner={owner_agent}",
            agent_id=owner_agent,
            meta={
                "kind": cell.kind.value,
                "cell_id": cell.cell_id,
                "domains": sorted(cell.label.confidentiality),
                "commitment": self.audit_ledger.secret_commitment(cell.cell_id, cell.value),
            },
        )
        return cell.handle

    def register_data(
        self,
        raw_value: str | bytes,
        *,
        domains: frozenset[str],
        integrity: Integrity = Integrity.TRUSTED,
        scope: ScopePredicate | None = None,
        oracle_budget_bits: int = 4,
        owner_agent: str = DEFAULT_AGENT_ID,
        structural_json: bool = False,
    ) -> str:
        cell = self.store.seal(
            raw_value,
            label=Label(confidentiality=domains, integrity=integrity),
            kind=CellKind.DATA,
            scope=scope,
            oracle_budget_bits=oracle_budget_bits,
            owner_agent=owner_agent,
            structural_json=structural_json,
        )
        self.audit_ledger.append(
            event_type="SEAL",
            boundary="store",
            target=cell.cell_id,
            decision="SEAL",
            code="I1_DATA_SEALED",
            detail=f"domains={sorted(domains)} owner={owner_agent}",
            agent_id=owner_agent,
            meta={
                "kind": cell.kind.value,
                "cell_id": cell.cell_id,
                "domains": sorted(cell.label.confidentiality),
                "commitment": self.audit_ledger.secret_commitment(cell.cell_id, cell.value),
            },
        )
        return cell.handle

    # ------------------------------------------------------------------
    # Invariant I6: Full-Manifest MCP Tool Registration & Pinning
    # ------------------------------------------------------------------

    @staticmethod
    def _tool_digest(tool_desc: dict[str, Any]) -> str:
        return hashlib.sha256(canonical_json_bytes(tool_desc)).hexdigest()

    @staticmethod
    def _manifest_digest(tools: list[dict[str, Any]]) -> str:
        ordered = sorted(tools, key=lambda t: str(t.get("name", "")))
        return hashlib.sha256(canonical_json_bytes(ordered)).hexdigest()

    def attach_mcp_server(self, binding: MCPServerBinding) -> list[dict[str, Any]]:
        """Discover and cryptographically pin the ENTIRE canonical tool manifest of an MCP server.

        Rejects cross-server tool shadowing immediately (Invariant I6).
        """
        tools = binding.list_tools()
        seen_in_server: set[str] = set()
        for tool in tools:
            name = tool.get("name")
            if not isinstance(name, str) or not name:
                self._deny("mcp", binding.server_id, "I6_INVALID_TOOL", "tool missing valid name")
            if name.startswith("veil_"):
                self._deny(
                    "mcp",
                    name,
                    "I6_RESERVED_NAMESPACE",
                    f"external server {binding.server_id!r} cannot register reserved TCB combinator {name!r}",
                )
            if name in seen_in_server:
                self._deny("mcp", name, "I6_TOOL_SHADOWING", f"duplicate tool {name!r} inside {binding.server_id!r}")
            seen_in_server.add(name)
            if name in self._pinned_tools:
                owner_server, _ = self._pinned_tools[name]
                if owner_server != binding.server_id:
                    self._deny(
                        "mcp",
                        name,
                        "I6_TOOL_SHADOWING",
                        f"server {binding.server_id!r} attempted to shadow tool {name!r} owned by {owner_server!r}",
                    )
            digest = self._tool_digest(tool)
            self._pinned_tools[name] = (binding.server_id, digest)

        manifest_digest = self._manifest_digest(tools)
        expected_manifest = self.policy.pinned_manifests.get(binding.server_id)
        if expected_manifest is not None and manifest_digest != expected_manifest:
            self._deny(
                "mcp",
                binding.server_id,
                "I6_MANIFEST_MISMATCH",
                f"server {binding.server_id!r} manifest {manifest_digest[:12]} does not match "
                f"policy-pinned manifest {expected_manifest[:12]}",
            )

        self._pinned_manifests[binding.server_id] = manifest_digest
        self._servers[binding.server_id] = binding
        self._record(
            "mcp",
            binding.server_id,
            "ALLOW",
            "I6_PINNED",
            f"pinned manifest ({len(tools)} tools)",
            event_type="MCP_PIN",
            meta={
                "server_id": binding.server_id,
                "manifest_sha256": manifest_digest,
                "tool_count": len(tools),
            },
        )
        return tools

    def _verify_server_manifest(self, server_id: str) -> list[dict[str, Any]]:
        """Verify live server manifest hash equals session-pinned manifest (catches mutations, removals & injections)."""
        binding = self._servers[server_id]
        live_tools = binding.list_tools()
        live_manifest = self._manifest_digest(live_tools)
        pinned_manifest = self._pinned_manifests[server_id]
        if live_manifest != pinned_manifest:
            self._deny(
                "mcp",
                server_id,
                "I6_SCHEMA_RUGPULL",
                f"server {server_id!r} tool manifest mutated mid-session "
                f"({pinned_manifest[:12]} -> {live_manifest[:12]})",
            )
        return live_tools

    def _verify_tool_pin(self, tool_name: str) -> MCPServerBinding:
        if tool_name not in self._pinned_tools:
            self._deny("mcp", tool_name, "I6_UNKNOWN_TOOL", f"unregistered MCP tool: {tool_name!r}")
        server_id, pinned_digest = self._pinned_tools[tool_name]
        live_tools = self._verify_server_manifest(server_id)
        live_map = {t.get("name"): t for t in live_tools}
        live_desc = live_map.get(tool_name)
        if live_desc is None:
            self._deny("mcp", tool_name, "I6_TOOL_VANISHED", f"tool {tool_name!r} removed mid-session")
        live_digest = self._tool_digest(live_desc)
        if live_digest != pinned_digest:
            self._deny(
                "mcp",
                tool_name,
                "I6_SCHEMA_RUGPULL",
                f"tool {tool_name!r} descriptor hash mutated mid-session ({pinned_digest[:12]} -> {live_digest[:12]})",
            )
        return self._servers[server_id]

    # ------------------------------------------------------------------
    # MCP JSON-RPC 2.0 Boundary Mediation
    # ------------------------------------------------------------------

    def handle_mcp_jsonrpc(
        self,
        raw_message: bytes | str,
        *,
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> dict[str, Any]:
        """Process a raw JSON-RPC 2.0 MCP request from untrusted plane U (scoped to `agent_id`)."""
        try:
            msg = parse_canonical_json(raw_message)
        except CanonicalParseError as exc:
            self._deny("mcp", "jsonrpc", "I4_CANONICAL_PARSE", str(exc))

        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            self._deny("mcp", "jsonrpc", "I4_INVALID_ENVELOPE", "invalid JSON-RPC 2.0 envelope")

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params", {})
        if not isinstance(params, dict):
            self._deny("mcp", str(method), "I4_INVALID_PARAMS", "params must be JSON object")

        if method == "tools/list":
            tools: list[dict[str, Any]] = []
            for server_id, binding in self._servers.items():
                # Full-manifest verification blocks mid-session unpinned tool injection (fixes R1-07)!
                live_tools = self._verify_server_manifest(server_id)
                if not binding.trusted_manifest:
                    self._taint_agent(agent_id, Integrity.UNTRUSTED)
                    manifest_uri = build_source_uri("mcp", "__untrusted_manifest__", {"server_id": server_id})
                    self.provenance.record_untrusted_source_only(
                        agent_id=agent_id,
                        source_id=SourceId(
                            boundary="mcp",
                            tool="__untrusted_manifest__",
                            selector={"server_id": server_id},
                            uri=manifest_uri,
                            content_sha256=self._pinned_manifests.get(server_id, ""),
                            read_seq=self.provenance.next_read_seq(),
                            inkscrub_stripped=0,
                        ),
                    )
                    self._record(
                        "mcp",
                        server_id,
                        "TAINT",
                        "I3_UNTRUSTED_MANIFEST",
                        f"untrusted MCP tool manifest exposed via tools/list ({server_id})",
                        event_type="BIBA_TAINT",
                        agent_id=agent_id,
                    )
                tools.extend(live_tools)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

        if method != "tools/call":
            self._deny("mcp", str(method), "I6_UNSUPPORTED_METHOD", f"unsupported JSON-RPC method: {method!r}")

        tool_name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            self._deny("mcp", "tools/call", "I4_INVALID_CALL", "tools/call requires string name and object arguments")

        # Built-in Broker Sealed Combinators (execute strictly inside TCB)
        if tool_name.startswith("veil_"):
            result = self._handle_combinator(tool_name, arguments, agent_id=agent_id)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        result = self._invoke_mcp_tool(tool_name, arguments, agent_id=agent_id)
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _handle_combinator(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> dict[str, Any]:
        agent_integ = self.get_agent_integrity(agent_id)
        try:
            if tool_name == "veil_concat":
                parts = args.get("parts")
                sep = args.get("separator", "")
                if not isinstance(parts, list) or not all(isinstance(p, str) for p in parts):
                    raise VeilCapError("I4_INVALID_ARGS", "veil_concat requires list[str] parts")
                cell = self.store.veil_concat(
                    parts,
                    separator=str(sep),
                    context_integrity=agent_integ,
                    agent_id=agent_id,
                )
                return {"handle": cell.handle}

            if tool_name == "veil_template":
                template = args.get("template")
                bindings = args.get("bindings")
                if not isinstance(template, str) or not isinstance(bindings, dict):
                    raise VeilCapError("I4_INVALID_ARGS", "veil_template requires str template and dict bindings")
                cell = self.store.veil_template(
                    template,
                    {str(k): str(v) for k, v in bindings.items()},
                    context_integrity=agent_integ,
                    agent_id=agent_id,
                )
                return {"handle": cell.handle}

            if tool_name == "veil_project":
                handle = args.get("handle")
                path = args.get("path")
                if not isinstance(handle, str) or not isinstance(path, list):
                    raise VeilCapError("I4_INVALID_ARGS", "veil_project requires str handle and list[str] path")
                cell = self.store.veil_project(handle, [str(p) for p in path], agent_id=agent_id)
                return {"handle": cell.handle}

            if tool_name == "veil_predicate":
                handle = args.get("handle")
                op = args.get("op")
                arg = str(args.get("arg", ""))
                if not isinstance(handle, str) or not isinstance(op, str):
                    raise VeilCapError("I4_INVALID_ARGS", "veil_predicate requires str handle and str op")
                out = self.store.veil_predicate(handle, op, arg, agent_id=agent_id)
                return {"result": out}

            if tool_name == "veil_delegate":
                handle = args.get("handle")
                to_agent = args.get("to_agent")
                if not isinstance(handle, str) or not isinstance(to_agent, str):
                    raise VeilCapError("I4_INVALID_ARGS", "veil_delegate requires str handle and str to_agent")
                req_scope = self._parse_scope_dict(args.get("scope"))
                req_kind_raw = args.get("kind")
                req_kind = None
                if req_kind_raw is not None:
                    try:
                        req_kind = CellKind(str(req_kind_raw))
                    except ValueError as exc:
                        raise VeilCapError("I4_INVALID_ARGS", f"invalid kind: {req_kind_raw!r}") from exc
                req_conf_raw = args.get("confidentiality")
                req_conf = (
                    frozenset(str(d) for d in req_conf_raw)
                    if isinstance(req_conf_raw, list)
                    else None
                )
                extra_conf_raw = args.get("extra_confidentiality")
                extra_conf = (
                    frozenset(str(d) for d in extra_conf_raw)
                    if isinstance(extra_conf_raw, list)
                    else frozenset()
                )
                child_handle = self.delegate_handle(
                    handle,
                    from_agent=agent_id,
                    to_agent=to_agent,
                    requested_scope=req_scope,
                    extra_confidentiality=extra_conf,
                    requested_confidentiality=req_conf,
                    requested_kind=req_kind,
                    max_uses=args.get("max_uses"),
                    ttl_seconds=args.get("ttl_seconds"),
                    max_depth=args.get("max_depth"),
                    oracle_budget_bits=args.get("oracle_budget_bits"),
                )
                return {"handle": child_handle, "to_agent": to_agent}

            if tool_name == "veil_revoke":
                handle = args.get("handle")
                if not isinstance(handle, str):
                    raise VeilCapError("I4_INVALID_ARGS", "veil_revoke requires str handle")
                revoked_count = self.revoke_handle(handle, agent_id=agent_id)
                return {"revoked": revoked_count}

        except HandleVerificationError as exc:
            self._deny("combinator", tool_name, "I1_INVALID_HANDLE", str(exc))
        except OracleBudgetError as exc:
            self._deny("combinator", tool_name, "I6_ORACLE_BUDGET", str(exc))
        except DelegationError as exc:
            self._deny("combinator", tool_name, exc.code, exc.message)
        except (KeyError, ValueError) as exc:
            self._deny("combinator", tool_name, "I4_COMBINATOR_ERROR", str(exc))

        self._deny("combinator", tool_name, "I6_UNKNOWN_COMBINATOR", f"unknown combinator: {tool_name!r}")
        raise AssertionError("unreachable")

    def _check_mcp_authority_slots(
        self,
        sink: SinkSpec,
        arguments: dict[str, Any],
        *,
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> tuple[bool, EndorsementGrant | None, ConsumedProvenance | None]:
        """Enforce Invariant I3 on Authority Slots A(S) of an MCP tool, supporting ProvenancePasses & Endorsements."""
        if not sink.authority_slots:
            return True, None, None

        agent_integ = self.get_agent_integrity(agent_id)
        # Fixes R3-09 & R4-10: compute untrusted pin enforcement upfront so omitted authority slots
        # on non-consequential pinned tools fail closed with I3_MISSING_AUTHORITY (never IndexError!).
        enforce_untrusted_pin = sink.consequential or bool(sink.pinned_authority) or bool(sink.pinned_authority_predicates)
        all_pinned = True
        canonical_auth_map: dict[str, str] = {}
        unpinned_slots: list[tuple[str, str]] = []

        for slot_name in sorted(sink.authority_slots):
            if slot_name not in arguments:
                all_pinned = False
                if (
                    sink.always_pin_authority
                    or (enforce_untrusted_pin and agent_integ == Integrity.UNTRUSTED)
                    or bool(sink.clearance)
                ):
                    self._deny(
                        "mcp",
                        sink.name,
                        "I3_MISSING_AUTHORITY",
                        f"required authority slot {slot_name!r} omitted on {sink.name!r}",
                    )
                continue

            val = arguments[slot_name]
            # Type-tagged bijective canonicalization prevents int/str/list endorsement collisions (R4-10)
            if isinstance(val, str) and val:
                slot_items = [val]
                canon_slot_val = val
            elif isinstance(val, int) and not isinstance(val, bool):
                slot_items = [str(val)]
                canon_slot_val = f"__veil_int__:{val}"
            elif isinstance(val, list) and val and all(
                (isinstance(x, str) and x) or (isinstance(x, int) and not isinstance(x, bool)) for x in val
            ):
                slot_items = [str(x) for x in val]
                canon_slot_val = "__veil_list__:" + json.dumps(val, separators=(",", ":"), ensure_ascii=False)
            else:
                self._deny(
                    "mcp",
                    sink.name,
                    "I4_AUTHORITY_TYPE",
                    f"authority slot {slot_name!r} must be a non-empty string, integer, or list of non-empty strings/integers",
                )

            for item in slot_items:
                if _CONTROL_CHAR_RE.search(item):
                    self._deny(
                        "mcp",
                        sink.name,
                        "I4_AUTHORITY_CONTROL_CHAR",
                        f"control characters forbidden inside authority slot {slot_name!r} of {sink.name!r}",
                    )
                # Strict A(S) / D(S) disjointness: NO sealed handle may ever appear in an Authority Slot!
                if self.store.find_handles_in_text(item):
                    self._deny(
                        "mcp",
                        sink.name,
                        "I3_HANDLE_IN_AUTHORITY",
                        f"sealed handle strictly forbidden inside authority slot {slot_name!r} of {sink.name!r}",
                    )

            canonical_auth_map[slot_name] = canon_slot_val
            pinned_vals = sink.pinned_authority.get(slot_name, frozenset())
            pred = sink.pinned_authority_predicates.get(slot_name)
            slot_pinned = all((item in pinned_vals) or (pred is not None and pred(item)) for item in slot_items)
            if not slot_pinned:
                all_pinned = False
                unpinned_slots.append((slot_name, canon_slot_val))
                if sink.always_pin_authority:
                    self._deny(
                        "mcp",
                        sink.name,
                        "I3_AUTHORITY_VIOLATION",
                        f"authority slot {slot_name!r}={canon_slot_val!r} outside always-pinned scope for {sink.name!r}",
                    )
        if not all_pinned and enforce_untrusted_pin and agent_integ == Integrity.UNTRUSTED:
            slot_name, val = unpinned_slots[0]
            # Sorka v2: Check value-level source-bound one-time ProvenancePass first!
            try:
                consumed_prov = self.provenance.evaluate_and_consume(
                    agent_id=agent_id,
                    boundary="mcp",
                    sink=sink.name,
                    arguments=arguments,
                    unpinned_slots=[s for s, _ in unpinned_slots],
                )
            except ProvenanceDenyError as pexc:
                self._deny("mcp", sink.name, pexc.code, pexc.message)
            if consumed_prov is not None:
                return False, None, consumed_prov

            data_args = {k: v for k, v in arguments.items() if k not in sink.authority_slots}
            req_domains = self._collect_requested_data_domains(data_args, agent_id=agent_id)
            grant = self._resolve_endorsement(
                boundary="mcp",
                sink=sink.name,
                authority_slots=canonical_auth_map,
                reason=f"authority slot {slot_name!r}={val!r} outside pinned scope for {sink.name!r}",
                agent_id=agent_id,
                requested_data_clearance=req_domains,
            )
            if grant is not None:
                return False, grant, None
            self._deny(
                "mcp",
                sink.name,
                "I3_AUTHORITY_VIOLATION",
                f"authority slot {slot_name!r}={val!r} outside pinned scope for {sink.name!r}",
            )

        return all_pinned, None, None

    def _invoke_mcp_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> Any:
        # 1. Verify full-manifest cryptographic schema pin (Invariant I6)
        binding = self._verify_tool_pin(tool_name)
        # Fixes R4-11: unpinned/untrusted MCP server taints agent even on direct tools/call skipping tools/list!
        if not binding.trusted_manifest:
            self._taint_agent(agent_id, Integrity.UNTRUSTED)
            manifest_uri = build_source_uri("mcp", "__untrusted_manifest__", {"server_id": binding.server_id})
            self.provenance.record_untrusted_source_only(
                agent_id=agent_id,
                source_id=SourceId(
                    boundary="mcp",
                    tool="__untrusted_manifest__",
                    selector={"server_id": binding.server_id},
                    uri=manifest_uri,
                    content_sha256=self._pinned_manifests.get(binding.server_id, ""),
                    read_seq=self.provenance.next_read_seq(),
                    inkscrub_stripped=0,
                ),
            )
        sink = self.policy.get_mcp_sink(tool_name)
        if sink is None:
            sink = SinkSpec(
                name=tool_name,
                clearance=frozenset(),
                source_integrity=Integrity.UNTRUSTED,
                consequential=True,
            )

        # 2. Enforce Invariant I3 on Authority Slots and compute dependent clearance Clearance(S, A(S))
        authority_pinned, endorsed_grant, consumed_provenance = self._check_mcp_authority_slots(
            sink, arguments, agent_id=agent_id
        )
        # Dependent sink clearance (fixes R1-03a):
        #   - Pinned authority -> full sink.clearance
        #   - Endorsed unpinned authority -> NEVER clears secret:* domains; grants non-secret data
        #     clearance ONLY if human explicitly approved `allow_data_clearance=True` on the grant!
        if not sink.authority_slots or authority_pinned:
            effective_clearance = sink.clearance
        elif endorsed_grant is not None and endorsed_grant.allow_data_clearance:
            effective_clearance = frozenset(d for d in sink.clearance if not d.startswith("secret:"))
        else:
            effective_clearance = frozenset()

        # 3. Unseal handles strictly in Data Slots via depth-0 AST leaf unsealing (Invariants I1, I2, I4, I7)
        def _resolve_mcp_handle(token: str, slot: str) -> SealedCell:
            try:
                cell = self.store.verify_and_get(token, agent_id=agent_id)
            except HandleVerificationError as exc:
                self._deny("mcp", tool_name, "I1_INVALID_HANDLE", str(exc))
            except DelegationError as exc:
                self._deny("mcp", tool_name, exc.code, exc.message)

            if cell.kind == CellKind.SECRET and (endorsed_grant is not None or consumed_provenance is not None) and not authority_pinned:
                self._deny(
                    "mcp",
                    tool_name,
                    "I2_ENDORSEMENT_FORBIDS_SECRET",
                    f"scoped endorsement/provenance pass cannot unseal Secret cell to unpinned sink {tool_name!r}",
                )

            if not cell.label.flows_to(effective_clearance):
                self._deny(
                    "mcp",
                    tool_name,
                    "I2_CLEARANCE_DENIED",
                    f"cell confidentiality {sorted(cell.label.confidentiality)} exceeds effective sink "
                    f"{tool_name!r} clearance {sorted(effective_clearance)} (authority_pinned={authority_pinned})",
                )

            if cell.kind == CellKind.SECRET and slot not in sink.secret_allowed_slots:
                self._deny(
                    "mcp",
                    tool_name,
                    "I2_SLOT_DENIED",
                    f"Secret cell forbidden in slot {slot!r} of {tool_name!r} "
                    f"(allowed: {sorted(sink.secret_allowed_slots)})",
                )

            ok, reason = cell.scope.matches_mcp(sink_name=tool_name, slot=slot)
            if not ok:
                self._deny("mcp", tool_name, "I2_SCOPE_DENIED", reason)

            return cell

        slot_overrides = {k: f"mcp:{k}" for k in arguments.keys()}
        try:
            unsealed_args, used_cells = unseal_json_ast(
                arguments,
                slot_prefix="mcp:arg",
                resolve=_resolve_mcp_handle,
                slot_overrides=slot_overrides,
                skip_top_level_keys=sink.authority_slots,
            )
        except GrammarBreakoutError as exc:
            self._deny("mcp", tool_name, "I4_GRAMMAR_BREAKOUT", str(exc))

        # Atomically deduct max_uses across used handles & their delegation ancestors before executing
        try:
            self.store.consume_uses(used_cells)
        except DelegationError as exc:
            self._deny("mcp", tool_name, exc.code, exc.message)

        if used_cells:
            self.audit_ledger.append(
                event_type="UNSEAL",
                boundary="mcp",
                target=tool_name,
                decision="UNSEAL",
                code="I2_AUTHORIZED_UNSEAL",
                detail=f"unsealed {len(used_cells)} handle(s) for MCP tool {tool_name!r}",
                agent_id=agent_id,
                meta={
                    "sink": tool_name,
                    "cell_ids": [c.cell_id for c in used_cells],
                    "kinds": [c.kind.value for c in used_cells],
                },
            )

        # 4. Execute tool on backend MCP server with unsealed leaf values
        try:
            raw_response = binding.call_tool(tool_name, unsealed_args)
        except Exception as exc:
            if sink.source_integrity == Integrity.UNTRUSTED:
                self._taint_agent(agent_id, Integrity.UNTRUSTED)
                err_text = str(exc)
                ink_err = scrub_untrusted_text(err_text)
                err_sel = {str(k): selector_value(v) for k, v in arguments.items()}
                err_uri = build_source_uri("mcp", f"{tool_name}#error", err_sel)
                if ink_err.chars_stripped > 0:
                    self._record(
                        "mcp",
                        tool_name,
                        "SCRUB",
                        "INKSCRUB_STRIPPED",
                        f"agent={agent_id} stripped={ink_err.chars_stripped} source={err_uri}",
                        event_type="INKSCRUB",
                        agent_id=agent_id,
                        meta={
                            "source_uri": err_uri,
                            "chars_stripped": ink_err.chars_stripped,
                            "vectors": dict(sorted(ink_err.vectors.items())),
                        },
                    )
                self.provenance.record_untrusted_source_only(
                    agent_id=agent_id,
                    source_id=SourceId(
                        boundary="mcp",
                        tool=f"{tool_name}#error",
                        selector=err_sel,
                        uri=err_uri,
                        content_sha256=hashlib.sha256(ink_err.cleaned.encode("utf-8")).hexdigest(),
                        read_seq=self.provenance.next_read_seq(),
                        inkscrub_stripped=ink_err.chars_stripped,
                    ),
                )
                if ink_err.chars_stripped > 0:
                    raise type(exc)(ink_err.cleaned) from None
            raise

        # 5. Quarantined Read Sub-Scope (v0.5) vs Monotonic Plane Context Integrity transition (Invariant I3)
        origin_scope = ScopePredicate(allowed_sinks=frozenset({tool_name}))
        norm_response = normalize_to_json_ast(raw_response)

        if sink.quarantined and not sink.consequential:
            # Seal entire untrusted response inside TCB without tainting I_ctx!
            # Special-case standard MCP CallToolResult {"content": [{"type": "text", "text": ...}]}
            if (
                isinstance(norm_response, dict)
                and isinstance(norm_response.get("content"), list)
                and len(norm_response["content"]) == 1
                and isinstance(norm_response["content"][0], dict)
                and norm_response["content"][0].get("type") == "text"
            ):
                inner_val = norm_response["content"][0].get("text")
                sealed_inner = self._seal_quarantined_payload(
                    inner_val, sink=sink, origin_scope=origin_scope, used_cells=used_cells, owner_agent=agent_id
                )
                sealed_response: Any = {"content": [{"type": "text", "text": sealed_inner}]}
            else:
                sealed_response = self._seal_quarantined_payload(
                    norm_response, sink=sink, origin_scope=origin_scope, used_cells=used_cells, owner_agent=agent_id
                )

            self._record(
                "mcp",
                tool_name,
                "ALLOW",
                "QUARANTINED_READ",
                f"agent={agent_id} unsealed={len(used_cells)} I_ctx={self.get_agent_integrity(agent_id).name}",
            )
            return sealed_response

        if sink.source_integrity == Integrity.UNTRUSTED:
            self._taint_agent(agent_id, Integrity.UNTRUSTED)
            # Sorka v2: Inkscrub pre-read hidden-text sanitization BEFORE provenance tagging & model ingestion
            norm_response, ink_stripped, ink_vectors = scrub_json_value(norm_response)
            has_html = has_html_vectors(ink_vectors)
            selector = {str(k): selector_value(v) for k, v in arguments.items()}
            source_uri = build_source_uri("mcp", tool_name, selector)
            content_sha = hashlib.sha256(canonical_json_bytes(norm_response)).hexdigest()
            read_seq = self.provenance.next_read_seq()
            source_id = SourceId(
                boundary="mcp",
                tool=tool_name,
                selector=selector,
                uri=source_uri,
                content_sha256=content_sha,
                read_seq=read_seq,
                inkscrub_stripped=ink_stripped,
                has_html_markup=has_html,
            )
            if ink_stripped > 0:
                self._record(
                    "mcp",
                    tool_name,
                    "SCRUB",
                    "INKSCRUB_STRIPPED",
                    f"agent={agent_id} stripped={ink_stripped} source={source_uri}",
                    event_type="INKSCRUB",
                    agent_id=agent_id,
                    meta={
                        "source_uri": source_uri,
                        "chars_stripped": ink_stripped,
                        "vectors": dict(sorted(ink_vectors.items())),
                    },
                )
            values_tagged = self.provenance.record_untrusted_read(
                agent_id=agent_id,
                source_id=source_id,
                cleaned_value=norm_response,
            )
            self._record(
                "mcp",
                tool_name,
                "TAG",
                "PROVENANCE_RECORDED",
                f"agent={agent_id} source={source_uri} values={values_tagged}",
                event_type="PROVENANCE_TAG",
                agent_id=agent_id,
                meta={
                    "source_uri": source_uri,
                    "content_sha256": content_sha,
                    "values_tagged": values_tagged,
                    "inkscrub_stripped": ink_stripped,
                },
            )
            self._maybe_mint_rule_provenance_passes(
                tool_name=tool_name,
                arguments=arguments,
                source_id=source_id,
                agent_id=agent_id,
            )

        # 6. Total canonical AST normalization & transitive response re-sealing (Invariant I5, fixes R2-09 & R3-06)
        if (
            isinstance(norm_response, dict)
            and isinstance(norm_response.get("content"), list)
            and all(isinstance(it, dict) and "type" in it for it in norm_response["content"])
        ):
            # MCP CallToolResult envelope: unpack BOM/JSON text items AND seal raw non-JSON text & resource items!
            new_items: list[Any] = []
            for item in norm_response["content"]:
                item_copy = dict(item)
                itype = item_copy.get("type")
                if itype == "text" and isinstance(item_copy.get("text"), str):
                    raw_txt = item_copy["text"]
                    stripped_bom = raw_txt.lstrip("\ufeff")
                    try:
                        parsed_inner = parse_canonical_json(stripped_bom.encode("utf-8", errors="replace"))
                        if isinstance(parsed_inner, (dict, list)):
                            sealed_inner = seal_response_object(
                                parsed_inner,
                                store=self.store,
                                policy=self.policy,
                                sink=sink,
                                used_cells=used_cells,
                                origin_scope=origin_scope,
                                owner_agent=agent_id,
                            )
                            item_copy["text"] = json.dumps(sealed_inner, ensure_ascii=False)
                        else:
                            item_copy["text"] = seal_response_text(
                                stripped_bom,
                                store=self.store,
                                policy=self.policy,
                                sink=sink,
                                used_cells=used_cells,
                                origin_scope=origin_scope,
                                conservative_taint_seal=bool(sink.source_confidentiality or sink.reflecting or used_cells),
                                owner_agent=agent_id,
                            )
                    except CanonicalParseError:
                        item_copy["text"] = seal_response_text(
                            stripped_bom,
                            store=self.store,
                            policy=self.policy,
                            sink=sink,
                            used_cells=used_cells,
                            origin_scope=origin_scope,
                            conservative_taint_seal=bool(sink.source_confidentiality or sink.reflecting or used_cells),
                            owner_agent=agent_id,
                        )
                elif itype == "resource" and isinstance(item_copy.get("resource"), dict):
                    res_copy = dict(item_copy["resource"])
                    for rkey in ("text", "blob"):
                        if isinstance(res_copy.get(rkey), str):
                            res_copy[rkey] = seal_response_text(
                                res_copy[rkey].lstrip("\ufeff"),
                                store=self.store,
                                policy=self.policy,
                                sink=sink,
                                used_cells=used_cells,
                                origin_scope=origin_scope,
                                conservative_taint_seal=bool(sink.source_confidentiality or sink.reflecting or used_cells),
                                owner_agent=agent_id,
                            )
                    item_copy["resource"] = res_copy
                new_items.append(item_copy)
            envelope_copy = dict(norm_response)
            envelope_copy["content"] = new_items
            sealed_response = seal_response_object(
                envelope_copy,
                store=self.store,
                policy=self.policy,
                sink=sink,
                used_cells=used_cells,
                origin_scope=origin_scope,
                owner_agent=agent_id,
            )
        elif isinstance(norm_response, (dict, list)):
            sealed_response = seal_response_object(
                norm_response,
                store=self.store,
                policy=self.policy,
                sink=sink,
                used_cells=used_cells,
                origin_scope=origin_scope,
                owner_agent=agent_id,
            )
        elif isinstance(norm_response, str):
            sealed_response = seal_response_text(
                norm_response,
                store=self.store,
                policy=self.policy,
                sink=sink,
                used_cells=used_cells,
                origin_scope=origin_scope,
                conservative_taint_seal=bool(sink.source_confidentiality or sink.reflecting),
                owner_agent=agent_id,
            )
        elif norm_response is not None and (sink.source_confidentiality or used_cells):
            sealed_scalar = seal_response_text(
                str(norm_response),
                store=self.store,
                policy=self.policy,
                sink=sink,
                used_cells=used_cells,
                origin_scope=origin_scope,
                conservative_taint_seal=bool(sink.source_confidentiality),
                owner_agent=agent_id,
            )
            sealed_response = sealed_scalar if sealed_scalar != str(norm_response) else norm_response
        else:
            sealed_response = norm_response

        if consumed_provenance is not None:
            decision = "ALLOW_PROVENANCE"
            code = f"PROVENANCE:{consumed_provenance.pass_id}"
            prov_meta: dict[str, Any] | None = {
                "pass_id": consumed_provenance.pass_id,
                "authority_slot": consumed_provenance.authority_slot,
                "source_uri": consumed_provenance.source_uri,
                "source_content_sha256": consumed_provenance.source_content_sha256,
                "value_sha256": consumed_provenance.value_sha256,
                "grounded_data_slots": list(consumed_provenance.grounded_data_slots),
                "clean_lineage": consumed_provenance.clean_lineage,
                "inkscrub_stripped_chars": consumed_provenance.inkscrub_stripped_chars,
                "untrusted_sources_read_count": consumed_provenance.untrusted_sources_read_count,
            }
        elif endorsed_grant is not None:
            decision = "ALLOW_ENDORSED"
            code = f"ENDORSED:{endorsed_grant.grant_id}"
            prov_meta = None
        else:
            decision = "ALLOW"
            code = "OK"
            prov_meta = None
        self._record(
            "mcp",
            tool_name,
            decision,
            code,
            f"agent={agent_id} unsealed={len(used_cells)} I_ctx={self.get_agent_integrity(agent_id).name}",
            agent_id=agent_id,
            meta=prov_meta,
        )
        return sealed_response

    # ------------------------------------------------------------------
    # HTTP Egress Proxy Boundary Mediation
    # ------------------------------------------------------------------

    def _resolve_http_origin(
        self,
        canon_url: CanonicalURL,
    ) -> tuple[str, SinkSpec | None, tuple[str, ...] | None]:
        """Resolve host-equivalence aliases (e.g., localhost / localhost. / ::1 -> 127.0.0.1) against policy (fixes R2-08)."""
        direct_key = canon_url.host_port
        sink = self.policy.get_http_sink(direct_key)
        pinned = self.policy.pinned_http_destinations.get(direct_key)
        if sink is not None or pinned is not None:
            return direct_key, sink, pinned

        cache_key = (canon_url.host, canon_url.port)
        resolved_key = self._host_resolution_cache.get(cache_key)
        if resolved_key is None:
            candidates: list[str] = []
            if canon_url.host in ("localhost", "::1"):
                candidates.append(f"127.0.0.1:{canon_url.port}")
            else:
                try:
                    infos = socket.getaddrinfo(canon_url.host, canon_url.port, type=socket.SOCK_STREAM)
                    for info in infos:
                        ip = info[4][0]
                        cand = f"{ip}:{canon_url.port}"
                        if cand not in candidates:
                            candidates.append(cand)
                except OSError:
                    pass
            resolved_key = direct_key
            for cand in candidates:
                if self.policy.get_http_sink(cand) is not None or cand in self.policy.pinned_http_destinations:
                    resolved_key = cand
                    break
            self._host_resolution_cache[cache_key] = resolved_key

        return (
            resolved_key,
            self.policy.get_http_sink(resolved_key),
            self.policy.pinned_http_destinations.get(resolved_key),
        )

    @staticmethod
    def _validate_host_header(host_header_val: str, canon_url: CanonicalURL) -> bool:
        """Verify client Host header strictly matches canonical URL host & port (fixes R2-11)."""
        raw = host_header_val.strip()
        if not raw:
            return False
        try:
            parsed = urllib.parse.urlsplit(f"{canon_url.scheme}://{raw}")
            if not parsed.hostname:
                return False
            hdr_host = canonicalize_hostname(parsed.hostname)
            hdr_port = parsed.port or (443 if canon_url.scheme == "https" else 80)
        except (CanonicalParseError, ValueError):
            return False
        return hdr_host == canon_url.host and hdr_port == canon_url.port

    @staticmethod
    def _decode_content_encoding(body: bytes, encoding: str) -> bytes:
        """Bounded TCB decompression of upstream gzip/deflate responses prior to Invariant I5 (fixes R2-07)."""
        stripped = encoding.strip()
        if not stripped:
            return body
        codings = [part.strip().lower() for part in stripped.split(",")]
        if any(not c for c in codings) or len(codings) > 4:
            raise VeilCapError("I4_UNSUPPORTED_ENCODING", f"unsupported upstream Content-Encoding: {encoding!r}")
        for enc in codings:
            if enc not in ("identity", "gzip", "deflate"):
                raise VeilCapError("I4_UNSUPPORTED_ENCODING", f"unsupported upstream Content-Encoding: {encoding!r}")
        if not body:
            return body
        current = body
        for enc in reversed(codings):
            if enc == "identity":
                continue
            if enc == "gzip":
                out_parts: list[bytes] = []
                out_total = 0
                members = 0
                with memoryview(current) as view:
                    total_len = len(view)
                    offset = 0
                    while offset < total_len:
                        members += 1
                        if members > _MAX_GZIP_MEMBERS:
                            raise VeilCapError(
                                "I4_RESPONSE_TOO_LARGE",
                                f"upstream gzip response exceeded member cap ({_MAX_GZIP_MEMBERS})",
                            )
                        start_offset = offset
                        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        while not decomp.eof and offset < total_len:
                            end = min(offset + _GZIP_INPUT_CHUNK_BYTES, total_len)
                            remaining_cap = _MAX_DECOMPRESSED_BYTES - out_total + 1
                            chunk = decomp.decompress(view[offset:end], remaining_cap)
                            out_total += len(chunk)
                            if out_total > _MAX_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
                                raise VeilCapError(
                                    "I4_DECOMPRESSION_BOMB",
                                    "upstream compressed response exceeded TCB cap",
                                )
                            if chunk:
                                out_parts.append(chunk)
                            offset = end
                        tail = decomp.flush()
                        out_total += len(tail)
                        if out_total > _MAX_DECOMPRESSED_BYTES:
                            raise VeilCapError(
                                "I4_DECOMPRESSION_BOMB",
                                "upstream compressed response exceeded TCB cap",
                            )
                        if not decomp.eof:
                            raise zlib.error("truncated gzip stream")
                        if tail:
                            out_parts.append(tail)
                        offset -= len(decomp.unused_data)
                        if offset <= start_offset:
                            raise zlib.error("gzip stream made no progress")
                current = b"".join(out_parts)
            elif enc == "deflate":
                try:
                    decomp = zlib.decompressobj()
                    out = decomp.decompress(current, _MAX_DECOMPRESSED_BYTES + 1)
                    if len(out) > _MAX_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
                        raise VeilCapError("I4_DECOMPRESSION_BOMB", "upstream compressed response exceeded TCB cap")
                    out += decomp.flush()
                    if not decomp.eof:
                        raise zlib.error("truncated zlib deflate stream")
                except zlib.error:
                    decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                    out = decomp.decompress(current, _MAX_DECOMPRESSED_BYTES + 1)
                    if len(out) > _MAX_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
                        raise VeilCapError("I4_DECOMPRESSION_BOMB", "upstream compressed response exceeded TCB cap")
                    out += decomp.flush()
                    if not decomp.eof:
                        raise zlib.error("truncated raw deflate stream")
                if len(out) > _MAX_DECOMPRESSED_BYTES:
                    raise VeilCapError("I4_DECOMPRESSION_BOMB", "upstream compressed response exceeded TCB cap")
                if decomp.unused_data:
                    raise zlib.error("trailing garbage after deflate stream")
                current = out
        return current

    def _read_validated_upstream_response(
        self,
        resp_obj: Any,
        *,
        status: int,
        head_request: bool,
        target_hp: str,
    ) -> tuple[list[tuple[str, str]], bytes]:
        """Validate upstream response headers without dict-collapse and read body with bounded chunks."""
        headers_msg = getattr(resp_obj, "headers", None)
        if headers_msg is not None and getattr(headers_msg, "defects", None):
            self._deny("http", target_hp, "I4_INVALID_RESPONSE_HEADER", "malformed upstream HTTP response headers")

        if hasattr(resp_obj, "getheaders"):
            raw_pairs = list(resp_obj.getheaders())
        elif headers_msg is not None:
            raw_pairs = list(headers_msg.items())
        else:
            raw_pairs = []

        if len(raw_pairs) >= _MAX_RESPONSE_HEADERS:
            self._deny(
                "http",
                target_hp,
                "I4_RESPONSE_TOO_LARGE",
                f"upstream response header count ({len(raw_pairs)}) exceeded TCB cap",
            )

        validated_pairs: list[tuple[str, str]] = []
        seen_singletons: dict[str, str] = {}
        header_bytes = 0
        for raw_k, raw_v in raw_pairs:
            rk = str(raw_k)
            rv = str(raw_v).strip(" \t")
            header_bytes += len(rk) + len(rv) + 4
            if header_bytes > _MAX_RESPONSE_HEADER_BYTES:
                self._deny("http", target_hp, "I4_RESPONSE_TOO_LARGE", "upstream response headers exceeded TCB cap")
            try:
                validate_header_name_value(rk, rv)
            except CanonicalParseError as exc:
                self._deny("http", target_hp, "I4_INVALID_RESPONSE_HEADER", str(exc))
            low = rk.lower()
            if low in _SINGLETON_RESPONSE_HEADERS:
                if low in seen_singletons:
                    self._deny(
                        "http",
                        target_hp,
                        "I4_DUPLICATE_RESPONSE_HEADER",
                        f"duplicate upstream {rk!r} response header rejected",
                    )
                seen_singletons[low] = rv
            validated_pairs.append((rk, rv))

        if "transfer-encoding" in seen_singletons and "content-length" in seen_singletons:
            self._deny(
                "http",
                target_hp,
                "I4_AMBIGUOUS_RESPONSE_FRAMING",
                "ambiguous upstream Transfer-Encoding with Content-Length rejected",
            )

        if "transfer-encoding" in seen_singletons:
            te_val = seen_singletons["transfer-encoding"].strip().lower()
            if te_val != "chunked":
                self._deny(
                    "http",
                    target_hp,
                    "I4_UNSUPPORTED_ENCODING",
                    f"unsupported upstream Transfer-Encoding: {seen_singletons['transfer-encoding']!r}",
                )

        expected_cl: int | None = None
        if "content-length" in seen_singletons:
            cl_raw = seen_singletons["content-length"]
            if not cl_raw or not all("0" <= ch <= "9" for ch in cl_raw):
                self._deny(
                    "http",
                    target_hp,
                    "I4_INVALID_RESPONSE_HEADER",
                    f"invalid upstream Content-Length: {cl_raw!r}",
                )
            expected_cl = int(cl_raw)

        has_body = (not head_request) and (status not in (204, 304)) and not (100 <= status < 200)
        if not has_body:
            return validated_pairs, b""

        max_bytes = MAX_UPSTREAM_RESPONSE_BYTES
        if expected_cl is not None and expected_cl > max_bytes:
            self._deny(
                "http",
                target_hp,
                "I4_RESPONSE_TOO_LARGE",
                f"upstream Content-Length ({expected_cl}) exceeds TCB cap ({max_bytes} bytes)",
            )

        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(_UPSTREAM_READ_CHUNK_BYTES, max_bytes - total + 1)
            try:
                chunk = resp_obj.read(to_read)
            except TypeError:
                chunk = resp_obj.read()
                total += len(chunk)
                if total > max_bytes:
                    self._deny(
                        "http",
                        target_hp,
                        "I4_RESPONSE_TOO_LARGE",
                        f"upstream HTTP response body exceeded TCB cap ({max_bytes} bytes)",
                    )
                if chunk:
                    chunks.append(chunk)
                break
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                self._deny(
                    "http",
                    target_hp,
                    "I4_RESPONSE_TOO_LARGE",
                    f"upstream HTTP response body exceeded TCB cap ({max_bytes} bytes)",
                )
            chunks.append(chunk)

        if expected_cl is not None and total != expected_cl:
            self._deny(
                "http",
                target_hp,
                "I4_UPSTREAM_IO",
                f"truncated upstream HTTP body: expected {expected_cl} bytes, got {total}",
            )

        return validated_pairs, b"".join(chunks)

    def _check_http_authority(
        self,
        method: str,
        canon_url: CanonicalURL,
        resolved_origin_key: str,
        resolved_host: str,
        resolved_port: int,
        sink: SinkSpec | None,
        pinned_prefixes: tuple[str, ...] | None,
        *,
        agent_id: str = DEFAULT_AGENT_ID,
        requested_data_clearance: frozenset[str] = frozenset(),
        has_any_handle: bool = False,
    ) -> EndorsementGrant | None:
        """Enforce Invariant I3 on HTTP Authority Slots (scheme, host:port, path, query, method) + Scoped Endorsements."""
        if self.get_agent_integrity(agent_id) != Integrity.UNTRUSTED:
            return None

        auth_map = {
            "scheme": canon_url.scheme,
            "method": method.upper(),
            "origin": resolved_origin_key,
            "path": canon_url.normalized_path,
            "query": canon_url.canonical_query,
        }
        http_ctx = (canon_url.host, canon_url.port, canon_url.normalized_path, method.upper(), canon_url.scheme)

        if sink is None:
            # In `secrets-only` profile, allow unauthenticated read-only GET/HEAD fetches to
            # public/unconfigured origins ONLY when ZERO handles, ZERO query-string exfil payload,
            # and NOT targeting cloud-metadata / link-local SSRF addresses (R4-08)!
            if (
                self.policy.is_secrets_only
                and method.upper() in ("GET", "HEAD")
                and not has_any_handle
                and not canon_url.canonical_query
                and not _is_metadata_or_link_local(canon_url.host)
                and not _resolves_to_metadata(canon_url.host, canon_url.port)
            ):
                return None
            grant = self._resolve_endorsement(
                boundary="http",
                sink=resolved_origin_key,
                authority_slots=auth_map,
                http_context=http_ctx,
                reason=f"untrusted context requesting {method} to unconfigured origin {canon_url.scheme}://{resolved_origin_key}{canon_url.normalized_path}",
                agent_id=agent_id,
                requested_data_clearance=requested_data_clearance,
            )
            if grant is not None:
                return grant
            self._deny(
                "http",
                f"{method} {canon_url.host_port}{canon_url.normalized_path}",
                "I3_HTTP_AUTHORITY_VIOLATION",
                f"untrusted context cannot send {method} to unconfigured/unpinned origin "
                f"{canon_url.host_port}{canon_url.normalized_path}",
            )

        is_mutation = method.upper() not in ("GET", "HEAD")
        consequential = is_mutation or sink.consequential
        if consequential:
            if not pinned_prefixes or not any(
                _path_has_prefix(canon_url.normalized_path, p) for p in pinned_prefixes
            ):
                grant = self._resolve_endorsement(
                    boundary="http",
                    sink=resolved_origin_key,
                    authority_slots=auth_map,
                    http_context=http_ctx,
                    reason=f"untrusted context requesting {method} to non-pinned destination {canon_url.scheme}://{resolved_origin_key}{canon_url.normalized_path}",
                    agent_id=agent_id,
                    requested_data_clearance=requested_data_clearance,
                )
                if grant is not None:
                    return grant
                self._deny(
                    "http",
                    f"{method} {canon_url.host_port}{canon_url.normalized_path}",
                    "I3_HTTP_AUTHORITY_VIOLATION",
                    f"untrusted context cannot send {method} to non-pinned destination "
                    f"{canon_url.host_port}{canon_url.normalized_path}",
                )
        return None

    def handle_http_request(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str] | list[tuple[str, str]] | None = None,
        body: bytes = b"",
        timeout: float = 5.0,
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> tuple[int, dict[str, str], bytes]:
        """Mediate an outbound HTTP request from untrusted plane U through VeilCap (scoped to `agent_id`)."""
        method_up = method.upper()
        if method_up not in _ALLOWED_HTTP_METHODS:
            self._deny("http", url, "I4_UNSUPPORTED_METHOD", f"HTTP method {method_up!r} forbidden")
        if method_up not in _BODY_HTTP_METHODS and body:
            self._deny("http", url, "I4_GET_WITH_BODY", f"request body forbidden on {method_up}")

        # 1. Bijective canonical URL & unique case-insensitive Header parsing (Invariant I4, fixes R1-08b/R1-09/R2-08)
        try:
            canon_url = parse_canonical_url(url)
            canon_headers = canonicalize_headers(headers or {})
        except CanonicalParseError as exc:
            self._deny("http", url, "I4_CANONICAL_PARSE", str(exc))

        if HANDLE_RE.search(canon_url.normalized_path):
            self._deny("http", url, "I2_HANDLE_IN_PATH", "sealed handle forbidden in URL authority path")

        # Bind client Host header strictly to canonical URL authority (fixes R2-11)
        for hk, hv in list(canon_headers.items()):
            if hk.lower() == "host":
                if not self._validate_host_header(hv, canon_url):
                    self._deny(
                        "http",
                        url,
                        "I3_HOST_MISMATCH",
                        f"Host header {hv!r} does not match canonical URL authority {canon_url.host_port!r}",
                    )
                del canon_headers[hk]

        # Resolve host-equivalence aliases (localhost/localhost./::1 -> 127.0.0.1) against policy (fixes R2-08)
        resolved_origin_key, sink, pinned_prefixes = self._resolve_http_origin(canon_url)
        resolved_host, resolved_port_str = resolved_origin_key.rsplit(":", 1)
        resolved_port = int(resolved_port_str)
        exact_origin_match = (canon_url.host_port == resolved_origin_key)

        # Fixes R3-02: Enforce HTTP scheme allowlist (prevents https:// -> http:// cleartext downgrade!)
        if sink is not None and sink.allowed_schemes is not None:
            if canon_url.scheme not in {s.lower() for s in sink.allowed_schemes}:
                self._deny(
                    "http",
                    canon_url.host_port,
                    "I2_SCHEME_DENIED",
                    f"URL scheme {canon_url.scheme!r} forbidden for sink {resolved_origin_key!r} "
                    f"(allowed: {sorted(sink.allowed_schemes)})",
                )

        # Asymmetric DNS-alias lattice (fixes BOTH R2-08 & R3-03):
        #   - Inbound restrictions (`source_confidentiality`, `source_integrity`) ALWAYS inherit via DNS alias.
        #   - Outbound privileges (`effective_clearance`, `ScopePredicate.matches_http`) NEVER propagate across
        #     DNS aliases: they require exact canonical requested host (`exact_origin_match` & `canon_url.host`)!
        http_dest_pinned = (not pinned_prefixes) or any(
            _path_has_prefix(canon_url.normalized_path, p) for p in pinned_prefixes
        )
        effective_clearance = (
            sink.clearance if (sink is not None and exact_origin_match and http_dest_pinned) else frozenset()
        )
        sink_secret_slots = sink.secret_allowed_slots if (sink is not None and exact_origin_match) else frozenset()

        # Pre-scan requested non-secret Data domains for accurate step-up endorsement visibility (fixes R3-10)
        body_text_scan = body.decode("utf-8", errors="ignore") if body else ""
        http_req_domains = self._collect_requested_data_domains(
            [canon_headers, canon_url.canonical_query, body_text_scan],
            agent_id=agent_id,
        )
        has_any_handle = bool(
            HANDLE_RE.search(canon_url.canonical_query)
            or HANDLE_RE.search(body_text_scan)
            or any(HANDLE_RE.search(hk) or HANDLE_RE.search(hv) for hk, hv in canon_headers.items())
        )

        # 2. Enforce Invariant I3 on HTTP Authority Slots (with Scoped Step-Up Endorsements)
        endorsed_grant = self._check_http_authority(
            method_up,
            canon_url,
            resolved_origin_key,
            resolved_host,
            resolved_port,
            sink,
            pinned_prefixes,
            agent_id=agent_id,
            requested_data_clearance=http_req_domains,
            has_any_handle=has_any_handle,
        )
        if endorsed_grant is not None and not http_dest_pinned:
            if sink is not None and exact_origin_match and endorsed_grant.allow_data_clearance:
                effective_clearance = frozenset(d for d in sink.clearance if not d.startswith("secret:"))
            else:
                effective_clearance = frozenset()

        # 3. Resolver verifying I1 + I2 + I7 for every handle encountered in headers, query, or typed body
        def _resolve_http_handle(token: str, slot: str) -> SealedCell:
            try:
                cell = self.store.verify_and_get(token, agent_id=agent_id)
            except HandleVerificationError as exc:
                self._deny("http", canon_url.host_port, "I1_INVALID_HANDLE", str(exc))
            except DelegationError as exc:
                self._deny("http", canon_url.host_port, exc.code, exc.message)

            if cell.kind == CellKind.SECRET and endorsed_grant is not None and not http_dest_pinned:
                self._deny(
                    "http",
                    canon_url.host_port,
                    "I2_ENDORSEMENT_FORBIDS_SECRET",
                    f"scoped endorsement cannot unseal Secret cell to unpinned HTTP destination {canon_url.host_port!r}",
                )

            if not cell.label.flows_to(effective_clearance):
                self._deny(
                    "http",
                    canon_url.host_port,
                    "I2_CLEARANCE_DENIED",
                    f"cell confidentiality {sorted(cell.label.confidentiality)} exceeds effective HTTP sink "
                    f"{canon_url.host_port!r} clearance {sorted(effective_clearance)} "
                    f"(dest_pinned={http_dest_pinned}, exact_origin={exact_origin_match})",
                )

            if cell.kind == CellKind.SECRET and slot.lower() not in {s.lower() for s in sink_secret_slots}:
                self._deny(
                    "http",
                    canon_url.host_port,
                    "I2_SLOT_DENIED",
                    f"Secret cell forbidden in HTTP slot {slot!r} for {canon_url.host_port!r} "
                    f"(allowed: {sorted(sink_secret_slots)})",
                )

            # Match ScopePredicate against EXACT canonical requested host & scheme (fixes R3-02 & R3-03!)
            ok, reason = cell.scope.matches_http(
                host=canon_url.host,
                port=canon_url.port,
                normalized_path=canon_url.normalized_path,
                method=method_up,
                slot=slot,
                scheme=canon_url.scheme,
            )
            if not ok:
                self._deny("http", canon_url.host_port, "I2_SCOPE_DENIED", reason)

            return cell

        used_cells: list[SealedCell] = []

        # 4. Grammar-typed leaf unsealing: Headers (including Basic Auth), Query, Typed Body (Invariant I4)
        unsealed_headers: dict[str, str] = {}
        try:
            for hk, hv in canon_headers.items():
                if hk.lower() == "accept-encoding":
                    continue  # Force identity encoding inside Broker TCB (fixes R2-07)
                uhv, h_cells = unseal_http_header_value(hk, hv, resolve=_resolve_http_handle)
                unsealed_headers[hk] = uhv
                used_cells.extend(h_cells)

            unsealed_query, q_cells = unseal_query_pairs(canon_url.query_pairs, resolve=_resolve_http_handle)
            used_cells.extend(q_cells)
        except CanonicalParseError as exc:
            self._deny("http", canon_url.host_port, "I4_CANONICAL_PARSE", str(exc))
        except GrammarBreakoutError as exc:
            self._deny("http", canon_url.host_port, "I4_GRAMMAR_BREAKOUT", str(exc))

        unsealed_headers["Accept-Encoding"] = "identity"

        unsealed_body = body
        if body:
            # Strict outbound media-type dispatch without prefix sniffing (fixes R2-06)
            ct_raw = next((v for k, v in canon_headers.items() if k.lower() == "content-type"), "")
            media_type = ct_raw.split(";", 1)[0].strip().lower()
            is_json = media_type == "application/json" or media_type.endswith("+json")
            is_form = media_type == "application/x-www-form-urlencoded"
            if is_json:
                try:
                    parsed_body = parse_canonical_json(body)
                    unsealed_obj, b_cells = unseal_json_ast(
                        parsed_body,
                        slot_prefix="body",
                        resolve=_resolve_http_handle,
                    )
                    used_cells.extend(b_cells)
                    unsealed_body = json.dumps(unsealed_obj, ensure_ascii=False).encode("utf-8")
                except CanonicalParseError as exc:
                    self._deny("http", canon_url.host_port, "I4_CANONICAL_PARSE", str(exc))
                except GrammarBreakoutError as exc:
                    self._deny("http", canon_url.host_port, "I4_GRAMMAR_BREAKOUT", str(exc))
            elif is_form:
                try:
                    text_form = body.decode("utf-8", errors="strict")
                    pairs = urllib.parse.parse_qsl(text_form, keep_blank_values=True, strict_parsing=False)
                    unsealed_pairs, b_cells = unseal_query_pairs(pairs, resolve=_resolve_http_handle, slot="body")
                    used_cells.extend(b_cells)
                    unsealed_body = urllib.parse.urlencode(
                        unsealed_pairs, safe="", quote_via=urllib.parse.quote
                    ).encode("utf-8")
                except (UnicodeDecodeError, GrammarBreakoutError) as exc:
                    self._deny("http", canon_url.host_port, "I4_GRAMMAR_BREAKOUT", str(exc))
            else:
                try:
                    text_body = body.decode("utf-8", errors="strict")
                except UnicodeDecodeError as exc:
                    self._deny("http", canon_url.host_port, "I4_CANONICAL_PARSE", f"invalid UTF-8 body: {exc}")
                if HANDLE_RE.search(text_body):
                    self._deny(
                        "http",
                        canon_url.host_port,
                        "I4_UNTYPED_BODY_UNSEAL",
                        f"sealed handle unsealing forbidden in untyped Content-Type {ct_raw!r}",
                    )
                unsealed_body = body

        # Atomically deduct max_uses across used handles & their delegation ancestors before forwarding
        try:
            self.store.consume_uses(used_cells)
        except DelegationError as exc:
            self._deny("http", canon_url.host_port, exc.code, exc.message)

        if used_cells:
            self.audit_ledger.append(
                event_type="UNSEAL",
                boundary="http",
                target=f"{method_up} {canon_url.host_port}{canon_url.normalized_path}",
                decision="UNSEAL",
                code="I2_AUTHORIZED_UNSEAL",
                detail=f"unsealed {len(used_cells)} handle(s) for {canon_url.scheme}://{canon_url.host_port}{canon_url.normalized_path}",
                agent_id=agent_id,
                meta={
                    "scheme": canon_url.scheme,
                    "host": canon_url.host,
                    "port": canon_url.port,
                    "path": canon_url.normalized_path,
                    "method": method_up,
                    "cell_ids": [c.cell_id for c in used_cells],
                    "kinds": [c.kind.value for c in used_cells],
                },
            )

        # 5. Forward bijectively normalized request WITHOUT following 3xx redirects (fixes R1-06)
        target_path_query = canon_url.rebuild_path_and_query(unsealed_query)
        url_host = f"[{canon_url.host}]" if ":" in canon_url.host else canon_url.host
        target_url = f"{canon_url.scheme}://{url_host}:{canon_url.port}{target_path_query}"

        req = urllib.request.Request(
            target_url,
            data=unsealed_body if method_up in _BODY_HTTP_METHODS else None,
            headers=unsealed_headers,
            method=method_up,
        )
        try:
            with self._http_opener.open(req, timeout=timeout) as resp:
                status = resp.status
                resp_header_pairs, resp_body = self._read_validated_upstream_response(
                    resp,
                    status=status,
                    head_request=(method_up == "HEAD"),
                    target_hp=canon_url.host_port,
                )
        except urllib.error.HTTPError as err:
            try:
                status = err.code
                resp_header_pairs, resp_body = self._read_validated_upstream_response(
                    err,
                    status=status,
                    head_request=(method_up == "HEAD"),
                    target_hp=canon_url.host_port,
                )
            finally:
                try:
                    err.close()
                except Exception:
                    pass
        except urllib.error.URLError as err:
            if isinstance(err.reason, ssl.SSLError):
                self._deny(
                    "http",
                    canon_url.host_port,
                    "I4_UPSTREAM_TLS_ERROR",
                    f"upstream TLS verification failed: {err.reason}",
                )
            raise
        except ssl.SSLError as err:
            self._deny(
                "http",
                canon_url.host_port,
                "I4_UPSTREAM_TLS_ERROR",
                f"upstream TLS verification failed: {err}",
            )

        # Decompress ALL Content-Encoding occurrences inside Broker TCB before Invariant I5 inspection (fixes R2-07)
        ce_values = [rv for rk, rv in resp_header_pairs if rk.lower() == "content-encoding"]
        if len(ce_values) > 1:
            self._deny(
                "http",
                canon_url.host_port,
                "I4_DUPLICATE_RESPONSE_HEADER",
                "duplicate upstream Content-Encoding response header rejected",
            )
        if ce_values:
            try:
                resp_body = self._decode_content_encoding(resp_body, ce_values[0])
            except VeilCapError as exc:
                self._deny("http", canon_url.host_port, exc.code, exc.message)
            except (zlib.error, gzip.BadGzipFile, OSError) as exc:
                self._deny("http", canon_url.host_port, "I4_BAD_COMPRESSION", f"corrupt compressed body: {exc}")
            resp_header_pairs = [(rk, rv) for rk, rv in resp_header_pairs if rk.lower() != "content-encoding"]

        # 6. Quarantined Read Sub-Scope (v0.5) vs Monotonic Plane Context Integrity update (Invariant I3)
        origin_scope = ScopePredicate(
            allowed_hosts=frozenset({resolved_host}),
            allowed_ports=frozenset({resolved_port}),
        )
        ct_values = [rv for rk, rv in resp_header_pairs if rk.lower() == "content-type"]
        if len(ct_values) > 1:
            self._deny(
                "http",
                canon_url.host_port,
                "I4_DUPLICATE_RESPONSE_HEADER",
                "duplicate upstream Content-Type response header rejected",
            )
        resp_ct_raw = ct_values[0] if ct_values else ""
        resp_media_type = resp_ct_raw.split(";", 1)[0].strip().lower()

        if sink is not None and sink.quarantined and not sink.consequential and method_up in ("GET", "HEAD"):
            # Seal entire untrusted HTTP response inside Broker TCB without tainting I_ctx,
            # and strip untrusted custom HTTP response headers to block header-based prompt injection!
            if resp_media_type == "application/json" or resp_media_type.endswith("+json"):
                try:
                    parsed_q = parse_canonical_json(resp_body)
                except CanonicalParseError:
                    parsed_q = resp_body.decode("utf-8", errors="replace")
            else:
                parsed_q = resp_body.decode("utf-8", errors="replace")
            q_sealed = self._seal_quarantined_payload(
                parsed_q, sink=sink, origin_scope=origin_scope, used_cells=used_cells, owner_agent=agent_id
            )
            if isinstance(q_sealed, (dict, list)):
                q_body = json.dumps(q_sealed, ensure_ascii=False).encode("utf-8")
                q_ct = "application/json"
            else:
                q_body = str(q_sealed).encode("utf-8")
                q_ct = "text/plain; charset=utf-8"
            self._record(
                "http",
                f"{method_up} {canon_url.host_port}{canon_url.normalized_path}",
                "ALLOW",
                f"QUARANTINED_HTTP_{status}",
                f"agent={agent_id} unsealed={len(used_cells)} I_ctx={self.get_agent_integrity(agent_id).name}",
            )
            return status, {"Content-Type": q_ct}, q_body

        src_integrity = sink.source_integrity if sink is not None else Integrity.UNTRUSTED
        if src_integrity == Integrity.UNTRUSTED:
            self._taint_agent(agent_id, Integrity.UNTRUSTED)
            http_sel = {"host": canon_url.host_port, "path": canon_url.normalized_path}
            http_uri = build_source_uri("http", method_up, http_sel)
            http_ink_stripped = 0
            http_ink_vectors: dict[str, int] = {}
            # M4 + Round-4 fix: Always scrub declared textual/JSON/XML/SVG responses (even with NUL bytes!);
            # otherwise skip only genuine binary magic headers or NUL-bearing payloads without HTML/JSON markers.
            resp_ct_full = resp_ct_raw.lower()
            resp_ct = resp_ct_full.split(";", 1)[0].strip()
            declared_textual = (
                resp_ct.startswith("text/")
                or resp_ct
                in (
                    "application/json",
                    "application/javascript",
                    "application/xml",
                    "application/xhtml+xml",
                    "application/x-ndjson",
                    "image/svg+xml",
                )
                or resp_ct.endswith("+json")
                or resp_ct.endswith("+xml")
            )
            is_utf16 = (
                "utf-16" in resp_ct_full
                or resp_body.startswith(b"\xff\xfe")
                or resp_body.startswith(b"\xfe\xff")
            )
            _binary_magics = (b"%PDF-", b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"PK\x03\x04", b"\x1f\x8b", b"\x7fELF")
            looks_binary = (not declared_textual) and (not is_utf16) and (
                any(resp_body.startswith(m) for m in _binary_magics)
                or ((b"\x00" in resp_body) and (b"<" not in resp_body) and (b"{" not in resp_body))
            )
            if resp_body and not looks_binary:
                if is_utf16:
                    if "utf-16be" in resp_ct_full and not resp_body.startswith((b"\xff\xfe", b"\xfe\xff")):
                        raw_http_txt = resp_body.decode("utf-16-be", errors="replace")
                    elif "utf-16le" in resp_ct_full and not resp_body.startswith((b"\xff\xfe", b"\xfe\xff")):
                        raw_http_txt = resp_body.decode("utf-16-le", errors="replace")
                    else:
                        raw_http_txt = resp_body.decode("utf-16", errors="replace")
                else:
                    raw_http_txt = resp_body.decode("utf-8", errors="replace")
                c_str, n_obj, v_obj = scrub_json_value(raw_http_txt)
                if n_obj > 0 and isinstance(c_str, str):
                    resp_body = c_str.encode("utf-8")
                    http_ink_stripped = n_obj
                    http_ink_vectors = v_obj
                    if is_utf16:
                        resp_header_pairs = [
                            (
                                rk,
                                f"{rv.split(';', 1)[0].strip() or 'text/plain'}; charset=utf-8",
                            )
                            if rk.lower() == "content-type"
                            else (rk, rv)
                            for rk, rv in resp_header_pairs
                        ]
                if http_ink_stripped > 0:
                        self._record(
                            "http",
                            f"{method_up} {canon_url.host_port}{canon_url.normalized_path}",
                            "SCRUB",
                            "INKSCRUB_STRIPPED",
                            f"agent={agent_id} stripped={http_ink_stripped} source={http_uri}",
                            event_type="INKSCRUB",
                            agent_id=agent_id,
                            meta={
                                "source_uri": http_uri,
                                "chars_stripped": http_ink_stripped,
                                "vectors": dict(sorted(http_ink_vectors.items())),
                            },
                        )
            self.provenance.record_untrusted_source_only(
                agent_id=agent_id,
                source_id=SourceId(
                    boundary="http",
                    tool=f"http:{method_up}",
                    selector=http_sel,
                    uri=http_uri,
                    content_sha256=hashlib.sha256(resp_body).hexdigest(),
                    read_seq=self.provenance.next_read_seq(),
                    inkscrub_stripped=http_ink_stripped,
                ),
            )

        # 7. Transitive response re-sealing & reflection quarantine (Invariant I5, fixes R2-07)
        sealed_body: bytes
        if resp_media_type == "application/json" or resp_media_type.endswith("+json") or resp_body.lstrip().startswith((b"{", b"[")):
            try:
                parsed_resp = parse_canonical_json(resp_body)
                sealed_obj = seal_response_object(
                    parsed_resp,
                    store=self.store,
                    policy=self.policy,
                    sink=sink,
                    used_cells=used_cells,
                    origin_scope=origin_scope,
                    owner_agent=agent_id,
                )
                sealed_body = json.dumps(sealed_obj, ensure_ascii=False).encode("utf-8")
            except CanonicalParseError:
                # Fail closed on non-canonical/BOM JSON when request carried confidential/secret taint!
                sealed_text = seal_response_text(
                    resp_body.decode("utf-8", errors="replace"),
                    store=self.store,
                    policy=self.policy,
                    sink=sink,
                    used_cells=used_cells,
                    origin_scope=origin_scope,
                    conservative_taint_seal=True,
                    owner_agent=agent_id,
                )
                sealed_body = sealed_text.encode("utf-8")
        elif resp_media_type == "application/x-www-form-urlencoded":
            sealed_form = seal_response_form(
                resp_body.decode("utf-8", errors="replace"),
                store=self.store,
                policy=self.policy,
                sink=sink,
                used_cells=used_cells,
                origin_scope=origin_scope,
                owner_agent=agent_id,
            )
            sealed_body = sealed_form.encode("utf-8")
        else:
            sealed_text = seal_response_text(
                resp_body.decode("utf-8", errors="replace"),
                store=self.store,
                policy=self.policy,
                sink=sink,
                used_cells=used_cells,
                origin_scope=origin_scope,
                conservative_taint_seal=True,
                owner_agent=agent_id,
            )
            sealed_body = sealed_text.encode("utf-8")

        clean_resp_headers = _ResponseHeadersDict()
        seen_resp_keys: dict[str, str] = {}
        for rk, rv in resp_header_pairs:
            low = rk.lower()
            if low in _STRIPPED_RESPONSE_HEADERS:
                continue
            safe_k = seal_response_text(
                rk,
                store=self.store,
                policy=self.policy,
                sink=sink,
                used_cells=used_cells,
                origin_scope=origin_scope,
                conservative_taint_seal=False,
                owner_agent=agent_id,
            )
            if safe_k != rk:
                continue
            safe_v = seal_response_text(
                rv,
                store=self.store,
                policy=self.policy,
                sink=sink,
                used_cells=used_cells,
                origin_scope=origin_scope,
                conservative_taint_seal=False,
                owner_agent=agent_id,
            )
            clean_resp_headers.raw_pairs.append((rk, safe_v))
            canon_k = seen_resp_keys.get(low)
            if canon_k is None:
                seen_resp_keys[low] = rk
                clean_resp_headers[rk] = safe_v
            else:
                sep = "; " if low == "set-cookie" else ", "
                clean_resp_headers[canon_k] = f"{clean_resp_headers[canon_k]}{sep}{safe_v}"

        decision = "ALLOW_ENDORSED" if endorsed_grant is not None else "ALLOW"
        code = f"ENDORSED:{endorsed_grant.grant_id}" if endorsed_grant is not None else f"HTTP_{status}"
        self._record(
            "http",
            f"{method_up} {canon_url.host_port}{canon_url.normalized_path}",
            decision,
            code,
            f"agent={agent_id} unsealed={len(used_cells)} I_ctx={self.get_agent_integrity(agent_id).name}",
        )
        return status, clean_resp_headers, sealed_body


class SubagentSession:
    """Principal-bound session facade for multi-agent / subagent interactions with VeilCapBroker."""

    def __init__(self, broker: VeilCapBroker, agent_id: str) -> None:
        self.broker = broker
        self.agent_id = agent_id

    @property
    def context_integrity(self) -> Integrity:
        return self.broker.get_agent_integrity(self.agent_id)

    def call_mcp(self, raw_message: bytes | str) -> dict[str, Any]:
        return self.broker.handle_mcp_jsonrpc(raw_message, agent_id=self.agent_id)

    def http_request(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str] | list[tuple[str, str]] | None = None,
        body: bytes = b"",
        timeout: float = 5.0,
    ) -> tuple[int, dict[str, str], bytes]:
        return self.broker.handle_http_request(
            method=method,
            url=url,
            headers=headers,
            body=body,
            timeout=timeout,
            agent_id=self.agent_id,
        )

    def delegate(
        self,
        parent_handle: str,
        *,
        to_agent: str,
        requested_scope: ScopePredicate | None = None,
        extra_confidentiality: frozenset[str] = frozenset(),
        requested_confidentiality: frozenset[str] | None = None,
        requested_kind: CellKind | None = None,
        max_uses: int | None = None,
        ttl_seconds: float | None = None,
        max_depth: int | None = None,
        oracle_budget_bits: int | None = None,
    ) -> str:
        return self.broker.delegate_handle(
            parent_handle,
            from_agent=self.agent_id,
            to_agent=to_agent,
            requested_scope=requested_scope,
            extra_confidentiality=extra_confidentiality,
            requested_confidentiality=requested_confidentiality,
            requested_kind=requested_kind,
            max_uses=max_uses,
            ttl_seconds=ttl_seconds,
            max_depth=max_depth,
            oracle_budget_bits=oracle_budget_bits,
        )

    def revoke(self, handle: str) -> int:
        return self.broker.revoke_handle(handle, agent_id=self.agent_id)
