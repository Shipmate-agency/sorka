"""Sealed Capability Store Sigma: opaque HMAC handles, typed cells, DAG delegation lineage, and oracle ledger."""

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
from typing import Any, Callable

from .lattice import CellKind, Integrity, Label, ScopePredicate

# Format-preserving opaque handle grammar:
#   veil_sec_<12-hex-id>_<16-hex-mac>
#   veil_dat_<12-hex-id>_<16-hex-mac>
HANDLE_RE = re.compile(r"veil_(sec|dat)_([0-9a-f]{12})_([0-9a-f]{16})")

DEFAULT_AGENT_ID = "root"
_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


class HandleVerificationError(Exception):
    """Raised when a handle token has an invalid HMAC or unknown ID."""


class OracleBudgetError(Exception):
    """Raised when a Secret cell is probed, non-structural JSON is projected, or B_oracle is exhausted."""


class DelegationError(Exception):
    """Raised when cross-agent handle delegation, attenuation, ownership, TTL, use-count, or revocation fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


def _validate_agent_id(agent_id: str) -> str:
    if not isinstance(agent_id, str) or not _AGENT_ID_RE.fullmatch(agent_id):
        raise DelegationError("I7_INVALID_AGENT_ID", f"invalid agent_id: {agent_id!r}")
    return agent_id


@dataclass
class SealedCell:
    """Internal sealed cell stored exclusively inside the VeilCap Broker TCB."""

    handle: str
    cell_id: str
    value: bytes
    label: Label
    kind: CellKind
    scope: ScopePredicate = field(default_factory=ScopePredicate)
    oracle_budget_bits: int = 0
    root_ids: frozenset[str] = field(default_factory=frozenset)
    content_keys: frozenset[str] = field(default_factory=frozenset)
    # Typed cell distinction (fixes R1-05): only Broker-sealed JSON objects/blobs may be projected;
    # flat text cells minted via veil_concat / veil_template are strictly non-structural!
    structural_json: bool = False
    # Provenance isolation (fixes R3-01): True for cells synthesized purely from Plane-U public literals
    # (C == empty, no Broker-minted confidential inputs); these can NEVER be promoted to Secret/confidential
    # or mutate the session content-addressed oracle ledger!
    synthetic_public: bool = False
    # v0.6 Multi-Agent Cryptographic Delegation & DAG Lineage:
    owner_agent: str = DEFAULT_AGENT_ID
    parent_id: str | None = None
    ancestor_ids: frozenset[str] = field(default_factory=frozenset)
    delegation_depth: int = 0
    max_depth: int | None = None
    max_uses: int | None = None
    uses_consumed: int = 0
    expires_at: float | None = None
    revoked: bool = False

    def as_text(self) -> str:
        return self.value.decode("utf-8", errors="strict")


class SealedStore:
    """Cryptographic session-scoped capability store Sigma with DAG attenuation & oracle ledger."""

    def __init__(
        self,
        session_id: str | None = None,
        session_key: bytes | None = None,
        *,
        default_data_budget_bits: int = 4,
        domain_session_budget_bits: int = 8,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.session_id = session_id or secrets.token_hex(8)
        self._key = session_key or secrets.token_bytes(32)
        self._default_data_budget_bits = max(0, int(default_data_budget_bits))
        self._domain_session_budget_bits = max(0, int(domain_session_budget_bits))
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.RLock()
        self._cells_by_handle: dict[str, SealedCell] = {}
        self._cells_by_id: dict[str, SealedCell] = {}
        self._children_by_id: dict[str, set[str]] = {}
        # Session-global content-addressed & domain-addressed oracle ledgers (fixes R1-02):
        # Re-fetching the same confidential value or delegating to N children NEVER mints new oracle bits!
        self._content_oracle_budget: dict[str, int] = {}
        self._domain_oracle_budget: dict[str, int] = {}

    def _compute_mac(self, kind: CellKind, cell_id: str, owner_agent: str = DEFAULT_AGENT_ID) -> str:
        msg = f"{kind.value}|{cell_id}|{self.session_id}|{owner_agent}".encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:16]

    def _content_key(self, raw: bytes, domains: frozenset[str]) -> str:
        dom_tag = ",".join(sorted(domains)).encode("utf-8")
        return hmac.new(self._key, b"content|" + dom_tag + b"|" + raw, hashlib.sha256).hexdigest()[:24]

    def _lineage_ids(self, cell: SealedCell) -> frozenset[str]:
        """Return cell's own ID plus all ancestor IDs in the delegation/derivation DAG."""
        return cell.ancestor_ids | {cell.cell_id}

    def _effective_expiry(self, cell: SealedCell) -> float | None:
        exps = [
            self._cells_by_id[cid].expires_at
            for cid in self._lineage_ids(cell)
            if cid in self._cells_by_id and self._cells_by_id[cid].expires_at is not None
        ]
        return min(exps) if exps else None

    def _effective_remaining_uses(self, cell: SealedCell) -> int | None:
        rems: list[int] = []
        for cid in self._lineage_ids(cell):
            c = self._cells_by_id.get(cid)
            if c is not None and c.max_uses is not None:
                rems.append(max(0, c.max_uses - c.uses_consumed))
        return min(rems) if rems else None

    def _effective_oracle_budget(self, cell: SealedCell) -> int:
        if cell.kind == CellKind.SECRET:
            return 0
        caps: list[int] = [cell.oracle_budget_bits]
        for cid in cell.ancestor_ids | cell.root_ids:
            c = self._cells_by_id.get(cid)
            if c is not None:
                caps.append(c.oracle_budget_bits)
        for ck in cell.content_keys:
            caps.append(self._content_oracle_budget.get(ck, 0))
        for dom in cell.label.confidentiality:
            caps.append(self._domain_oracle_budget.get(dom, self._domain_session_budget_bits))
        return max(0, min(caps)) if caps else 0

    def _check_lifecycle(self, cell: SealedCell) -> None:
        """Enforce cascading revocation, TTL expiration, and max_uses across full ancestor DAG."""
        now = self._clock()
        for cid in self._lineage_ids(cell):
            c = self._cells_by_id.get(cid)
            if c is None:
                continue
            if c.revoked:
                raise DelegationError(
                    "I7_HANDLE_REVOKED",
                    f"handle {cell.cell_id} invalidated by revoked {'self' if cid == cell.cell_id else f'ancestor {cid}'}",
                )
            if c.expires_at is not None and now >= c.expires_at:
                raise DelegationError(
                    "I7_HANDLE_EXPIRED",
                    f"handle {cell.cell_id} expired via {'self' if cid == cell.cell_id else f'ancestor {cid}'}",
                )
            if c.max_uses is not None and c.uses_consumed >= c.max_uses:
                raise DelegationError(
                    "I7_USES_EXHAUSTED",
                    f"handle {cell.cell_id} exhausted max_uses via {'self' if cid == cell.cell_id else f'ancestor {cid}'} "
                    f"({c.uses_consumed}/{c.max_uses})",
                )

    def _ensure_ledgers(
        self,
        *,
        content_keys: frozenset[str],
        domains: frozenset[str],
        initial_budget: int,
    ) -> int:
        """Initialize any unseen confidential content/domain ledger entries and return effective bits.

        Fixes R2-12a: Public cells (empty domains) NEVER touch `_content_oracle_budget`,
        and unseen confidential content entries initialize strictly to `self._default_data_budget_bits`
        (capped by `initial_budget` on the returned cell only), preventing zero-handle pre-poisoning!
        """
        if not domains:
            return initial_budget

        for ck in content_keys:
            if ck not in self._content_oracle_budget:
                self._content_oracle_budget[ck] = self._default_data_budget_bits
        for dom in domains:
            if dom not in self._domain_oracle_budget:
                self._domain_oracle_budget[dom] = self._domain_session_budget_bits

        caps = [initial_budget]
        caps.extend(self._content_oracle_budget[ck] for ck in content_keys)
        caps.extend(self._domain_oracle_budget[dom] for dom in domains)
        return min(caps) if caps else initial_budget

    def _consume_oracle_bits(self, cell: SealedCell, cost_bits: int = 1) -> None:
        """Atomically verify and deduct oracle bits across cell, ancestors, root_ids, content_keys, and domains."""
        with self._lock:
            if cell.kind == CellKind.SECRET:
                raise OracleBudgetError("oracle inspection strictly forbidden on Secret cells (B_oracle=0)")

            budget_cell_ids = (cell.root_ids | cell.ancestor_ids | {cell.cell_id})
            for cid in budget_cell_ids:
                c = self._cells_by_id[cid]
                if c.oracle_budget_bits < cost_bits:
                    raise OracleBudgetError(
                        f"oracle bit budget exhausted for lineage cell {cid} (remaining={c.oracle_budget_bits})"
                    )
            for ck in cell.content_keys:
                rem = self._content_oracle_budget.get(ck, 0)
                if rem < cost_bits:
                    raise OracleBudgetError(
                        f"content-addressed oracle bit budget exhausted (remaining={rem})"
                    )
            for dom in cell.label.confidentiality:
                rem = self._domain_oracle_budget.get(dom, self._domain_session_budget_bits)
                if rem < cost_bits:
                    raise OracleBudgetError(
                        f"domain oracle bit budget exhausted for domain {dom!r} (remaining={rem})"
                    )

            # Deduct atomically across full DAG lineage, content ledger, and domain ledger
            for cid in budget_cell_ids:
                self._cells_by_id[cid].oracle_budget_bits -= cost_bits
            for ck in cell.content_keys:
                self._content_oracle_budget[ck] -= cost_bits
            for dom in cell.label.confidentiality:
                self._domain_oracle_budget[dom] = self._domain_oracle_budget.get(dom, self._domain_session_budget_bits) - cost_bits

            cell.oracle_budget_bits = self._effective_oracle_budget(cell)

    def consume_uses(self, cells: list[SealedCell]) -> None:
        """Atomically check and consume execution uses across all used cells and their bounded ancestors.

        Counts exact multiplicity (R4-09): referencing the same `max_uses=1` handle twice inside one
        payload (`{"k1": h, "k2": h}`) requires 2 remaining uses and fails closed with `I7_USES_EXHAUSTED`.
        """
        if not cells:
            return
        with self._lock:
            demand_by_id: dict[str, int] = {}
            for cell in cells:
                self._check_lifecycle(cell)
                for cid in self._lineage_ids(cell):
                    demand_by_id[cid] = demand_by_id.get(cid, 0) + 1

            # Pre-check every affected node against total intra-request demand before mutating any counter
            for cid, demand in demand_by_id.items():
                c = self._cells_by_id.get(cid)
                if c is None:
                    continue
                if c.max_uses is not None and c.uses_consumed + demand > c.max_uses:
                    raise DelegationError(
                        "I7_USES_EXHAUSTED",
                        f"capability {cid} has exhausted max_uses ({c.uses_consumed}+{demand}>{c.max_uses})",
                    )

            for cid, demand in demand_by_id.items():
                c = self._cells_by_id.get(cid)
                if c is not None:
                    c.uses_consumed += demand

    def seal(
        self,
        value: bytes | str,
        *,
        label: Label,
        kind: CellKind,
        scope: ScopePredicate | None = None,
        oracle_budget_bits: int | None = None,
        root_ids: frozenset[str] | None = None,
        content_keys: frozenset[str] | None = None,
        structural_json: bool = False,
        synthetic_public: bool = False,
        owner_agent: str = DEFAULT_AGENT_ID,
        parent_id: str | None = None,
        ancestor_ids: frozenset[str] | None = None,
        delegation_depth: int = 0,
        max_depth: int | None = None,
        max_uses: int | None = None,
        expires_at: float | None = None,
    ) -> SealedCell:
        owner = _validate_agent_id(owner_agent)
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        with self._lock:
            cell_id = secrets.token_hex(6)  # 12 hex chars
            mac = self._compute_mac(kind, cell_id, owner)
            handle = f"veil_{kind.value}_{cell_id}_{mac}"

            # Only Broker-provenance confidential cells participate in the domain-partitioned content ledger (fixes R2-12a & R3-01)
            if label.confidentiality and not synthetic_public:
                ck_self = self._content_key(raw, label.confidentiality)
                cks = (content_keys | {ck_self}) if content_keys else frozenset({ck_self})
            else:
                cks = content_keys or frozenset()

            # Invariant I6: Secret cells ALWAYS have B_oracle = 0; never overwrite an existing positive ledger
            # from a delegated/synthetic path (fixes R3-01)
            if kind == CellKind.SECRET:
                budget = 0
                if parent_id is None and not synthetic_public:
                    for ck in cks:
                        self._content_oracle_budget[ck] = 0
            else:
                req_budget = self._default_data_budget_bits if oracle_budget_bits is None else max(0, int(oracle_budget_bits))
                budget = self._ensure_ledgers(
                    content_keys=cks,
                    domains=label.confidentiality,
                    initial_budget=req_budget,
                )

            roots = root_ids if root_ids else frozenset({cell_id})
            ancestors = frozenset(ancestor_ids) if ancestor_ids else frozenset()
            if parent_id is not None:
                ancestors = ancestors | {parent_id}

            cell = SealedCell(
                handle=handle,
                cell_id=cell_id,
                value=raw,
                label=label,
                kind=kind,
                scope=scope or ScopePredicate(),
                oracle_budget_bits=budget,
                root_ids=roots,
                content_keys=cks,
                structural_json=structural_json,
                synthetic_public=synthetic_public,
                owner_agent=owner,
                parent_id=parent_id,
                ancestor_ids=ancestors,
                delegation_depth=delegation_depth,
                max_depth=max_depth,
                max_uses=max_uses,
                uses_consumed=0,
                expires_at=expires_at,
                revoked=False,
            )
            self._cells_by_handle[handle] = cell
            self._cells_by_id[cell_id] = cell
            for aid in ancestors:
                self._children_by_id.setdefault(aid, set()).add(cell_id)
            return cell

    def verify_and_get(self, handle: str, *, agent_id: str = DEFAULT_AGENT_ID) -> SealedCell:
        """Verify principal-bound HMAC authenticity, ownership, revocation, TTL, and remaining uses."""
        m = HANDLE_RE.fullmatch(handle)
        if not m:
            raise HandleVerificationError(f"malformed handle token: {handle!r}")
        kind_str, cell_id, provided_mac = m.groups()
        kind = CellKind(kind_str)

        with self._lock:
            cell = self._cells_by_handle.get(handle)
            if cell is not None:
                owner_expected_mac = self._compute_mac(kind, cell_id, cell.owner_agent)
                if not hmac.compare_digest(provided_mac, owner_expected_mac):
                    raise HandleVerificationError(f"forged handle MAC for id={cell_id}")
                if cell.owner_agent != agent_id:
                    raise DelegationError(
                        "I7_OWNER_MISMATCH",
                        f"handle {cell_id} is bound to agent {cell.owner_agent!r}, cannot be used by {agent_id!r}",
                    )
            else:
                expected_mac = self._compute_mac(kind, cell_id, agent_id)
                if not hmac.compare_digest(provided_mac, expected_mac):
                    raise HandleVerificationError(f"forged handle MAC for id={cell_id}")
                raise HandleVerificationError(f"unknown or expired handle id={cell_id}")

            self._check_lifecycle(cell)
            return cell

    def find_handles_in_text(self, text: str) -> list[str]:
        """Return all handle-shaped tokens embedded in text (preserving order)."""
        return [m.group(0) for m in HANDLE_RE.finditer(text)]

    def all_cells(self) -> list[SealedCell]:
        with self._lock:
            return list(self._cells_by_handle.values())

    # ------------------------------------------------------------------
    # v0.6 Cross-Agent Cryptographic Handle Attenuation & DAG Revocation
    # ------------------------------------------------------------------

    def delegate(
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
        context_integrity: Integrity = Integrity.TRUSTED,
    ) -> SealedCell:
        """Mint a cryptographically attenuated child handle bound to `to_agent` with monotonic narrowing.

        Guarantees (fail-closed on ANY widening or downgrade):
          - Scope: Pi_child = Pi_parent meet Pi_req <= Pi_parent
          - Confidentiality: C_child >= C_parent
          - Integrity: I_child = I_parent meet I_ctx <= I_parent
          - Kind: SECRET cannot be downgraded to DATA
          - Budget: B_oracle_child <= B_oracle_parent (0 for SECRET), shared DAG/content/domain ledgers
          - Lifecycle: max_uses <= parent remaining, expires_at <= parent expires_at, max_depth < parent max_depth
        """
        _validate_agent_id(from_agent)
        target_agent = _validate_agent_id(to_agent)

        with self._lock:
            return self._delegate_locked(
                parent_handle,
                from_agent=from_agent,
                target_agent=target_agent,
                requested_scope=requested_scope,
                extra_confidentiality=extra_confidentiality,
                requested_confidentiality=requested_confidentiality,
                requested_kind=requested_kind,
                max_uses=max_uses,
                ttl_seconds=ttl_seconds,
                max_depth=max_depth,
                oracle_budget_bits=oracle_budget_bits,
                context_integrity=context_integrity,
            )

    def _delegate_locked(
        self,
        parent_handle: str,
        *,
        from_agent: str,
        target_agent: str,
        requested_scope: ScopePredicate | None,
        extra_confidentiality: frozenset[str],
        requested_confidentiality: frozenset[str] | None,
        requested_kind: CellKind | None,
        max_uses: int | None,
        ttl_seconds: float | None,
        max_depth: int | None,
        oracle_budget_bits: int | None,
        context_integrity: Integrity,
    ) -> SealedCell:
        parent = self.verify_and_get(parent_handle, agent_id=from_agent)

        # 1. Delegation depth attenuation
        if parent.max_depth is not None:
            if parent.max_depth <= 0:
                raise DelegationError(
                    "I7_MAX_DEPTH_EXCEEDED",
                    f"handle {parent.cell_id} has max_depth=0 and cannot be re-delegated",
                )
            allowed_max_depth = parent.max_depth - 1
            if max_depth is not None:
                if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 0:
                    raise DelegationError("I7_DEPTH_WIDENING", f"invalid max_depth: {max_depth!r}")
                if max_depth > allowed_max_depth:
                    raise DelegationError(
                        "I7_DEPTH_WIDENING",
                        f"requested max_depth={max_depth} exceeds parent remaining depth {allowed_max_depth}",
                    )
                child_max_depth: int | None = max_depth
            else:
                child_max_depth = allowed_max_depth
        else:
            if max_depth is not None:
                if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 0:
                    raise DelegationError("I7_DEPTH_WIDENING", f"invalid max_depth: {max_depth!r}")
                child_max_depth = max_depth
            else:
                child_max_depth = None

        # 2. CellKind non-downgrade (SECRET -> DATA strictly forbidden)
        if requested_kind is not None:
            if parent.kind == CellKind.SECRET and requested_kind != CellKind.SECRET:
                raise DelegationError(
                    "I7_KIND_DOWNGRADE",
                    "cannot downgrade Secret handle to Data via cross-agent delegation",
                )
            child_kind = requested_kind
        else:
            child_kind = parent.kind

        # 3. Confidentiality non-downgrade (C_child >= C_parent) & synthetic provenance guard (fixes R3-01)
        if requested_confidentiality is not None:
            if not parent.label.confidentiality.issubset(requested_confidentiality):
                raise DelegationError(
                    "I7_CONFIDENTIALITY_DOWNGRADE",
                    f"requested confidentiality {sorted(requested_confidentiality)} drops parent domains "
                    f"{sorted(parent.label.confidentiality)}",
                )
            child_conf = frozenset(requested_confidentiality) | frozenset(extra_confidentiality)
        else:
            child_conf = parent.label.confidentiality | frozenset(extra_confidentiality)

        if parent.synthetic_public and (child_kind == CellKind.SECRET or bool(child_conf)):
            raise DelegationError(
                "I7_SYNTHETIC_PROMOTION",
                "cannot promote Plane-U synthetic public cell into Secret kind or confidential domain",
            )

        # 4. Monotonic integrity meet
        child_integrity = parent.label.integrity.meet(context_integrity)
        child_label = Label(confidentiality=child_conf, integrity=child_integrity)

        # 5. Strictly attenuated scope (widening fails closed)
        if requested_scope is None:
            child_scope = parent.scope
        else:
            try:
                child_scope = parent.scope.attenuate(requested_scope)
            except ValueError as exc:
                raise DelegationError("I7_SCOPE_WIDENING", str(exc)) from exc

        # 6. TTL monotonicity (expires_at <= parent effective expiry)
        now = self._clock()
        parent_exp = self._effective_expiry(parent)
        if ttl_seconds is not None:
            if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)) or ttl_seconds <= 0:
                raise DelegationError("I7_INVALID_TTL", f"ttl_seconds must be positive, got {ttl_seconds!r}")
            req_exp = now + float(ttl_seconds)
            if parent_exp is not None and req_exp > parent_exp + 1e-9:
                raise DelegationError(
                    "I7_TTL_WIDENING",
                    f"requested ttl_seconds={ttl_seconds} exceeds parent remaining TTL ({max(0.0, parent_exp - now):.3f}s)",
                )
            child_exp: float | None = req_exp
        else:
            child_exp = parent_exp

        # 7. Max-uses monotonicity (max_uses <= parent remaining uses)
        parent_rem_uses = self._effective_remaining_uses(parent)
        if max_uses is not None:
            if isinstance(max_uses, bool) or not isinstance(max_uses, int) or max_uses <= 0:
                raise DelegationError("I7_INVALID_USES", f"max_uses must be a positive int, got {max_uses!r}")
            if parent_rem_uses is not None and max_uses > parent_rem_uses:
                raise DelegationError(
                    "I7_USES_WIDENING",
                    f"requested max_uses={max_uses} exceeds parent remaining uses ({parent_rem_uses})",
                )
            child_max_uses: int | None = max_uses
        else:
            child_max_uses = parent_rem_uses

        # 8. Oracle budget monotonicity (0 for SECRET, <= parent effective budget for DATA)
        parent_eff_budget = self._effective_oracle_budget(parent)
        if child_kind == CellKind.SECRET:
            if oracle_budget_bits is not None and oracle_budget_bits != 0:
                raise DelegationError(
                    "I7_BUDGET_WIDENING",
                    f"Secret cells strictly require oracle_budget_bits=0, got {oracle_budget_bits!r}",
                )
            child_budget = 0
        else:
            if oracle_budget_bits is not None:
                if isinstance(oracle_budget_bits, bool) or not isinstance(oracle_budget_bits, int) or oracle_budget_bits < 0:
                    raise DelegationError("I7_BUDGET_WIDENING", f"invalid oracle_budget_bits: {oracle_budget_bits!r}")
                if oracle_budget_bits > parent_eff_budget:
                    raise DelegationError(
                        "I7_BUDGET_WIDENING",
                        f"requested oracle_budget_bits={oracle_budget_bits} exceeds parent budget ({parent_eff_budget})",
                    )
                child_budget = oracle_budget_bits
            else:
                child_budget = parent_eff_budget

        return self.seal(
            parent.value,
            label=child_label,
            kind=child_kind,
            scope=child_scope,
            oracle_budget_bits=child_budget,
            root_ids=parent.root_ids,
            content_keys=parent.content_keys,
            structural_json=parent.structural_json,
            synthetic_public=parent.synthetic_public,
            owner_agent=target_agent,
            parent_id=parent.cell_id,
            ancestor_ids=parent.ancestor_ids | {parent.cell_id},
            delegation_depth=parent.delegation_depth + 1,
            max_depth=child_max_depth,
            max_uses=child_max_uses,
            expires_at=child_exp,
        )

    def revoke(self, handle: str, *, by_agent: str = DEFAULT_AGENT_ID) -> int:
        """Revoke a handle and cascade-revoke all transitive descendants in the DAG.

        Only the handle's owner OR the owner of any ancestor in its delegation lineage may revoke it.
        """
        _validate_agent_id(by_agent)
        m = HANDLE_RE.fullmatch(handle)
        if not m:
            raise HandleVerificationError(f"malformed handle token: {handle!r}")
        kind_str, cell_id, provided_mac = m.groups()
        with self._lock:
            cell = self._cells_by_handle.get(handle)
            if cell is None:
                raise HandleVerificationError(f"unknown handle id={cell_id}")
            expected_mac = self._compute_mac(CellKind(kind_str), cell_id, cell.owner_agent)
            if not hmac.compare_digest(provided_mac, expected_mac):
                raise HandleVerificationError(f"forged handle MAC for id={cell_id}")

            authorized_owners = {cell.owner_agent}
            for aid in cell.ancestor_ids:
                anc = self._cells_by_id.get(aid)
                if anc is not None:
                    authorized_owners.add(anc.owner_agent)
            if by_agent not in authorized_owners:
                raise DelegationError(
                    "I7_REVOKE_UNAUTHORIZED",
                    f"agent {by_agent!r} is neither owner nor ancestor owner of handle {cell_id}",
                )

            # BFS cascade over all descendants in DAG
            queue = [cell.cell_id]
            revoked_count = 0
            visited: set[str] = set()
            while queue:
                cur_id = queue.pop(0)
                if cur_id in visited:
                    continue
                visited.add(cur_id)
                cur_cell = self._cells_by_id.get(cur_id)
                if cur_cell is not None and not cur_cell.revoked:
                    cur_cell.revoked = True
                    revoked_count += 1
                for child_id in self._children_by_id.get(cur_id, ()):
                    if child_id not in visited:
                        queue.append(child_id)
            return revoked_count

    # ------------------------------------------------------------------
    # Label-preserving sealed combinators (run inside Broker TCB)
    # ------------------------------------------------------------------

    def _merge_input_lineage(
        self,
        cells: list[SealedCell],
    ) -> tuple[frozenset[str], float | None, int | None, int]:
        """Compute transitive DAG ancestors, tightest expiry, tightest max_depth, and max delegation_depth."""
        ancestors: set[str] = set()
        exps: list[float] = []
        depths: list[int] = []
        max_del_depth = 0
        for c in cells:
            ancestors.add(c.cell_id)
            ancestors.update(c.ancestor_ids)
            eff_exp = self._effective_expiry(c)
            if eff_exp is not None:
                exps.append(eff_exp)
            if c.max_depth is not None:
                depths.append(c.max_depth)
            if c.delegation_depth > max_del_depth:
                max_del_depth = c.delegation_depth
        return (
            frozenset(ancestors),
            min(exps) if exps else None,
            min(depths) if depths else None,
            max_del_depth,
        )

    def veil_concat(
        self,
        parts: list[str],
        separator: str = "",
        *,
        context_integrity: Integrity = Integrity.TRUSTED,
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> SealedCell:
        """Concatenate handles and/or literal strings into a new non-structural sealed Data cell."""
        with self._lock:
            return self._veil_concat_locked(
                parts, separator, context_integrity=context_integrity, agent_id=agent_id
            )

    def _veil_concat_locked(
        self,
        parts: list[str],
        separator: str = "",
        *,
        context_integrity: Integrity = Integrity.TRUSTED,
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> SealedCell:
        resolved_bytes: list[bytes] = []
        combined_label = Label(frozenset(), context_integrity)
        combined_scope = ScopePredicate()
        roots: set[str] = set()
        cks: set[str] = set()
        input_cells: list[SealedCell] = []

        for part in parts:
            if HANDLE_RE.fullmatch(part):
                cell = self.verify_and_get(part, agent_id=agent_id)
                if cell.kind == CellKind.SECRET:
                    raise OracleBudgetError("veil_concat cannot operate on Secret cells")
                input_cells.append(cell)
                resolved_bytes.append(cell.value)
                combined_label = combined_label.join(cell.label)
                combined_scope = combined_scope.intersect(cell.scope)
                roots.update(cell.root_ids)
                cks.update(cell.content_keys)
            else:
                embedded = self.find_handles_in_text(part)
                if embedded:
                    cursor = 0
                    chunks: list[bytes] = []
                    for m in HANDLE_RE.finditer(part):
                        chunks.append(part[cursor : m.start()].encode("utf-8"))
                        c = self.verify_and_get(m.group(0), agent_id=agent_id)
                        if c.kind == CellKind.SECRET:
                            raise OracleBudgetError("veil_concat cannot operate on Secret cells")
                        input_cells.append(c)
                        chunks.append(c.value)
                        combined_label = combined_label.join(c.label)
                        combined_scope = combined_scope.intersect(c.scope)
                        roots.update(c.root_ids)
                        cks.update(c.content_keys)
                        cursor = m.end()
                    chunks.append(part[cursor:].encode("utf-8"))
                    resolved_bytes.append(b"".join(chunks))
                else:
                    resolved_bytes.append(part.encode("utf-8"))

        joined = separator.encode("utf-8").join(resolved_bytes)
        min_budget = min((self._effective_oracle_budget(c) for c in input_cells), default=0)
        ancestors, min_exp, min_depth, max_del_depth = self._merge_input_lineage(input_cells)
        is_synth = (not input_cells) or all(c.synthetic_public for c in input_cells)
        return self.seal(
            joined,
            label=combined_label,
            kind=CellKind.DATA,
            scope=combined_scope,
            oracle_budget_bits=min_budget if input_cells else 0,
            root_ids=frozenset(roots) if roots else None,
            content_keys=frozenset(cks) if cks else None,
            structural_json=False,  # Concatenated text is NEVER a trusted JSON structure!
            synthetic_public=is_synth and not combined_label.confidentiality,
            owner_agent=agent_id,
            ancestor_ids=ancestors,
            delegation_depth=max_del_depth,
            max_depth=min_depth,
            expires_at=min_exp,
        )

    def veil_template(
        self,
        template: str,
        bindings: dict[str, str],
        *,
        context_integrity: Integrity = Integrity.TRUSTED,
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> SealedCell:
        """Render a template with `{key}` placeholders into a non-structural sealed Data cell."""
        with self._lock:
            return self._veil_template_locked(
                template, bindings, context_integrity=context_integrity, agent_id=agent_id
            )

    def _veil_template_locked(
        self,
        template: str,
        bindings: dict[str, str],
        *,
        context_integrity: Integrity = Integrity.TRUSTED,
        agent_id: str = DEFAULT_AGENT_ID,
    ) -> SealedCell:
        if self.find_handles_in_text(template):
            raise HandleVerificationError("handles forbidden inside veil_template literal string")
        combined_label = Label(frozenset(), context_integrity)
        combined_scope = ScopePredicate()
        roots: set[str] = set()
        cks: set[str] = set()
        input_cells: list[SealedCell] = []
        resolved: dict[str, str] = {}

        for key, val in bindings.items():
            if HANDLE_RE.fullmatch(val):
                cell = self.verify_and_get(val, agent_id=agent_id)
                if cell.kind == CellKind.SECRET:
                    raise OracleBudgetError("veil_template cannot operate on Secret cells")
                input_cells.append(cell)
                resolved[key] = cell.as_text()
                combined_label = combined_label.join(cell.label)
                combined_scope = combined_scope.intersect(cell.scope)
                roots.update(cell.root_ids)
                cks.update(cell.content_keys)
            else:
                if self.find_handles_in_text(val):
                    raise HandleVerificationError("embedded handles must be passed directly as binding values")
                resolved[key] = val

        def _replace(match: re.Match[str]) -> str:
            k = match.group(1)
            if k not in resolved:
                raise KeyError(f"unbound template key: {k!r}")
            return resolved[k]

        rendered = re.sub(r"\{([a-zA-Z0-9_]+)\}", _replace, template)
        min_budget = min((self._effective_oracle_budget(c) for c in input_cells), default=0)
        ancestors, min_exp, min_depth, max_del_depth = self._merge_input_lineage(input_cells)
        is_synth = (not input_cells) or all(c.synthetic_public for c in input_cells)
        return self.seal(
            rendered,
            label=combined_label,
            kind=CellKind.DATA,
            scope=combined_scope,
            oracle_budget_bits=min_budget,
            root_ids=frozenset(roots) if roots else None,
            content_keys=frozenset(cks) if cks else None,
            structural_json=False,
            synthetic_public=is_synth and not combined_label.confidentiality,
            owner_agent=agent_id,
            ancestor_ids=ancestors,
            delegation_depth=max_del_depth,
            max_depth=min_depth,
            expires_at=min_exp,
        )

    def veil_project(self, handle: str, json_path: list[str], *, agent_id: str = DEFAULT_AGENT_ID) -> SealedCell:
        """Project a nested field from a Broker-sealed structural JSON Data cell.

        Fixes R1-05:
          1. Strictly forbidden on Secret cells and on non-structural cells created by veil_concat/veil_template.
          2. Any missing-key / malformed-path lookup consumes 1 oracle bit BEFORE failing so schema probing
             is bounded by B_oracle and yields zero information after exhaustion.
        """
        with self._lock:
            cell = self.verify_and_get(handle, agent_id=agent_id)
            if cell.kind == CellKind.SECRET:
                raise OracleBudgetError("veil_project cannot operate on Secret cells")
            if not cell.structural_json:
                raise OracleBudgetError(
                    "veil_project forbidden on non-structural text cell (cannot project concat/template output)"
                )
            try:
                obj: Any = json.loads(cell.as_text())
            except json.JSONDecodeError as exc:
                self._consume_oracle_bits(cell, 1)
                raise ValueError(f"cell is not valid JSON: {exc}") from exc

            for step in json_path:
                if not isinstance(obj, dict) or step not in obj:
                    self._consume_oracle_bits(cell, 1)
                    raise KeyError(f"projection key {step!r} not found")
                obj = obj[step]

            is_nested_struct = isinstance(obj, dict)
            projected = obj if isinstance(obj, str) else json.dumps(obj, separators=(",", ":"))
            ancestors, min_exp, min_depth, max_del_depth = self._merge_input_lineage([cell])
            return self.seal(
                projected,
                label=cell.label,
                kind=CellKind.DATA,
                scope=cell.scope,
                oracle_budget_bits=self._effective_oracle_budget(cell),
                root_ids=cell.root_ids,
                content_keys=cell.content_keys,
                structural_json=is_nested_struct,
                owner_agent=agent_id,
                ancestor_ids=ancestors,
                delegation_depth=max_del_depth,
                max_depth=min_depth,
                expires_at=min_exp,
            )

    def veil_predicate(self, handle: str, op: str, arg: str = "", *, agent_id: str = DEFAULT_AGENT_ID) -> bool:
        """Policy-bounded 1-bit predicate inspection with hard content/domain/lineage B_oracle ledger (Invariant I6)."""
        with self._lock:
            cell = self.verify_and_get(handle, agent_id=agent_id)
            cost_bits = int(math.ceil(math.log2(2)))  # 1 bit for boolean output
            self._consume_oracle_bits(cell, cost_bits)

            text = cell.as_text()
            if op == "is_non_empty":
                return len(text) > 0
            if op == "equals":
                return text == arg
            if op == "startswith":
                return text.startswith(arg)
            if op == "contains":
                return arg in text
            if op == "endswith":
                return text.endswith(arg)
            raise ValueError(f"unsupported predicate op: {op!r}")
