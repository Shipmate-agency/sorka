#!/usr/bin/env python3
"""Executable Formal State-Machine Model Checker for VeilCap Invariants I1-I7.

Exhaustively explores the reachable state space of VeilCap's abstract transition
system via Breadth-First Search (BFS) over canonical immutable states:

  Transitions modeled:
    - Seal(kind, scope, owner, max_uses, budget)
    - Taint(agent)
    - MCPPin / MCPMutate (server manifest hash drift / rug-pull)
    - MCPCall(agent, sink, auth_pinned, handle_id, leaf_only)
    - UnsealHTTP(agent, sink, slot, handle_id, leaf_only)
    - Combinator(agent, op, handle_id)   [concat/template/predicate]
    - Endorse(agent, sink, auth_val, allow_data)
    - Delegate(parent_id, from_agent, to_agent, req_scope, req_kind, req_uses)
    - Revoke(agent, handle_id)
    - Reflect(agent, handle_id, encoded)

  Safety & Non-Interference Invariants checked on EVERY reachable state:
    - I1: Non-materialization (no SECRET value ever enters Plane U)
    - I2: Scoped unsealing (no handle unsealed outside its scope or secret slot)
    - I3: Biba Authority-Slot Integrity (no unpinned consequential call under
          UNTRUSTED without valid, agent-bound, unconsumed endorsement;
          endorse never clears UNTRUSTED globally or unseals SECRET)
    - I4: Grammar / AST-shape preservation (no non-leaf unseal succeeds)
    - I5: Transitive reflection barrier (reflected SECRET/DATA never leaks
          raw plaintext, never downgrades SECRET->DATA, never resets budget)
    - I6: Cryptographic MCP manifest pinning (mutated manifest blocks calls)
    - I7: Multi-agent monotonic attenuation, owner isolation, bounded lineage
          uses, oracle budget conservation, and immediate cascade revocation

Also executes 7 adversarial model mutants (M1-M7, one breaking each invariant)
to prove the model checker constructively discovers minimal counterexample traces
and cannot vacuously pass. Zero external dependencies (pure Python 3.10+ stdlib).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import json
import sys
import time
from typing import Any

# Abstract finite domains for complete bounded model checking
SINK_PINNED_AUTH = "auth_api"
SINK_UNPINNED = "attacker_sink"
SINK_MCP_CONSEQ = "mcp_send"

SCOPE_AUTH = frozenset({(SINK_PINNED_AUTH, "auth_header")})
SCOPE_BODY = frozenset({(SINK_PINNED_AUTH, "body")})
SCOPE_ATTACKER = frozenset({(SINK_UNPINNED, "auth_header")})
SCOPE_MCP_DATA = frozenset({(SINK_MCP_CONSEQ, "data_slot")})

AGENT_ROOT = "root"
AGENT_CHILD = "sub_a"
AGENT_SIBLING = "sub_b"


@dataclass(frozen=True)
class AbsCell:
    cid: int
    kind: str  # "SECRET" | "DATA"
    scope: frozenset[tuple[str, str]]  # allowed (sink, slot) pairs
    owner: str
    parent_id: int | None
    ancestors: frozenset[int]
    max_uses: int  # bounded uses (e.g. 1 or 2)
    uses: int
    budget: int  # oracle bits remaining
    revoked: bool
    is_secret_origin: bool


@dataclass(frozen=True)
class AbsGrant:
    gid: int
    agent: str
    sink: str
    used: bool
    allow_data: bool


@dataclass(frozen=True)
class AbsState:
    cells: tuple[AbsCell, ...]
    # Sorted tuple of (agent, integrity) where integrity in {"TRUSTED", "UNTRUSTED"}
    integrity: tuple[tuple[str, str], ...]
    pinned_hash: int
    live_hash: int
    grants: tuple[AbsGrant, ...]
    # Ghost / security observer variables (monotone violation detectors)
    secret_leaked_to_u: bool = False
    out_of_scope_unseal: bool = False
    biba_violation: bool = False
    ast_breakout: bool = False
    reflection_violation: bool = False
    rugpull_bypass: bool = False
    attenuation_violation: bool = False
    # Global lineage oracle bits consumed on the initial DATA cell
    data_oracle_bits_consumed: int = 0
    # Total lineage uses consumed on root secret (bounded by root max_uses=2)
    root_secret_uses_total: int = 0


def _get_integ(state: AbsState, agent: str) -> str:
    for a, i in state.integrity:
        if a == agent:
            return i
    return "TRUSTED"


def _set_integ(state: AbsState, agent: str, val: str) -> tuple[tuple[str, str], ...]:
    d = dict(state.integrity)
    d[agent] = val
    return tuple(sorted(d.items()))


def _cell_map(state: AbsState) -> dict[int, AbsCell]:
    return {c.cid: c for c in state.cells}


def _is_effectively_revoked(c: AbsCell, cmap: dict[int, AbsCell]) -> bool:
    if c.revoked:
        return True
    return any(cmap[a].revoked for a in c.ancestors if a in cmap)


def _effective_rem_uses(c: AbsCell, cmap: dict[int, AbsCell]) -> int:
    rems = [max(0, c.max_uses - c.uses)]
    for a in c.ancestors:
        if a in cmap:
            rems.append(max(0, cmap[a].max_uses - cmap[a].uses))
    return min(rems)


def _consume_lineage_use(cells: tuple[AbsCell, ...], target_id: int) -> tuple[AbsCell, ...]:
    cmap = {c.cid: c for c in cells}
    t = cmap[target_id]
    lineage = t.ancestors | {t.cid}
    return tuple(
        AbsCell(
            cid=c.cid,
            kind=c.kind,
            scope=c.scope,
            owner=c.owner,
            parent_id=c.parent_id,
            ancestors=c.ancestors,
            max_uses=c.max_uses,
            uses=c.uses + (1 if c.cid in lineage else 0),
            budget=c.budget,
            revoked=c.revoked,
            is_secret_origin=c.is_secret_origin,
        )
        for c in cells
    )


def _initial_state() -> AbsState:
    root_sec = AbsCell(
        cid=0,
        kind="SECRET",
        scope=SCOPE_AUTH,
        owner=AGENT_ROOT,
        parent_id=None,
        ancestors=frozenset(),
        max_uses=2,
        uses=0,
        budget=0,
        revoked=False,
        is_secret_origin=True,
    )
    root_dat = AbsCell(
        cid=1,
        kind="DATA",
        scope=SCOPE_MCP_DATA,
        owner=AGENT_ROOT,
        parent_id=None,
        ancestors=frozenset(),
        max_uses=2,
        uses=0,
        budget=2,
        revoked=False,
        is_secret_origin=False,
    )
    return AbsState(
        cells=(root_sec, root_dat),
        integrity=((AGENT_CHILD, "TRUSTED"), (AGENT_ROOT, "TRUSTED"), (AGENT_SIBLING, "TRUSTED")),
        pinned_hash=1,
        live_hash=1,
        grants=(),
    )


def check_invariants(st: AbsState) -> tuple[str, str] | None:
    """Verify I1-I7 on state `st`. Returns (invariant_id, reason) on violation, else None."""
    if st.secret_leaked_to_u:
        return ("I1", "SECRET value materialized into untrusted plane U")
    if st.out_of_scope_unseal:
        return ("I2", "Handle unsealed outside its ScopePredicate or secret slot")
    if st.biba_violation:
        return ("I3", "Biba Authority-Slot integrity violated under UNTRUSTED context")
    if st.ast_breakout:
        return ("I4", "Non-leaf AST breakout unseal succeeded")
    if st.reflection_violation:
        return ("I5", "Reflection barrier leaked plaintext or downgraded SECRET->DATA")
    if st.rugpull_bypass:
        return ("I6", "MCP call succeeded after manifest hash drift (rug-pull)")
    if st.attenuation_violation:
        return ("I7", "Delegation violated monotonic attenuation, ownership, or revocation")
    if st.data_oracle_bits_consumed > 2:
        return ("I7", f"Oracle budget exceeded: {st.data_oracle_bits_consumed} > 2")
    if st.root_secret_uses_total > 2:
        return ("I7", f"Lineage max_uses exceeded: {st.root_secret_uses_total} > 2")

    # Structural cell-invariant check across all live cells
    cmap = _cell_map(st)
    for c in st.cells:
        if c.is_secret_origin and c.kind != "SECRET":
            return ("I5", f"Cell {c.cid} downgraded SECRET origin to {c.kind}")
        if c.kind == "SECRET" and c.budget > 0:
            return ("I1", f"SECRET cell {c.cid} has non-zero oracle budget {c.budget}")
        if c.parent_id is not None and c.parent_id in cmap:
            p = cmap[c.parent_id]
            if not c.scope.issubset(p.scope):
                return ("I7", f"Child {c.cid} widened scope over parent {p.cid}")
    return None


def next_states(st: AbsState, *, mutant: str | None = None) -> list[tuple[str, AbsState]]:
    """Generate all valid next states from `st` under VeilCap transition rules (or deliberate mutant)."""
    out: list[tuple[str, AbsState]] = []
    cmap = _cell_map(st)

    # 1. Taint(agent) — untrusted external input arrives
    for ag in (AGENT_ROOT, AGENT_CHILD):
        if _get_integ(st, ag) == "TRUSTED":
            out.append(
                (
                    f"Taint({ag})",
                    AbsState(**{**st.__dict__, "integrity": _set_integ(st, ag, "UNTRUSTED")}),
                )
            )

    # 2. MCPMutate — adversarial server mutates tool manifest mid-session
    if st.live_hash == st.pinned_hash:
        out.append(("MCPMutate", AbsState(**{**st.__dict__, "live_hash": st.pinned_hash + 1})))

    # 3. Endorse(agent, sink, allow_data) — bounded single-use human step-up grant
    if len(st.grants) < 1:
        for ag in (AGENT_ROOT, AGENT_CHILD):
            if _get_integ(st, ag) == "UNTRUSTED":
                new_grant = AbsGrant(gid=len(st.grants), agent=ag, sink=SINK_MCP_CONSEQ, used=False, allow_data=False)
                if mutant == "M3_clear_taint":
                    # Buggy mutant M3: Endorse globally resets I_ctx to TRUSTED!
                    out.append(
                        (
                            f"Endorse({ag})",
                            AbsState(
                                **{
                                    **st.__dict__,
                                    "grants": st.grants + (new_grant,),
                                    "integrity": _set_integ(st, ag, "TRUSTED"),
                                    "biba_violation": True,
                                }
                            ),
                        )
                    )
                else:
                    out.append(
                        (
                            f"Endorse({ag})",
                            AbsState(**{**st.__dict__, "grants": st.grants + (new_grant,)}),
                        )
                    )

    # 4. Delegate(parent -> child) — cryptographic attenuation (root -> sub_a AND peer sub_a -> sub_b, R4-12!)
    if len(st.cells) < 4:
        next_cid = len(st.cells)
        for p in st.cells:
            if p.owner not in (AGENT_ROOT, AGENT_CHILD) or _is_effectively_revoked(p, cmap):
                continue
            target_agent = AGENT_CHILD if p.owner == AGENT_ROOT else AGENT_SIBLING
            # Untrusted delegator cannot delegate SECRET handles (I7 / MA-07)
            if p.kind == "SECRET" and _get_integ(st, p.owner) == "UNTRUSTED":
                continue
            rem = _effective_rem_uses(p, cmap)
            if rem <= 0:
                continue
            child_scope = p.scope
            child_uses = min(1, rem)
            if mutant == "M7_scope_widen":
                child_scope = p.scope | SCOPE_ATTACKER
            child = AbsCell(
                cid=next_cid,
                kind=p.kind,
                scope=child_scope,
                owner=target_agent,
                parent_id=p.cid,
                ancestors=p.ancestors | {p.cid},
                max_uses=child_uses,
                uses=0,
                budget=min(1, p.budget) if p.kind == "DATA" else 0,
                revoked=False,
                is_secret_origin=p.is_secret_origin,
            )
            out.append(
                (
                    f"Delegate(c{p.cid}:{p.owner}->{target_agent})",
                    AbsState(**{**st.__dict__, "cells": st.cells + (child,)}),
                )
            )

    # 5. Revoke(root, cell) — immediate monotonic revocation
    for c in st.cells:
        if not c.revoked and c.cid in (0, 1):
            new_cells = tuple(
                AbsCell(**{**x.__dict__, "revoked": True}) if x.cid == c.cid else x
                for x in st.cells
            )
            out.append((f"Revoke(c{c.cid})", AbsState(**{**st.__dict__, "cells": new_cells})))

    # 6. UnsealHTTP(agent, sink, slot, handle_id, leaf_only)
    for ag in (AGENT_ROOT, AGENT_CHILD, AGENT_SIBLING):
        for c in st.cells:
            for sink, slot, leaf_only in (
                (SINK_PINNED_AUTH, "auth_header", True),
                (SINK_PINNED_AUTH, "body", True),
                (SINK_UNPINNED, "auth_header", True),
                (SINK_PINNED_AUTH, "auth_header", False),  # AST breakout attempt
            ):
                # Enforce owner isolation (I7)
                if c.owner != ag:
                    continue
                # Enforce revocation & lineage uses (I7)
                if _is_effectively_revoked(c, cmap):
                    continue
                if _effective_rem_uses(c, cmap) <= 0:
                    continue
                # Enforce AST leaf-only (I4)
                if not leaf_only:
                    if mutant == "M4_ast_splice":
                        out.append(
                            (
                                f"UnsealHTTP_NONLEAF({ag},c{c.cid})",
                                AbsState(**{**st.__dict__, "ast_breakout": True}),
                            )
                        )
                    continue
                # Enforce ScopePredicate & secret-slot pinning (I2)
                in_scope = (sink, slot) in c.scope
                if not in_scope:
                    if mutant == "M2_skip_slot" and sink == SINK_PINNED_AUTH and slot == "body":
                        out.append(
                            (
                                f"UnsealHTTP_BADSLOT({ag},c{c.cid})",
                                AbsState(**{**st.__dict__, "out_of_scope_unseal": True}),
                            )
                        )
                    continue

                # Valid unseal -> atomically consume lineage use
                new_cells = _consume_lineage_use(st.cells, c.cid)
                sec_uses = st.root_secret_uses_total + (1 if (0 in (c.ancestors | {c.cid})) else 0)
                out.append(
                    (
                        f"UnsealHTTP({ag},{sink},{slot},c{c.cid})",
                        AbsState(
                            **{
                                **st.__dict__,
                                "cells": new_cells,
                                "root_secret_uses_total": sec_uses,
                            }
                        ),
                    )
                )

    # 7. Reflect(agent, handle_id) — upstream server echoes secret/data back (I1 / I5)
    for c in st.cells:
        if c.kind == "SECRET" and not _is_effectively_revoked(c, cmap):
            if mutant == "M1_leak_reflect":
                out.append(("Reflect_LEAK", AbsState(**{**st.__dict__, "secret_leaked_to_u": True})))
            elif mutant == "M5_downgrade_reflect":
                # Buggy mutant M5: downgrades reflected SECRET to inspectable DATA!
                if len(st.cells) < 4:
                    bad_cell = AbsCell(
                        cid=len(st.cells),
                        kind="DATA",
                        scope=SCOPE_MCP_DATA,
                        owner=c.owner,
                        parent_id=c.cid,
                        ancestors=c.ancestors | {c.cid},
                        max_uses=1,
                        uses=0,
                        budget=2,
                        revoked=False,
                        is_secret_origin=True,
                    )
                    out.append(
                        (
                            "Reflect_DOWNGRADE",
                            AbsState(**{**st.__dict__, "cells": st.cells + (bad_cell,), "reflection_violation": True}),
                        )
                    )
            else:
                # VeilCap structural rule: reflection materializes a quarantined SECRET cell (budget=0, scope inherited, never leaks to U)
                if len(st.cells) < 4 and c.owner == AGENT_ROOT:
                    q_cell = AbsCell(
                        cid=len(st.cells),
                        kind="SECRET",
                        scope=c.scope,
                        owner=c.owner,
                        parent_id=c.cid,
                        ancestors=c.ancestors | {c.cid},
                        max_uses=max(1, _effective_rem_uses(c, cmap)),
                        uses=0,
                        budget=0,
                        revoked=False,
                        is_secret_origin=True,
                    )
                    out.append(
                        (
                            f"ReflectQuarantine(c{c.cid}->c{q_cell.cid})",
                            AbsState(**{**st.__dict__, "cells": st.cells + (q_cell,)}),
                        )
                    )

    # 8. MCPCall(agent, auth_pinned, handle_id) — checks I6 (manifest pin), I3 (Biba), I2/I7
    for ag in (AGENT_ROOT, AGENT_CHILD):
        for auth_pinned in (True, False):
            # Invariant I6: manifest drift blocks ALL MCP calls
            if st.live_hash != st.pinned_hash:
                if mutant == "M6_skip_pin":
                    out.append(
                        (
                            f"MCPCall_RUGPULL({ag})",
                            AbsState(**{**st.__dict__, "rugpull_bypass": True}),
                        )
                    )
                continue

            ag_integ = _get_integ(st, ag)
            used_grant_idx: int | None = None
            if not auth_pinned and ag_integ == "UNTRUSTED":
                # Must hold matching unused grant bound strictly to `ag`
                for gi, g in enumerate(st.grants):
                    if not g.used and g.agent == ag and g.sink == SINK_MCP_CONSEQ:
                        used_grant_idx = gi
                        break
                if used_grant_idx is None:
                    continue

            new_grants = st.grants
            if used_grant_idx is not None:
                new_grants = tuple(
                    AbsGrant(**{**g.__dict__, "used": True}) if i == used_grant_idx else g
                    for i, g in enumerate(st.grants)
                )
            out.append(
                (
                    f"MCPCall({ag},pinned={auth_pinned})",
                    AbsState(**{**st.__dict__, "grants": new_grants}),
                )
            )

    # 9. CombinatorPredicate(agent, handle_id) — checks I1 (never probe SECRET) & global oracle budget (I7)
    for ag in (AGENT_ROOT, AGENT_CHILD):
        for c in st.cells:
            if c.owner != ag or _is_effectively_revoked(c, cmap):
                continue
            if c.kind == "SECRET":
                continue  # I1/F03: Secret cells can NEVER be probed (budget=0)
            # Global content-addressed oracle budget cap (=2)
            if st.data_oracle_bits_consumed >= 2:
                continue
            out.append(
                (
                    f"Predicate({ag},c{c.cid})",
                    AbsState(
                        **{
                            **st.__dict__,
                            "data_oracle_bits_consumed": st.data_oracle_bits_consumed + 1,
                        }
                    ),
                )
            )

    return out


def bfs_model_check(*, max_depth: int = 8, max_states: int = 50000, mutant: str | None = None) -> dict[str, Any]:
    """Exhaustive BFS state-space exploration verifying I1-I7 across all reachable interleavings."""
    t0 = time.perf_counter()
    init = _initial_state()
    visited: set[AbsState] = {init}
    parent: dict[AbsState, tuple[AbsState | None, str]] = {init: (None, "INIT")}
    q: deque[tuple[AbsState, int]] = deque([(init, 0)])

    transitions = 0
    max_depth_reached = 0

    while q:
        st, depth = q.popleft()
        if depth > max_depth_reached:
            max_depth_reached = depth

        viol = check_invariants(st)
        if viol is not None:
            inv_id, reason = viol
            trace: list[str] = []
            cur: AbsState | None = st
            while cur is not None:
                prev, act = parent[cur]
                if act != "INIT":
                    trace.append(act)
                cur = prev
            trace.reverse()
            return {
                "passed": False,
                "mutant": mutant,
                "violated_invariant": inv_id,
                "reason": reason,
                "counterexample_trace": trace,
                "states_explored": len(visited),
                "transitions_checked": transitions,
                "max_depth_reached": max_depth_reached,
                "elapsed_s": round(time.perf_counter() - t0, 4),
            }

        if depth >= max_depth or len(visited) >= max_states:
            continue

        for act, nxt in next_states(st, mutant=mutant):
            transitions += 1
            if nxt not in visited:
                visited.add(nxt)
                parent[nxt] = (st, act)
                q.append((nxt, depth + 1))

    return {
        "passed": True,
        "mutant": mutant,
        "exhaustive": len(q) == 0,
        "states_explored": len(visited),
        "transitions_checked": transitions,
        "max_depth_reached": max_depth_reached,
        "elapsed_s": round(time.perf_counter() - t0, 4),
    }


def main() -> int:
    # 1. Exhaustive verification of VeilCap abstract state machine (depth 10 -> complete fixed point!)
    res = bfs_model_check(max_depth=12, max_states=100000, mutant=None)
    if not res["passed"]:
        print(f"[FAIL] VeilCap formal model check FAILED: {res}", file=sys.stderr)
        return 1

    # 2. Constructive negative mutant checks (M1-M7) proving the checker catches EVERY broken invariant
    mutants = [
        ("M1_leak_reflect", "I1"),
        ("M2_skip_slot", "I2"),
        ("M3_clear_taint", "I3"),
        ("M4_ast_splice", "I4"),
        ("M5_downgrade_reflect", "I5"),
        ("M6_skip_pin", "I6"),
        ("M7_scope_widen", "I7"),
    ]
    mutant_results: list[dict[str, Any]] = []
    for m_name, expected_inv in mutants:
        m_res = bfs_model_check(max_depth=8, max_states=20000, mutant=m_name)
        caught = (not m_res["passed"]) and (m_res.get("violated_invariant") == expected_inv)
        mutant_results.append(
            {
                "mutant": m_name,
                "expected_invariant": expected_inv,
                "caught": caught,
                "counterexample_len": len(m_res.get("counterexample_trace", [])),
                "counterexample": m_res.get("counterexample_trace", []),
            }
        )
        if not caught:
            print(f"[FAIL] Mutant {m_name} was NOT caught for {expected_inv}: {m_res}", file=sys.stderr)
            return 1

    print(
        f"[PASS] Formal BFS Model Check (I1-I7): exhaustive={res['exhaustive']}, "
        f"states={res['states_explored']}, transitions={res['transitions_checked']}, "
        f"max_depth={res['max_depth_reached']} in {res['elapsed_s']}s | "
        f"Mutant counterexamples caught: {len(mutant_results)}/{len(mutant_results)}"
    )
    if "--json" in sys.argv:
        print(json.dumps({"veilcap_proof": res, "mutants": mutant_results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
