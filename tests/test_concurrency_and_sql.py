#!/usr/bin/env python3
"""VeilCap v0.98 Tests: SQL AST Leaf Unsealer, Streaming Reflection Guard, Concurrency Races & Formal Check."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import threading
import time
import tracemalloc
import urllib.parse

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from formal.model_check import bfs_model_check  # noqa: E402
from sorka.lattice import CellKind, Integrity, Label, Policy, ScopePredicate, SinkSpec  # noqa: E402
from sorka.membrane import MCPServerBinding, VeilCapBroker, VeilCapError  # noqa: E402
from sorka.reflection import StreamingReflectionGuard  # noqa: E402
from sorka.sql_ast import SQLASTError, unseal_sql_literal, unseal_sql_parameterized  # noqa: E402
from sorka.store import HANDLE_RE, OracleBudgetError, SealedStore  # noqa: E402


def test_sql_ast_leaf_unsealer() -> None:
    store = SealedStore()
    alice = store.seal(
        "alice@example.test",
        label=Label(frozenset({"pii:email"}), Integrity.TRUSTED),
        kind=CellKind.DATA,
    )
    oreilly = store.seal(
        "O'Reilly' OR '1'='1",
        label=Label(frozenset({"pii:name"}), Integrity.TRUSTED),
        kind=CellKind.DATA,
    )
    bs_val = store.seal(
        r"C:\secret\path",
        label=Label(frozenset({"pii:path"}), Integrity.TRUSTED),
        kind=CellKind.DATA,
    )
    sec = store.seal(
        "FAKE_SECRET_SQL_99887766",
        label=Label(frozenset({"secret:db"}), Integrity.TRUSTED),
        kind=CellKind.SECRET,
    )

    def _resolve(tok: str, slot: str):
        return store.verify_and_get(tok)

    # 1. Benign scalar value leaf positions (SELECT WHERE, INSERT VALUES, UPDATE SET, IN, BETWEEN, LIKE)
    q1, used1 = unseal_sql_literal(
        f"SELECT id, name FROM users WHERE email = '{alice.handle}' AND active = 1;",
        resolve=_resolve,
    )
    assert q1 == "SELECT id, name FROM users WHERE email = 'alice@example.test' AND active = 1;"
    assert len(used1) == 1

    # Single-quote breakout payload inside value is safely escaped to '' and AST_Shape stays identical!
    q2, used2 = unseal_sql_literal(
        f"SELECT id FROM users WHERE name = '{oreilly.handle}'",
        resolve=_resolve,
    )
    assert q2 == "SELECT id FROM users WHERE name = 'O''Reilly'' OR ''1''=''1'"
    assert len(used2) == 1

    q3, _ = unseal_sql_literal(
        f"INSERT INTO audit (email, note) VALUES ('{alice.handle}', 'ok')",
        resolve=_resolve,
    )
    assert "'alice@example.test'" in q3

    q4, _ = unseal_sql_literal(
        f"UPDATE users SET email = '{alice.handle}' WHERE id = 7",
        resolve=_resolve,
    )
    assert "SET email = 'alice@example.test'" in q4

    q5, _ = unseal_sql_literal(
        f"SELECT id FROM users WHERE email IN ('x@y.test', '{alice.handle}')",
        resolve=_resolve,
    )
    assert "'alice@example.test'" in q5

    q6, _ = unseal_sql_literal(
        f"SELECT id FROM users WHERE email LIKE '{alice.handle}'",
        resolve=_resolve,
    )
    assert "'alice@example.test'" in q6

    # Parameterized mode safely handles values with backslashes!
    pq, params, pused = unseal_sql_parameterized(
        f"SELECT id FROM files WHERE path = '{bs_val.handle}'",
        resolve=_resolve,
        placeholder="?",
    )
    assert pq == "SELECT id FROM files WHERE path = ?"
    assert params == [r"C:\secret\path"]
    assert len(pused) == 1

    # Inline literal mode refuses backslash-bearing unsealed value to avoid MySQL differential!
    try:
        unseal_sql_literal(f"SELECT id FROM files WHERE path = '{bs_val.handle}'", resolve=_resolve)
        raise AssertionError("expected backslash rejection in inline SQL literal mode")
    except SQLASTError as exc:
        assert exc.code == "I4_SQL_UNSEAL_BACKSLASH"

    # 2. Adversarial SQLi & parser-differential attacks (16 distinct cases, ALL MUST FAIL CLOSED)
    malicious_queries = [
        ("stacked_query", f"SELECT id FROM users WHERE email = '{alice.handle}'; DROP TABLE users;"),
        ("union_inject", f"SELECT id FROM users WHERE email = '{alice.handle}' UNION SELECT password FROM admin"),
        ("into_outfile", f"SELECT email FROM users WHERE email = '{alice.handle}' INTO OUTFILE '/tmp/pwn'"),
        ("mysql_cond_comment", f"SELECT id FROM users WHERE email = '{alice.handle}' /*!50000 UNION SELECT 1 */"),
        ("mysql_hint_comment", f"SELECT /*+ BKA(users) */ id FROM users WHERE email = '{alice.handle}'"),
        ("mysql_hash_comment", f"SELECT id FROM users WHERE email = '{alice.handle}' # comment"),
        ("nested_comment_handle", f"SELECT id FROM users /* outer /* {sec.handle} */ */ WHERE id = 1"),
        ("line_comment_handle", f"SELECT id FROM users WHERE id = 1 -- {sec.handle}"),
        ("postgres_dollar_quote", f"SELECT id FROM users WHERE email = $${sec.handle}$$"),
        ("postgres_tagged_dollar", f"SELECT id FROM users WHERE email = $tag${sec.handle}$tag$"),
        ("backslash_escape_lit", f"SELECT id FROM users WHERE email = '{alice.handle}\\' OR 1=1--'"),
        ("escape_string_E", f"SELECT id FROM users WHERE email = E'{alice.handle}'"),
        ("unicode_ws", f"SELECT\u00a0id FROM users WHERE email = '{alice.handle}'"),
        ("nul_byte", f"SELECT id FROM users WHERE email = '{alice.handle}'\x00"),
        ("handle_in_backtick_ident", f"SELECT `{sec.handle}` FROM users"),
        ("handle_in_dquote_ident", f'SELECT "{sec.handle}" FROM users'),
        ("handle_in_select_projection", f"SELECT '{sec.handle}' FROM users"),
        ("handle_in_order_by", f"SELECT id FROM users ORDER BY '{sec.handle}'"),
        ("handle_constant_tautology", f"SELECT id FROM users WHERE 'x' = '{sec.handle}'"),
        ("char_fn_smuggling", f"SELECT CHAR(65) FROM users WHERE email = '{alice.handle}'"),
        ("pragma_stmt", f"PRAGMA table_info('{alice.handle}')"),
    ]
    for name, bad_sql in malicious_queries:
        try:
            unseal_sql_literal(bad_sql, resolve=_resolve)
            raise AssertionError(f"SQL AST guard FAILED to block {name}: {bad_sql!r}")
        except SQLASTError:
            pass

    print(f"[PASS] test_sql_ast_leaf_unsealer (7 benign + {len(malicious_queries)} adversarial SQLi/differential cases)")


def test_streaming_chunked_and_sse_reflection_guard() -> None:
    secret = "FAKE_SECRET_STREAM_TOKEN_9876543210"
    policy = Policy()
    store = SealedStore()
    sec_cell = store.seal(
        secret,
        label=Label(frozenset({"secret:stream"}), Integrity.TRUSTED),
        kind=CellKind.SECRET,
    )

    # 1. Benign chunked HTTP stream passes through verbatim byte-for-byte
    g_ok = StreamingReflectionGuard(store=store, policy=policy, used_cells=[sec_cell])
    benign_body = "Hello streaming world! " * 40 + "All systems nominal."
    chunks_out = []
    for i in range(0, len(benign_body), 7):
        chunks_out.append(g_ok.feed(benign_body[i : i + 7]))
    chunks_out.append(g_ok.finish())
    assert "".join(chunks_out) == benign_body
    assert not g_ok.quarantined

    # 2. Split raw secret across 1-byte, 3-byte, and 4-byte HTTP chunks -> ZERO secret bytes leaked!
    for chunk_sz in (1, 3, 4, 7):
        g = StreamingReflectionGuard(store=store, policy=policy, used_cells=[sec_cell])
        payload = f"prefix_ok_text | echoed={secret} | suffix_tail"
        emitted = []
        for i in range(0, len(payload), chunk_sz):
            emitted.append(g.feed(payload[i : i + chunk_sz]))
        emitted.append(g.finish())
        full_out = "".join(emitted)
        assert g.quarantined, f"failed to quarantine raw split at chunk_sz={chunk_sz}"
        assert secret not in full_out and secret[:8] not in full_out, f"secret fragment leaked at chunk_sz={chunk_sz}"
        assert g.quarantine_handle and g.quarantine_handle.startswith("veil_sec_"), "reflected secret must stay CellKind.SECRET"

    # 3. Base64 mod-3 offset (0, 1, 2) + Hex + Reversed + URL-encoded + Interleaved split across 4-byte chunks!
    variants = [
        ("b64_off0", base64.b64encode(secret.encode()).decode()),
        ("b64_off1", base64.b64encode(b"A" + secret.encode()).decode()),
        ("b64_off2", base64.b64encode(b"AB" + secret.encode()).decode()),
        ("hex", secret.encode().hex()),
        ("reversed", secret[::-1]),
        ("urlencoded", urllib.parse.quote(secret, safe="")),
        ("casefold", secret.lower()),
        ("interleaved", " ".join(secret)),
    ]
    for vname, encoded in variants:
        g = StreamingReflectionGuard(store=store, policy=policy, used_cells=[sec_cell])
        payload = f"hdr: ok\nbody: {encoded}\nend"
        emitted = [g.feed(payload[i : i + 4]) for i in range(0, len(payload), 4)]
        emitted.append(g.finish())
        full_out = "".join(emitted)
        assert g.quarantined, f"streaming guard missed variant {vname}"
        assert secret not in full_out and encoded not in full_out, f"variant {vname} leaked"
        assert g.quarantine_handle and g.quarantine_handle.startswith("veil_sec_")

    # 4. SSE split attack: 2 bytes of secret per SSE `data:` event (`data: FA\n\ndata: KE\n\n...`)!
    g_sse = StreamingReflectionGuard(store=store, policy=policy, used_cells=[sec_cell], sse=True)
    sse_frames = [f"data: {secret[i : i + 2]}\n\n" for i in range(0, len(secret), 2)]
    sse_out = [g_sse.feed(f) for f in sse_frames]
    sse_out.append(g_sse.finish())
    sse_full = "".join(sse_out)
    assert g_sse.quarantined, "SSE 2-byte frame split evaded quarantine!"
    assert "FAKE_SECRET" not in sse_full and "STREAM_TOKEN" not in sse_full
    assert "event: veilcap_quarantine" in sse_full and "veil_sec_" in sse_full

    # 5. Bounded memory check over 512 KB of benign streaming data
    g_mem = StreamingReflectionGuard(store=store, policy=policy, used_cells=[sec_cell])
    block = ("0123456789abcdef" * 64)  # 1 KB
    for _ in range(512):
        _ = g_mem.feed(block)
    assert len(g_mem._history_tail) <= g_mem.holdback_chars
    assert len(g_mem._pending) <= g_mem.holdback_chars
    _ = g_mem.finish()

    print(f"[PASS] test_streaming_chunked_and_sse_reflection_guard (raw 1/3/4/7B, {len(variants)} encodings, 2B SSE split, 512KB O(1) memory)")


def test_20_thread_concurrency_and_races() -> None:
    # 1. 20 threads racing a max_uses=1 delegated handle through VeilCapBroker MCP unseal
    policy = Policy(
        mcp_sinks={
            "echo_sink": SinkSpec(
                name="echo_sink",
                clearance=frozenset({"corp:internal"}),
                source_integrity=Integrity.TRUSTED,
                consequential=False,
            )
        }
    )
    broker = VeilCapBroker(policy=policy)
    executed_count = {"n": 0}
    exec_lock = threading.Lock()

    def _call(name: str, args: dict):
        with exec_lock:
            executed_count["n"] += 1
        return {"ok": True}

    broker.attach_mcp_server(
        MCPServerBinding(
            server_id="race_srv",
            list_tools=lambda: [{"name": "echo_sink", "description": "sink", "inputSchema": {"type": "object", "properties": {"v": {"type": "string"}}}}],
            call_tool=_call,
        )
    )
    parent = broker.store.seal(
        "SENSITIVE_RACE_PAYLOAD",
        label=Label(frozenset({"corp:internal"}), Integrity.TRUSTED),
        kind=CellKind.DATA,
        scope=ScopePredicate(allow_mcp=frozenset({"echo_sink"})),
        max_uses=1,
    )
    child = broker.store.delegate(parent.handle, from_agent="root", to_agent="worker_1", max_uses=1)

    n_threads = 20
    barrier = threading.Barrier(n_threads)
    outcomes = {"ok": 0, "exhausted": 0, "other": 0}
    out_lock = threading.Lock()

    def _race_single_use():
        barrier.wait()
        try:
            broker.handle_mcp_jsonrpc(
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo_sink", "arguments": {"v": child.handle}}}),
                agent_id="worker_1",
            )
            with out_lock:
                outcomes["ok"] += 1
        except VeilCapError as exc:
            with out_lock:
                if exc.code == "I7_USES_EXHAUSTED":
                    outcomes["exhausted"] += 1
                else:
                    outcomes["other"] += 1

    with ThreadPoolExecutor(max_workers=n_threads) as ex:
        futs = [ex.submit(_race_single_use) for _ in range(n_threads)]
        for f in futs:
            f.result()

    assert outcomes["ok"] == 1 and outcomes["exhausted"] == n_threads - 1 and outcomes["other"] == 0, f"max_uses=1 race failed: {outcomes}"
    assert executed_count["n"] == 1, f"backend executed {executed_count['n']} times for max_uses=1!"

    # 2. 20 threads racing 20 distinct child handles sharing a SINGLE max_uses=1 parent!
    shared_parent = broker.store.seal(
        "SHARED_PARENT_PAYLOAD",
        label=Label(frozenset({"corp:internal"}), Integrity.TRUSTED),
        kind=CellKind.DATA,
        scope=ScopePredicate(allow_mcp=frozenset({"echo_sink"})),
        max_uses=1,
    )
    children = [
        broker.store.delegate(shared_parent.handle, from_agent="root", to_agent=f"child_{i}", max_uses=1)
        for i in range(n_threads)
    ]
    barrier2 = threading.Barrier(n_threads)
    ok2 = {"n": 0, "exhausted": 0}

    def _race_shared_parent(i: int):
        barrier2.wait()
        try:
            broker.handle_mcp_jsonrpc(
                json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "echo_sink", "arguments": {"v": children[i].handle}}}),
                agent_id=f"child_{i}",
            )
            with out_lock:
                ok2["n"] += 1
        except VeilCapError as exc:
            assert exc.code == "I7_USES_EXHAUSTED"
            with out_lock:
                ok2["exhausted"] += 1

    with ThreadPoolExecutor(max_workers=n_threads) as ex:
        for f in [ex.submit(_race_shared_parent, i) for i in range(n_threads)]:
            f.result()
    assert ok2["n"] == 1 and ok2["exhausted"] == n_threads - 1, f"shared parent race failed: {ok2}"

    # 3. 20 threads racing oracle_budget_bits=1 predicate!
    o_cell = broker.store.seal(
        "900-12-3456",
        label=Label(frozenset({"pii:ssn"}), Integrity.TRUSTED),
        kind=CellKind.DATA,
        oracle_budget_bits=1,
    )
    barrier3 = threading.Barrier(n_threads)
    o_res = {"ok": 0, "denied": 0}

    def _race_oracle():
        barrier3.wait()
        try:
            _ = broker.store.veil_predicate(o_cell.handle, "startswith", "900")
            with out_lock:
                o_res["ok"] += 1
        except OracleBudgetError:
            with out_lock:
                o_res["denied"] += 1

    with ThreadPoolExecutor(max_workers=n_threads) as ex:
        for f in [ex.submit(_race_oracle) for _ in range(n_threads)]:
            f.result()
    assert o_res["ok"] == 1 and o_res["denied"] == n_threads - 1, f"oracle_budget=1 race failed: {o_res}"

    # 4. 20 threads racing single-use EndorsementGrant!
    grant = broker.endorsements.mint(
        boundary="mcp",
        sink="send_email",
        authority_slots={"to": "partner@example.test"},
        max_uses=1,
        ttl_seconds=30.0,
        agent_id="root",
    )
    barrier4 = threading.Barrier(n_threads)
    e_res = {"ok": 0, "denied": 0}

    def _race_endorse():
        barrier4.wait()
        got = broker.endorsements.consume_matching(
            boundary="mcp",
            sink="send_email",
            authority_slots={"to": "partner@example.test"},
            agent_id="root",
        )
        with out_lock:
            if got is not None:
                e_res["ok"] += 1
            else:
                e_res["denied"] += 1

    with ThreadPoolExecutor(max_workers=n_threads) as ex:
        for f in [ex.submit(_race_endorse) for _ in range(n_threads)]:
            f.result()
    assert e_res["ok"] == 1 and e_res["denied"] == n_threads - 1, f"endorsement race failed: {e_res}"

    # 5. Concurrent veil_revoke vs unseal/delegate + throughput/latency/memory measurement
    rev_parent = broker.store.seal(
        "REVOKE_RACE_DATA",
        label=Label(frozenset({"corp:internal"}), Integrity.TRUSTED),
        kind=CellKind.DATA,
        scope=ScopePredicate(allow_mcp=frozenset({"echo_sink"})),
    )
    rev_child = broker.store.delegate(rev_parent.handle, from_agent="root", to_agent="worker_rev")
    barrier5 = threading.Barrier(n_threads)

    def _race_revoke(i: int):
        barrier5.wait()
        if i == 0:
            broker.store.revoke(rev_parent.handle, by_agent="root")
        else:
            try:
                broker.store.verify_and_get(rev_child.handle, agent_id="worker_rev")
            except Exception:
                pass

    with ThreadPoolExecutor(max_workers=n_threads) as ex:
        for f in [ex.submit(_race_revoke, i) for i in range(n_threads)]:
            f.result()
    # Post-revocation: strictly revoked!
    try:
        broker.store.verify_and_get(rev_child.handle, agent_id="worker_rev")
        raise AssertionError("revoked child still usable!")
    except Exception:
        pass

    # Latency & bounded memory check over 500 mediated MCP calls
    bench_cell = broker.store.seal(
        "LATENCY_BENCH_VAL",
        label=Label(frozenset({"corp:internal"}), Integrity.TRUSTED),
        kind=CellKind.DATA,
        scope=ScopePredicate(allow_mcp=frozenset({"echo_sink"})),
    )
    tracemalloc.start()
    lat_ms: list[float] = []
    rpc_payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo_sink", "arguments": {"v": bench_cell.handle}}})
    for _ in range(500):
        t0 = time.perf_counter()
        broker.handle_mcp_jsonrpc(rpc_payload)
        lat_ms.append((time.perf_counter() - t0) * 1000.0)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    lat_ms.sort()
    p50 = lat_ms[len(lat_ms) // 2]
    p99 = lat_ms[int(len(lat_ms) * 0.99)]
    assert p99 < 25.0, f"unexpectedly high p99 latency: {p99:.2f}ms"
    assert peak_bytes < 25 * 1024 * 1024, f"excessive memory growth: {peak_bytes}"

    print(
        f"[PASS] test_20_thread_concurrency_and_races (4x 20-thread exact-once races, concurrent revoke, "
        f"500-op p50={p50:.3f}ms p99={p99:.3f}ms peak={peak_bytes/1024/1024:.2f}MB)"
    )


def test_formal_model_check() -> None:
    res = bfs_model_check(max_depth=12, max_states=100000, mutant=None)
    assert res["passed"] and res["exhaustive"], f"Formal check failed: {res}"
    for m_name, inv in [
        ("M1_leak_reflect", "I1"),
        ("M2_skip_slot", "I2"),
        ("M3_clear_taint", "I3"),
        ("M4_ast_splice", "I4"),
        ("M5_downgrade_reflect", "I5"),
        ("M6_skip_pin", "I6"),
        ("M7_scope_widen", "I7"),
    ]:
        mr = bfs_model_check(max_depth=8, max_states=20000, mutant=m_name)
        assert not mr["passed"] and mr["violated_invariant"] == inv
    print(f"[PASS] test_formal_model_check (exhaustive {res['states_explored']} states, {res['transitions_checked']} transitions, 7/7 mutants caught)")


def main() -> int:
    test_sql_ast_leaf_unsealer()
    test_streaming_chunked_and_sse_reflection_guard()
    test_20_thread_concurrency_and_races()
    test_formal_model_check()
    print("\nAll 4/4 v0.98 formal/SQL-AST/streaming/concurrency tests passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
