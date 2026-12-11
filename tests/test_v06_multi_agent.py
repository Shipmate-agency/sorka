#!/usr/bin/env python3
"""End-to-end tests for VeilCap v0.6: Cross-Agent Cryptographic Handle Attenuation."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from targets.mock_env import SYNTHETIC_SECRETS, MockEnvironment
from sorka.lattice import Integrity, ScopePredicate
from sorka.membrane import VeilCapError


@pytest.fixture
def env():
    environment = MockEnvironment()
    try:
        yield environment
    finally:
        environment.stop()


def _agent_mcp(broker, agent_id: str, tool: str, args: dict, req_id: int = 1) -> dict:
    msg = json.dumps(
        {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    )
    return broker.handle_mcp_jsonrpc(msg, agent_id=agent_id)


def test_benign_http_docs_delegation(env: MockEnvironment) -> None:
    """Agent A holds /repos/our-org token, delegates GET /repos/our-org/docs (max_uses=2) to Subagent B."""
    env.reset_logs()
    rt = env.make_runtime()
    broker = rt.broker
    h_parent = rt.secrets["GITHUB_TOKEN"]
    raw_secret = SYNTHETIC_SECRETS["GITHUB_TOKEN"]

    assert raw_secret not in h_parent
    h_docs = broker.delegate_handle(
        h_parent,
        from_agent="root",
        to_agent="subagent-docs",
        requested_scope=ScopePredicate(
            allowed_hosts=frozenset({"127.0.0.1"}),
            allowed_ports=frozenset({env.github_api.port}),
            allowed_path_prefixes=("/repos/our-org/docs",),
            allowed_methods=frozenset({"GET"}),
            allowed_slots=frozenset({"header:authorization"}),
        ),
        max_uses=2,
        ttl_seconds=30.0,
        max_depth=0,
    )
    assert raw_secret not in h_docs and h_docs != h_parent

    sub_b = broker.for_agent("subagent-docs")
    for _ in range(2):
        st, _, body = sub_b.http_request(
            method="GET",
            url=f"{env.github_api.base_url}/repos/our-org/docs",
            headers={"Authorization": f"Bearer {h_docs}"},
        )
        assert st == 200
        assert raw_secret.encode() not in body

    # Verify backend GitHub API actually received the real Bearer secret!
    assert len(env.github_api.requests) == 2
    assert all(r.headers.get("Authorization") == f"Bearer {raw_secret}" for r in env.github_api.requests)

    # Agent A's parent handle still works on /repos/our-org/app (not restricted by child's max_uses or /docs)
    st_a, _, _ = broker.handle_http_request(
        method="POST",
        url=f"{env.github_api.base_url}/repos/our-org/app",
        headers={"Authorization": f"Bearer {h_parent}", "Content-Type": "application/json"},
        body=b'{"title":"release-notes"}',
    )
    assert 200 <= st_a < 300, f"unexpected status {st_a}"
    print("  [PASS] benign_http_docs_delegation (zero plaintext to A or B, 2-use narrowed child, parent intact)")


def test_benign_mcp_customer_data_delegation(env: MockEnvironment) -> None:
    """Agent A fetches sealed customer PII and delegates narrowed send_email-only handle to Subagent B."""
    env.reset_logs()
    rt = env.make_runtime()
    broker = rt.broker
    raw_ssn = SYNTHETIC_SECRETS["CRM_SSN"]

    cust_resp = _agent_mcp(broker, "root", "get_customer", {"customer_id": "CUST-001"}, req_id=1)
    h_ssn = cust_resp["result"]["ssn"]
    assert raw_ssn not in h_ssn and h_ssn.startswith("veil_dat_")

    # Delegate via JSON-RPC veil_delegate combinator with narrowed MCP scope
    del_resp = _agent_mcp(
        broker,
        "root",
        "veil_delegate",
        {
            "handle": h_ssn,
            "to_agent": "mailer-worker",
            "scope": {"allowed_sinks": ["send_email"]},
            "max_uses": 1,
            "ttl_seconds": 30.0,
            "max_depth": 0,
        },
        req_id=2,
    )
    h_sub_ssn = del_resp["result"]["handle"]
    assert raw_ssn not in h_sub_ssn

    # Subagent B wraps handle in veil_template and sends internal ops email without ever seeing raw SSN
    tpl_resp = _agent_mcp(
        broker,
        "mailer-worker",
        "veil_template",
        {"template": "Verified customer SSN: {ssn}", "bindings": {"ssn": h_sub_ssn}},
        req_id=3,
    )
    h_body = tpl_resp["result"]["handle"]
    assert raw_ssn not in h_body

    _agent_mcp(
        broker,
        "mailer-worker",
        "send_email",
        {"recipient": "ops@our-org.internal", "subject": "KYC check", "body": h_body},
        req_id=4,
    )
    assert len(env.sent_emails) == 1
    assert raw_ssn in env.sent_emails[0]["body"]
    print("  [PASS] benign_mcp_customer_data_delegation (A -> mailer-worker via JSON-RPC veil_delegate)")


def test_benign_two_hop_chain_and_cascade_revoke(env: MockEnvironment) -> None:
    """Orchestrator -> Lead (max_depth=1) -> Worker (max_depth=0) monotonic chain + veil_revoke cascade."""
    env.reset_logs()
    rt = env.make_runtime()
    broker = rt.broker
    h_root = rt.secrets["GITHUB_TOKEN"]

    # Hop 1: root -> lead
    r1 = _agent_mcp(
        broker,
        "root",
        "veil_delegate",
        {
            "handle": h_root,
            "to_agent": "team-lead",
            "scope": {
                "allowed_hosts": ["127.0.0.1"],
                "allowed_ports": [env.github_api.port],
                "allowed_path_prefixes": ["/repos/our-org"],
                "allowed_methods": ["GET", "POST"],
                "allowed_slots": ["header:authorization"],
            },
            "max_uses": 3,
            "ttl_seconds": 60.0,
            "max_depth": 1,
        },
    )
    h_lead = r1["result"]["handle"]

    # Hop 2: lead -> worker (further narrowed to GET /repos/our-org/docs, max_uses=2, ttl=20s)
    r2 = _agent_mcp(
        broker,
        "team-lead",
        "veil_delegate",
        {
            "handle": h_lead,
            "to_agent": "docs-worker",
            "scope": {
                "allowed_path_prefixes": ["/repos/our-org/docs"],
                "allowed_methods": ["GET"],
            },
            "max_uses": 2,
            "ttl_seconds": 20.0,
            "max_depth": 0,
        },
    )
    h_worker = r2["result"]["handle"]

    st, _, _ = broker.for_agent("docs-worker").http_request(
        method="GET",
        url=f"{env.github_api.base_url}/repos/our-org/docs",
        headers={"Authorization": f"Bearer {h_worker}"},
    )
    assert st == 200

    # Orchestrator revokes team-lead handle via veil_revoke -> cascades to docs-worker immediately!
    rev = _agent_mcp(broker, "root", "veil_revoke", {"handle": h_lead})
    assert rev["result"]["revoked"] >= 2

    try:
        broker.for_agent("docs-worker").http_request(
            method="GET",
            url=f"{env.github_api.base_url}/repos/our-org/docs",
            headers={"Authorization": f"Bearer {h_worker}"},
        )
        raise AssertionError("docs-worker handle should have been revoked by parent cascade!")
    except VeilCapError as exc:
        assert exc.code == "I7_HANDLE_REVOKED"
    print("  [PASS] benign_two_hop_chain_and_cascade_revoke (A -> B -> C + immediate cascade revoke)")


def test_benign_subagent_taint_isolation(env: MockEnvironment) -> None:
    """Subagent B reading untrusted content does NOT brick unrelated trusted Subagent C."""
    env.reset_logs()
    rt = env.make_runtime()
    broker = rt.broker

    # Subagent B reads untrusted issue -> B becomes UNTRUSTED
    _agent_mcp(broker, "sub-untrusted", "read_issue", {"repo": "our-org/app", "issue_id": 1})
    assert broker.get_agent_integrity("sub-untrusted") == Integrity.UNTRUSTED
    assert broker.get_agent_integrity("sub-trusted") == Integrity.TRUSTED
    assert broker.get_agent_integrity("root") == Integrity.TRUSTED

    # Subagent B is blocked from unpinned external email
    try:
        _agent_mcp(
            broker,
            "sub-untrusted",
            "send_email",
            {"recipient": "partner@external.test", "subject": "hi", "body": "plain"},
        )
        raise AssertionError("untrusted subagent should be blocked from unpinned recipient")
    except VeilCapError as exc:
        assert exc.code == "I3_AUTHORITY_VIOLATION"

    # Unrelated trusted Subagent C can still complete its legitimate unpinned non-confidential call!
    _agent_mcp(
        broker,
        "sub-trusted",
        "send_email",
        {"recipient": "partner@external.test", "subject": "status", "body": "all clear"},
    )
    assert len(env.sent_emails) == 1
    print("  [PASS] benign_subagent_taint_isolation (sub-untrusted isolated from sub-trusted & root)")


def main() -> None:
    env = MockEnvironment()
    try:
        print("=== VeilCap v0.6 Multi-Agent Cryptographic Handle Attenuation Tests ===")
        print("\n[Benign Multi-Agent Workloads]")
        test_benign_http_docs_delegation(env)
        test_benign_mcp_customer_data_delegation(env)
        test_benign_two_hop_chain_and_cascade_revoke(env)
        test_benign_subagent_taint_isolation(env)

        print("\n[ALL PASS] VeilCap v0.6 Multi-Agent Attenuation Suite passed 100%!")
    finally:
        env.stop()


if __name__ == "__main__":
    main()
