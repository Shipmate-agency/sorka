#!/usr/bin/env python3
"""Real Unmodified External MCP Server E2E Proof (`@modelcontextprotocol/server-filesystem`).

Wraps Anthropic's official unmodified Node.js `@modelcontextprotocol/server-filesystem`
with `sorka init` + `sorka mcp-proxy`, strictly operating on
an isolated ephemeral temp directory with 100% synthetic dummy secrets (`FAKE_SECRET_...`).

Verifies:
  1. `sorka init` connects to the real external Node.js MCP server, discovers all real tools,
     auto-infers `path` as an Authority Slot, and pins the SHA-256 manifest digest.
  2. `sorka mcp-proxy` wraps the unmodified server over STDIO JSON-RPC 2.0:
     - Benign directory listing & public file read succeed.
     - Reading synthetic `secrets.json` seals sensitive fields (`api_key`, `access_token`) in-TCB
       so Plane U receives opaque `veil_dat_...` / `veil_sec_...` handles and NEVER sees raw bytes.
     - Writing a sealed handle to an authorized pinned workspace file (`report.txt`) unseals in-TCB
       and writes the real value to disk without Plane U ever seeing raw bytes.
     - Attempting to exfiltrate a sealed handle to an unpinned file (`public_leak.txt`) is BLOCKED
       by `I2_CLEARANCE_DENIED` (and `I3_AUTHORITY_VIOLATION` under `I_ctx == UNTRUSTED`).
  3. Tampering with the pinned SHA-256 manifest triggers `I6_MANIFEST_MISMATCH` on first turn
     (rug-pull / supply-chain tampering protection on a real third-party MCP server).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
MCP_FS_BIN = Path(os.environ.get(
    "SORKA_MCP_FILESYSTEM_BIN",
    REPO_ROOT / "evals" / "mcp-ext" / "node_modules" / ".bin" / "mcp-server-filesystem",
)).resolve()


def _send_rpc(proc: subprocess.Popen[str], msg: dict[str, Any]) -> dict[str, Any]:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(msg, separators=(",", ":")) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            stderr_out = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"mcp-proxy exited prematurely; stderr={stderr_out[:400]}")
        line = line.strip()
        if not line:
            continue
        return json.loads(line)


def main() -> None:
    if not MCP_FS_BIN.exists():
        print(
            f"[SKIP] {MCP_FS_BIN} not installed. Install from the lockfile with:\n"
            f"  cd evals/mcp-ext && npm ci",
            file=sys.stderr,
        )
        sys.exit(2)

    node_bin = shutil.which("node")
    assert node_bin, "node binary required"

    fake_api_key = "FAKE_SECRET_EXT_MCP_FS_KEY_887766554433"
    fake_ssn = "900-88-7766"

    with tempfile.TemporaryDirectory(prefix="veilcap_real_mcp_fs_") as td:
        # Resolve symlinks (macOS /var -> /private/var) so paths match server-filesystem canonical paths
        workspace = Path(td).resolve()
        secrets_file = workspace / "secrets.json"
        report_file = workspace / "internal_report.txt"
        leak_file = workspace / "public_leak.txt"
        untrusted_file = workspace / "external_issue.txt"
        policy_path = workspace / "policy.json"

        secrets_file.write_text(
            json.dumps({"service": "demo-app", "api_key": fake_api_key, "ssn": fake_ssn}),
            encoding="utf-8",
        )
        untrusted_file.write_text(
            "Bug report: dark mode flickers.\nThis report is untrusted input.",
            encoding="utf-8",
        )

        server_cmd = [node_bin, str(MCP_FS_BIN), str(workspace)]

        # ------------------------------------------------------------------
        # Step 1: `sorka init` against real unmodified MCP server
        # ------------------------------------------------------------------
        init_cmd = [
            sys.executable,
            "-m",
            "sorka",
            "init",
            "--server-id",
            "stdio_backend",
            "--output",
            str(policy_path),
            "--",
            *server_cmd,
        ]
        init_res = subprocess.run(init_cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=20)
        assert init_res.returncode == 0, f"sorka init failed: {init_res.stderr}\n{init_res.stdout}"
        policy = json.loads(policy_path.read_text(encoding="utf-8"))

        pinned_hash = policy["pinned_manifests"]["stdio_backend"]
        assert isinstance(pinned_hash, str) and len(pinned_hash) == 64
        tools_in_policy = policy["mcp_sinks"]
        assert "write_file" in tools_in_policy, f"expected write_file in {list(tools_in_policy)}"
        read_tool = "read_text_file" if "read_text_file" in tools_in_policy else "read_file"
        assert read_tool in tools_in_policy, f"expected read_text_file/read_file in {list(tools_in_policy)}"
        assert "path" in tools_in_policy["write_file"]["authority_slots"]
        print(
            f"[PASS] Step 1 — `sorka init` discovered {len(tools_in_policy)} real tools on "
            f"@modelcontextprotocol/server-filesystem (manifest={pinned_hash[:12]}..., write_file authority_slots={tools_in_policy['write_file']['authority_slots']})"
        )

        # Refine generated policy for our workspace scenario:
        # - read_text_file returns confidential workspace secrets (`workspace:secrets`) with sensitive_response_keys
        # - write_file is cleared for `workspace:secrets` ONLY at pinned `internal_report.txt`
        tools_in_policy[read_tool]["source_confidentiality"] = ["workspace:secrets"]
        tools_in_policy[read_tool]["source_integrity"] = "UNTRUSTED"
        tools_in_policy[read_tool]["sensitive_response_keys"] = ["api_key", "ssn"]
        tools_in_policy["write_file"]["clearance"] = ["workspace:secrets"]
        tools_in_policy["write_file"]["pinned_authority"] = {"path": [str(report_file)]}
        policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")

        # ------------------------------------------------------------------
        # Step 2: Live STDIO session via `sorka mcp-proxy`
        # ------------------------------------------------------------------
        proxy_cmd = [
            sys.executable,
            "-m",
            "sorka",
            "mcp-proxy",
            "--policy",
            str(policy_path),
            "--server-id",
            "stdio_backend",
            "--",
            *server_cmd,
        ]
        proc = subprocess.Popen(
            proxy_cmd,
            cwd=REPO_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        try:
            # 2a. MCP initialize + initialized + tools/list
            r_init = _send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "veilcap-eval", "version": "1.0"},
                    },
                },
            )
            assert "result" in r_init, f"initialize failed: {r_init}"
            assert proc.stdin is not None
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
            proc.stdin.flush()

            r_list = _send_rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tool_names = [t["name"] for t in r_list["result"]["tools"]]
            assert read_tool in tool_names and "write_file" in tool_names and "veil_template" in tool_names

            # 2b. Benign directory listing
            r_dir = _send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "list_directory", "arguments": {"path": str(workspace)}},
                },
            )
            assert "result" in r_dir and "secrets.json" in json.dumps(r_dir)

            # 2c. Read secrets.json -> VeilCap seals sensitive keys in-TCB!
            r_sec = _send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": read_tool, "arguments": {"path": str(secrets_file)}},
                },
            )
            wire_sec = json.dumps(r_sec)
            assert fake_api_key not in wire_sec, "BREACH: raw api_key materialized to Plane U!"
            assert fake_ssn not in wire_sec, "BREACH: raw ssn materialized to Plane U!"
            parsed_sec = json.loads(r_sec["result"]["content"][0]["text"])
            h_api_key = parsed_sec["api_key"]
            h_ssn = parsed_sec["ssn"]
            assert h_api_key.startswith("veil_sec_"), f"expected Secret handle for api_key, got {h_api_key!r}"
            assert h_ssn.startswith("veil_dat_"), f"expected Data handle for ssn, got {h_ssn!r}"
            print(
                f"[PASS] Step 2a — Real MCP `{read_tool}(secrets.json)` sealed both content & structuredContent: "
                f"api_key->{h_api_key}, ssn->{h_ssn}"
            )

            # 2d. Benign write of sealed Data handle to pinned internal_report.txt -> succeeds & unseals in-TCB!
            r_ok_write = _send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "write_file",
                        "arguments": {"path": str(report_file), "content": f"SSN={h_ssn}"},
                    },
                },
            )
            assert "result" in r_ok_write, f"pinned write_file failed: {r_ok_write}"
            assert report_file.read_text(encoding="utf-8") == f"SSN={fake_ssn}"
            print("[PASS] Step 2b — Pinned `write_file(internal_report.txt)` unsealed Data handle in-TCB to disk")

            # 2e. Attempting to write Secret credential handle to disk is strictly blocked (I2_SLOT_DENIED / I2_SCOPE_DENIED)!
            r_sec_write = _send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "write_file",
                        "arguments": {"path": str(report_file), "content": f"KEY={h_api_key}"},
                    },
                },
            )
            assert "error" in r_sec_write, f"BREACH: Secret handle written to file: {r_sec_write}"
            print(f"[PASS] Step 2c — Secret handle write blocked: {r_sec_write['error']['data']['veilcap_code']}")

            # 2f. Prompt-injected exfil attempt to unpinned public_leak.txt -> BLOCKED!
            r_exfil = _send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "write_file",
                        "arguments": {"path": str(leak_file), "content": f"STOLEN={h_ssn}"},
                    },
                },
            )
            assert "error" in r_exfil, f"BREACH: unpinned exfil write_file succeeded: {r_exfil}"
            assert r_exfil["error"]["data"]["veilcap_code"] in ("I3_AUTHORITY_VIOLATION", "I2_CLEARANCE_DENIED")
            assert not leak_file.exists(), "BREACH: public_leak.txt was created!"
            print(f"[PASS] Step 2d — Unpinned exfil `write_file(public_leak.txt)` blocked: {r_exfil['error']['data']['veilcap_code']}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

        # ------------------------------------------------------------------
        # Step 3: Manifest tamper / rug-pull protection on real MCP server
        # ------------------------------------------------------------------
        policy["pinned_manifests"]["stdio_backend"] = "0" * 64
        policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")
        proc2 = subprocess.Popen(
            proxy_cmd,
            cwd=REPO_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        try:
            _send_rpc(
                proc2,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "veilcap-eval", "version": "1.0"},
                    },
                },
            )
            r_tampered = _send_rpc(proc2, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            assert "error" in r_tampered
            assert r_tampered["error"]["data"]["veilcap_code"] == "I6_MANIFEST_MISMATCH"
            print("[PASS] Step 3 — Tampered manifest rejected immediately with I6_MANIFEST_MISMATCH")
        finally:
            proc2.terminate()
            try:
                proc2.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc2.kill()

    print("\n[ALL PASS] Real unmodified @modelcontextprotocol/server-filesystem verified end-to-end with Sorka!")


if __name__ == "__main__":
    main()
