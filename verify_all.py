#!/usr/bin/env python3
"""Run the Python defense tests and deterministic invariant checks."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MCP_FILESYSTEM_BIN = ROOT / "evals" / "mcp-ext" / "node_modules" / ".bin" / "mcp-server-filesystem"


def main() -> int:
    steps = [
        ("Python defense regressions and formal model checks", ("-m", "pytest")),
        ("Deterministic invariant fuzzing", ("-m", "tests.test_fuzz_invariants")),
    ]
    if Path(os.environ.get("SORKA_MCP_FILESYSTEM_BIN", MCP_FILESYSTEM_BIN)).is_file():
        steps.append(("Unmodified MCP filesystem server", ("-m", "evals.test_real_mcp_server")))
    else:
        print("Skipping MCP filesystem check. Run npm ci in evals/mcp-ext to enable it.", flush=True)

    for name, args in steps:
        print(f"Running {name}", flush=True)
        result = subprocess.run([sys.executable, *args], cwd=ROOT)
        if result.returncode:
            return result.returncode

    print(f"Passed {len(steps)} verification steps.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
