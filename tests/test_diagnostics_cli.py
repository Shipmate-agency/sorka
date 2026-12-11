import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DiagnosticsCLI(unittest.TestCase):
    def test_doctor_scans_and_redacts_without_changing_configs(self):
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".sorka-test-") as directory:
            workspace = Path(directory)
            config = workspace / ".mcp.json"
            config.write_text(json.dumps({
                "mcpServers": {
                    "local": {"command": "runner", "env": {"STRIPE_SECRET_KEY": "FAKE_SECRET_JSON"}},
                    "wrapped": {"command": "sorka", "args": ["mcp-proxy"]},
                    "remote": {"url": "https://example.invalid"},
                }
            }))
            env = workspace / ".env"
            env.write_text("OPENAI_API_KEY=FAKE_SECRET_ENV\nGITHUB_TOKEN=${GITHUB_TOKEN}\n")
            home = workspace / ".claude.json"
            home.write_text('{"env": {"GITHUB_TOKEN": "FAKE_SECRET_HOME"}}')
            before = {p.name: p.read_bytes() for p in workspace.iterdir()}
            output = subprocess.run(
                [sys.executable, "-m", "sorka", "doctor"],
                cwd=workspace, env={**os.environ, "HOME": directory}, capture_output=True, text=True, check=True,
            )
            self.assertIn("Security Grade: F", output.stdout)
            self.assertIn("Configs scanned: 2 | Unwrapped MCP servers: 2", output.stdout)
            self.assertIn("Plaintext secret-like values: 2 (redacted)", output.stdout)
            self.assertIn("Allowlist or domain policy: missing", output.stdout)
            self.assertIn("sorka wrap --profile secrets-only --", output.stdout)
            self.assertNotIn("FAKE_SECRET_", output.stdout + output.stderr)
            self.assertEqual(before, {p.name: p.read_bytes() for p in workspace.iterdir()})

            config.unlink()
            config.symlink_to(home)
            output = subprocess.run(
                [sys.executable, "-m", "sorka", "doctor", "--dry-run", directory],
                capture_output=True, text=True,
            )
            self.assertEqual(output.returncode, 1)
            self.assertIn("Configs scanned: 1", output.stdout)
            self.assertIn("Configs skipped (unreadable, invalid, or unsafe path): 1", output.stdout)
            self.assertNotIn("FAKE_SECRET_", output.stdout + output.stderr)

    def test_demo_prints_an_actual_denial_and_signed_receipt(self):
        output = subprocess.run(
            [sys.executable, "-m", "sorka", "demo"],
            cwd=ROOT, env={}, capture_output=True, text=True, check=True,
        )
        self.assertIn("Sealed credential: veil_sec_", output.stdout)
        self.assertRegex(output.stdout, r"Blocked HTTP tool call: I3_AUTHORITY_VIOLATION \([0-9.]+ µs\)")
        self.assertNotIn("sk_live_demo_", output.stdout + output.stderr)
        receipt = json.loads(output.stdout.splitlines()[-1])
        self.assertEqual(receipt["summary"]["secrets_sealed"], 1)
        self.assertEqual(receipt["summary"]["authorized_unseals"], 0)
        self.assertEqual(receipt["summary"]["blocked_by_code"], {"I3_AUTHORITY_VIOLATION": 1})
        self.assertEqual(receipt["summary"]["final_context_integrity"], "UNTRUSTED")
        self.assertRegex(receipt["sig"], r"^[a-f0-9]{64}$")


if __name__ == "__main__":
    unittest.main()
