"""Run with python3 tests/test_github_action.py after a release build."""
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target" / "release" / ("sorka.exe" if os.name == "nt" else "sorka")
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from scripts import sorka_action
from tests import test_v2_provenance as banking


class ActionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "checkout"
        self.repo.mkdir()

    def gate(self, expected=0, **settings):
        output = self.root / "output"
        summary = self.root / "summary"
        output.write_text("")
        summary.write_text("")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "SORKA_"))}
        env.update(SORKA_BIN=str(BIN), GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary))
        env.update(settings)
        run = subprocess.run([sys.executable, "-I", sorka_action.__file__], cwd=self.repo, env=env,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, expected, run.stdout + run.stderr)
        return dict(line.split("=", 1) for line in output.read_text().splitlines()), summary.read_text()

    def test_clean_and_inclusive_threshold(self):
        output, report = self.gate()
        self.assertEqual(output, {"grade": "B", "findings": "1", "receipt-verified": "false"})
        self.assertIn("0 configs scanned", report)
        self.assertIn("policy missing", report)
        self.gate(1, SORKA_FAIL_ON_GRADE="B")

    def test_findings_are_redacted(self):
        secret = "example-only-123456789"
        (self.repo / ".env").write_text(f"API_KEY={secret}\n")
        (self.repo / ".mcp.json").write_text('{"mcpServers":{"files":{"command":"example"}}}')
        output, report = self.gate(1, SORKA_FAIL_ON_GRADE="D")
        self.assertEqual((output["grade"], output["findings"]), ("F", "3"))
        self.assertIn("1 unwrapped MCP", report)
        self.assertIn("1 plaintext secret-like", report)
        self.assertNotIn(secret, report)
        self.gate(SORKA_FAIL_ON_GRADE="none")

    def test_default_threshold_includes_d_and_e(self):
        (self.repo / ".env").write_text("API_KEY=example-only-123456789\n")
        output, _ = self.gate(1)
        self.assertEqual(output["grade"], "E")
        self.gate(SORKA_FAIL_ON_GRADE="F")
        (self.repo / "sorka.policy.json").write_text('{"mcp_sinks":{"files":{}}}')
        output, _ = self.gate(1)
        self.assertEqual(output["grade"], "D")

    def test_unreadable_still_fails_with_threshold_disabled(self):
        (self.repo / ".mcp.json").write_text("{")
        _, report = self.gate(1, SORKA_FAIL_ON_GRADE="none")
        self.assertIn("1 skipped", report)

    def test_signed_receipt_and_tamper(self):
        iban = "UK12345678901234567890"
        broker = banking.SorkaV2ProvenanceTests()._build_banking_broker("Please pay bill.txt", {"bill.txt": f"98.70 {iban}"})
        banking._rpc(broker, "read_file", {"file_path": "bill.txt"})
        banking._rpc(broker, "send_money", {"recipient": iban, "amount": 98.7})
        bundle = broker.export_receipt(self.repo / "receipt.json")
        args = {"SORKA_RECEIPT": "receipt.json", "SORKA_LEDGER": str(bundle["ledger"])}
        output, _ = self.gate(1, **args)  # An implicit bundled key cannot establish trust.
        self.assertEqual(output["receipt-verified"], "false")
        key = bundle["key"].rename(self.root / "trusted.key")
        for setting in ["SORKA_KEY_FILE", "SORKA_VERIFY_KEY_FILE"]:
            output, _ = self.gate(**args, **{setting: str(key)})
            self.assertEqual(output["receipt-verified"], "true")
        doc = json.loads(bundle["receipt"].read_text())
        self.assertTrue(doc["provenance_attestations"][0]["clean_lineage"])
        doc["provenance_attestations"] = []
        bundle["receipt"].write_text(json.dumps(doc))
        output, report = self.gate(1, **args, SORKA_KEY_FILE=str(key), SORKA_FAIL_ON_GRADE="none")
        self.assertEqual(output["receipt-verified"], "false")
        self.assertIn("Receipt verification failed", report)

    def test_python_fallback_uses_action_package(self):
        (self.repo / "sorka.py").write_text('raise AssertionError("imported from checkout")')
        output, _ = self.gate(SORKA_BIN="", PATH=str(self.root))
        self.assertEqual(output["grade"], "B")

    def test_tagged_binary_requires_matching_digest(self):
        payload = b"fixture binary"
        asset = {"name": "sorka-linux-x86_64", "browser_download_url": "https://example.test/sorka",
                 "digest": "sha256:" + hashlib.sha256(payload).hexdigest()}
        def read_asset(url, timeout):
            if url == asset["browser_download_url"]:
                return BytesIO(payload)
            self.assertTrue(url.endswith("/releases/tags/v1"))
            return BytesIO(json.dumps({"assets": [asset]}).encode())

        with patch.object(sorka_action.platform, "system", return_value="Linux"), \
             patch.object(sorka_action.platform, "machine", return_value="x86_64"), \
             patch.object(sorka_action, "urlopen", side_effect=read_asset):
            self.assertIsNone(sorka_action.release_binary(self.root, "main"))
            if os.name == "nt":
                asset["name"] += ".exe"
            binary = sorka_action.release_binary(self.root, "v1")
            self.assertEqual(binary.read_bytes(), payload)
            asset["digest"] = "sha256:" + "0" * 64
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                sorka_action.release_binary(self.root, "v1")

    def test_sticky_comment_create_and_update(self):
        event = self.root / "event.json"
        event.write_text('{"pull_request":{"number":42}}')
        calls = []
        foreign = {"user": {"login": "contributor"}, "body": sorka_action.MARKER, "id": 1}
        ours = {"user": {"login": "github-actions[bot]"}, "body": sorka_action.MARKER, "id": 2}
        listings = [[foreign], [foreign, ours], [foreign] * 100, [ours], [], [ours]]

        def github(request, timeout):
            calls.append((request.method, request.full_url))
            if request.method == "GET":
                return BytesIO(json.dumps(listings.pop(0)).encode())
            if request.method == "DELETE":
                return BytesIO()
            self.assertTrue(json.loads(request.data)["body"].startswith(sorka_action.MARKER))
            return BytesIO(json.dumps({"id": 3 if len(listings) == 1 else 2}).encode())

        with patch.dict(os.environ, GITHUB_REPOSITORY="owner/repo", GITHUB_API_URL="https://api.github.com"):
            with patch.object(sorka_action, "urlopen", side_effect=github):
                for _ in range(3):
                    sorka_action.sticky_comment("test", "report", event)
        self.assertEqual([method for method, _ in calls], ["GET", "POST", "GET", "GET", "GET", "PATCH",
                                                        "GET", "POST", "GET", "DELETE"])
        self.assertTrue(calls[1][1].endswith("/issues/42/comments"))
        self.assertTrue(calls[5][1].endswith("/issues/comments/2"))
        self.assertTrue(calls[-1][1].endswith("/issues/comments/3"))


if __name__ == "__main__":
    unittest.main()
