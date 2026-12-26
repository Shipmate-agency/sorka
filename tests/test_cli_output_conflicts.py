"""Regression tests for Sorka CLI pre-dispatch output path conflict guard (`sorka/cli.py`).

Covers:
  - `discover` `--output` vs `--emit-wrapped-mcp` exact, relative, and ASCII case-insensitive collisions
  - `run` and `wrap` derived receipt bundle outputs (`.json`, `.html`, `.key`, `.ledger.jsonl`) vs `--audit-ledger` / inputs
  - macOS APFS Unicode NFC vs NFD normalization alongside `.casefold()` on both missing and existing path components
    (e.g., `Café.json` vs `Cafe\\u0301.key`)
  - Symlink (including dangling), hardlink, directory, and parent-prefix collisions without executing child commands
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unicodedata
from pathlib import Path

import pytest

from sorka.cli import main


def _write_minimal_policy(path: Path) -> Path:
    path.write_text(json.dumps({"profile": "secrets-only"}) + "\n", encoding="utf-8")
    return path


def test_discover_ascii_case_insensitive_and_relative_collisions(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "home"
    fake_proj = tmp_path / "proj"
    fake_home.mkdir()
    fake_proj.mkdir()
    monkeypatch.chdir(tmp_path)

    # 1. Brand-new (missing) ASCII case-insensitive collision + nested missing directory case collision
    cases = [
        (tmp_path / "Policy.JSON", tmp_path / "policy.json"),
        (Path("./sub/../Out.json"), Path("out.json")),
        (tmp_path / "NewDir" / " Sorka.json", tmp_path / "newdir" / " sorka.JSON"),
    ]
    for out_path, mcp_path in cases:
        rc = main(
            [
                "discover",
                "--home",
                str(fake_home),
                "--project",
                str(fake_proj),
                "--output",
                str(out_path),
                "--emit-wrapped-mcp",
                str(mcp_path),
            ]
        )
        captured = capsys.readouterr()
        assert rc == 2
        assert "output path conflict" in captured.err
        assert captured.out == ""
        assert not (tmp_path / out_path).exists()
        assert not (tmp_path / mcp_path).exists()

    # 2. Existing file vs ASCII case-folded alias preserves pre-existing file untouched
    existing = tmp_path / "existing_policy.json"
    existing.write_text("PRESERVE_SENTINEL\n", encoding="utf-8")
    rc = main(
        [
            "discover",
            "--home",
            str(fake_home),
            "--project",
            str(fake_proj),
            "--output",
            str(existing),
            "--emit-wrapped-mcp",
            str(tmp_path / "EXISTING_POLICY.JSON"),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "output path conflict" in captured.err
    assert existing.read_text(encoding="utf-8") == "PRESERVE_SENTINEL\n"


def test_receipt_derived_bundle_key_html_json_collisions_block_pre_dispatch(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    policy_path = _write_minimal_policy(tmp_path / "sorka.policy.json")
    marker = tmp_path / "child_ran.marker"
    child_cmd = [
        sys.executable,
        "-c",
        f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')",
    ]

    # Derived `.key`, `.html`, and `.json` collisions (exact + ASCII case-insensitive) on both `run` and `wrap`
    colliding_ledgers = [
        "bundle.key",
        "BUNDLE.KEY",
        "bundle.html",
        "Bundle.HTML",
        "bundle.json",
        "BUNDLE.JSON",
    ]
    for ledger_name in colliding_ledgers:
        receipt_arg = str(tmp_path / "bundle.json")
        ledger_arg = str(tmp_path / ledger_name)

        for subcmd_prefix in (
            ["run", "--policy", str(policy_path), "--no-https-mitm"],
            ["wrap", "--no-ambient-env", "--no-https-mitm"],
        ):
            rc = main(
                [
                    *subcmd_prefix,
                    "--receipt",
                    receipt_arg,
                    "--audit-ledger",
                    ledger_arg,
                    "--",
                    *child_cmd,
                ]
            )
            captured = capsys.readouterr()
            assert rc == 2, f"expected conflict for {subcmd_prefix[0]} ledger={ledger_name}"
            assert "output path conflict" in captured.err
            assert not marker.exists(), "child command must NOT execute when outputs conflict"
            assert not (tmp_path / "bundle.json").exists()
            assert not (tmp_path / "bundle.key").exists()
            assert not (tmp_path / "bundle.html").exists()

    # Input-vs-derived-output collision: `--policy session.key --receipt Session.json`
    key_named_policy = _write_minimal_policy(tmp_path / "session.key")
    rc_in = main(
        [
            "run",
            "--policy",
            str(key_named_policy),
            "--no-https-mitm",
            "--receipt",
            str(tmp_path / "Session.json"),
            "--",
            *child_cmd,
        ]
    )
    captured_in = capsys.readouterr()
    assert rc_in == 2
    assert "output path conflict" in captured_in.err
    assert not marker.exists()
    assert json.loads(key_named_policy.read_text(encoding="utf-8")) == {"profile": "secrets-only"}

    # Positive control: explicit `--audit-ledger` matching default `.ledger.jsonl` is NOT a self-conflict
    valid_receipt = tmp_path / "ok_bundle.json"
    valid_ledger = tmp_path / "ok_bundle.ledger.jsonl"
    rc_ok = main(
        [
            "wrap",
            "--no-ambient-env",
            "--no-https-mitm",
            "--receipt",
            str(valid_receipt),
            "--audit-ledger",
            str(valid_ledger),
            "--",
            sys.executable,
            "-c",
            "pass",
        ]
    )
    capsys.readouterr()
    assert rc_ok == 0
    assert valid_receipt.is_file()
    assert valid_ledger.is_file()
    assert (tmp_path / "ok_bundle.html").is_file()
    assert (tmp_path / "ok_bundle.key").is_file()


def test_apfs_unicode_nfc_vs_nfd_aliases_detected_on_missing_and_existing_paths(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    nfc_receipt_name = unicodedata.normalize("NFC", "Café.json")
    nfd_key_name = unicodedata.normalize("NFD", "Café.key")  # 'Cafe\u0301.key'
    nfd_html_name = unicodedata.normalize("NFD", "CAFÉ.HTML")
    nfd_json_name = unicodedata.normalize("NFD", "café.json")

    # Sanity-check test strings: distinct codepoints AND `.casefold()` alone does NOT equate NFC vs NFD!
    assert nfc_receipt_name == "Caf\u00e9.json"
    assert nfd_key_name == "Cafe\u0301.key"
    assert "Caf\u00e9.key".casefold() != nfd_key_name.casefold()

    policy_path = _write_minimal_policy(tmp_path / "policy.json")
    marker = tmp_path / "nfc_nfd_child.marker"
    child_cmd = [
        sys.executable,
        "-c",
        f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')",
    ]

    # 1. Missing/new files: `--receipt Café.json` (NFC) vs `--audit-ledger Cafe\u0301.key` (NFD)
    for receipt_rel, ledger_rel in [
        (nfc_receipt_name, nfd_key_name),
        (unicodedata.normalize("NFD", "Café.json"), unicodedata.normalize("NFC", "Café.key")),
        (nfc_receipt_name, nfd_html_name),
        (nfc_receipt_name, nfd_json_name),
        # Nested missing NFD vs NFC parent directory + derived `.key`
        (
            str(Path(unicodedata.normalize("NFC", "RésuméDir")) / nfc_receipt_name),
            str(Path(unicodedata.normalize("NFD", "résumédir")) / nfd_key_name),
        ),
    ]:
        for subcmd_prefix in (
            ["run", "--policy", str(policy_path), "--no-https-mitm"],
            ["wrap", "--no-ambient-env", "--no-https-mitm"],
        ):
            rc = main(
                [
                    *subcmd_prefix,
                    "--receipt",
                    str(tmp_path / receipt_rel),
                    "--audit-ledger",
                    str(tmp_path / ledger_rel),
                    "--",
                    *child_cmd,
                ]
            )
            captured = capsys.readouterr()
            assert rc == 2, f"expected NFC/NFD conflict for {receipt_rel!r} vs {ledger_rel!r}"
            assert "output path conflict" in captured.err
            assert not marker.exists()

    # 2. `discover` missing NFC vs NFD `--output` and `--emit-wrapped-mcp`
    fake_home = tmp_path / "home"
    fake_proj = tmp_path / "proj"
    fake_home.mkdir()
    fake_proj.mkdir()
    rc_disc = main(
        [
            "discover",
            "--home",
            str(fake_home),
            "--project",
            str(fake_proj),
            "--output",
            str(tmp_path / unicodedata.normalize("NFC", "CaféDir") / nfc_receipt_name),
            "--emit-wrapped-mcp",
            str(tmp_path / unicodedata.normalize("NFD", "cafédir") / nfd_json_name),
        ]
    )
    captured_disc = capsys.readouterr()
    assert rc_disc == 2
    assert "output path conflict" in captured_disc.err

    # 3. Existing NFD file on disk vs NFC `--receipt Café.json` derived `.key`
    existing_dir = tmp_path / "existing_nfd"
    existing_dir.mkdir()
    existing_key = existing_dir / nfd_key_name
    existing_key.write_text("KEEP_EXISTING_KEY\n", encoding="utf-8")
    rc_exist = main(
        [
            "run",
            "--policy",
            str(policy_path),
            "--no-https-mitm",
            "--receipt",
            str(existing_dir / nfc_receipt_name),
            "--audit-ledger",
            str(existing_key),
            "--",
            *child_cmd,
        ]
    )
    captured_exist = capsys.readouterr()
    assert rc_exist == 2
    assert "output path conflict" in captured_exist.err
    assert not marker.exists()
    assert existing_key.read_text(encoding="utf-8") == "KEEP_EXISTING_KEY\n"


def test_symlink_hardlink_directory_and_prefix_collisions(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    policy_path = _write_minimal_policy(tmp_path / "policy.json")
    marker = tmp_path / "link_child.marker"
    child_cmd = [
        sys.executable,
        "-c",
        f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')",
    ]

    # 1. Dangling symlink pointing to NFD alias of derived `.key`
    dangling = tmp_path / "alias_ledger.jsonl"
    dangling.symlink_to(tmp_path / unicodedata.normalize("NFD", "Café.key"))
    rc_sym = main(
        [
            "run",
            "--policy",
            str(policy_path),
            "--no-https-mitm",
            "--receipt",
            str(tmp_path / unicodedata.normalize("NFC", "Café.json")),
            "--audit-ledger",
            str(dangling),
            "--",
            *child_cmd,
        ]
    )
    assert rc_sym == 2
    assert "output path conflict" in capsys.readouterr().err
    assert not marker.exists()

    # 2. Hardlink across separate directories colliding with derived `.html`
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    derived_html = dir_a / "run1.html"
    derived_html.write_text("OLD_HTML\n", encoding="utf-8")
    hardlinked_ledger = dir_b / "unrelated_name.jsonl"
    os.link(derived_html, hardlinked_ledger)

    rc_hl = main(
        [
            "run",
            "--policy",
            str(policy_path),
            "--no-https-mitm",
            "--receipt",
            str(dir_a / "run1.json"),
            "--audit-ledger",
            str(hardlinked_ledger),
            "--",
            *child_cmd,
        ]
    )
    assert rc_hl == 2
    assert "output path conflict" in capsys.readouterr().err
    assert not marker.exists()
    assert derived_html.read_text(encoding="utf-8") == "OLD_HTML\n"

    # 3. File-vs-parent-directory prefix collision & existing-directory output rejection
    fake_home = tmp_path / "home"
    fake_proj = tmp_path / "proj"
    fake_home.mkdir()
    fake_proj.mkdir()

    rc_prefix = main(
        [
            "discover",
            "--home",
            str(fake_home),
            "--project",
            str(fake_proj),
            "--output",
            str(tmp_path / unicodedata.normalize("NFC", "CaféOut")),
            "--emit-wrapped-mcp",
            str(tmp_path / unicodedata.normalize("NFD", "caféout") / "mcp.json"),
        ]
    )
    assert rc_prefix == 2
    assert "output path conflict" in capsys.readouterr().err

    rc_dir = main(
        [
            "discover",
            "--home",
            str(fake_home),
            "--project",
            str(fake_proj),
            "--output",
            str(dir_a),
        ]
    )
    assert rc_dir == 2
    assert "existing directory" in capsys.readouterr().err


def test_cli_module_entrypoint_nfc_vs_nfd_exit_code(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    marker = tmp_path / "subproc.marker"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sorka",
            "wrap",
            "--no-ambient-env",
            "--no-https-mitm",
            "--receipt",
            str(tmp_path / unicodedata.normalize("NFC", "Café.json")),
            "--audit-ledger",
            str(tmp_path / unicodedata.normalize("NFD", "Café.key")),
            "--",
            sys.executable,
            "-c",
            f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')",
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert "output path conflict" in proc.stderr
    assert not marker.exists()

