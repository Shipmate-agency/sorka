"""1-Command Drop-In CLI for Sorka (`run`, `mcp-proxy`, `mcp-http-proxy`, `init`)."""

from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import sys
import tempfile
import unicodedata
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from .audit import VerificationResult, verify_receipt_files
from .config import LoadedConfig, build_broker_from_config, load_config_file
from .diagnostics import demo, doctor
from .discover import discover_environment, emit_wrapped_mcp_config, format_discovery_text
from .endorse import EndorsementCallback, interactive_cli_endorser
from .http_proxy import VeilCapHTTPProxy
from .init_policy import (
    infer_policy_from_tools,
    inspect_http_mcp_server,
    inspect_stdio_mcp_server,
)
from .lattice import SecurityProfile
from .mcp_http import VeilCapHTTPMCPProxy
from .mcp_stdio import VeilCapStdioMCPProxy
from .providers import ProviderConfigError, build_auto_policy, load_env_and_schema
from .sandbox import SandboxError, SandboxWrapper


def _strip_double_dash(cmd: list[str]) -> list[str]:
    if cmd and cmd[0] == "--":
        return cmd[1:]
    return cmd


def _resolve_endorse_mode(mode: str | None) -> EndorsementCallback | None:
    if mode == "interactive":
        return interactive_cli_endorser
    return None


def _normalize_path_component(component: str) -> str:
    """Normalize a path component with macOS APFS Unicode NFD decomposition + case-folding."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", component).casefold())


@dataclass(frozen=True)
class _PathIdentity:
    label: str
    raw_path: Path
    resolved: Path
    norm_parts: tuple[str, ...]
    target_inode: tuple[int, int] | None
    target_is_dir: bool
    ancestor_key: tuple[int, int, tuple[str, ...]] | None
    invalid_parent: Path | None


def _build_path_identity(label: str, raw: str | Path) -> _PathIdentity:
    raw_str = os.fspath(raw)
    if "\x00" in raw_str:
        raise ValueError(f"invalid path for {label}: embedded null byte")
    raw_path = Path(raw_str)
    try:
        resolved = raw_path.resolve(strict=False)
    except OSError:
        resolved = Path(os.path.abspath(raw_path))

    norm_parts = tuple(_normalize_path_component(part) for part in resolved.parts)

    target_inode: tuple[int, int] | None = None
    target_is_dir = False
    try:
        st = os.stat(resolved)
        target_inode = (st.st_dev, st.st_ino)
        target_is_dir = stat.S_ISDIR(st.st_mode)
    except OSError:
        pass

    tail_rev: list[str] = [_normalize_path_component(resolved.name)] if resolved.name else []
    cur = resolved.parent
    ancestor_key: tuple[int, int, tuple[str, ...]] | None = None
    invalid_parent: Path | None = None
    while True:
        try:
            anc_st = os.stat(cur)
            if not stat.S_ISDIR(anc_st.st_mode):
                invalid_parent = cur
            else:
                ancestor_key = (anc_st.st_dev, anc_st.st_ino, tuple(reversed(tail_rev)))
            break
        except OSError:
            if cur.parent == cur:
                break
            if cur.name:
                tail_rev.append(_normalize_path_component(cur.name))
            cur = cur.parent

    return _PathIdentity(
        label=label,
        raw_path=raw_path,
        resolved=resolved,
        norm_parts=norm_parts,
        target_inode=target_inode,
        target_is_dir=target_is_dir,
        ancestor_key=ancestor_key,
        invalid_parent=invalid_parent,
    )


def _paths_conflict(a: _PathIdentity, b: _PathIdentity) -> bool:
    if a.target_inode is not None and b.target_inode is not None and a.target_inode == b.target_inode:
        return True
    if a.ancestor_key is not None and b.ancestor_key is not None:
        if a.ancestor_key == b.ancestor_key:
            return True
        if a.ancestor_key[0] == b.ancestor_key[0] and a.ancestor_key[1] == b.ancestor_key[1]:
            ta, tb = a.ancestor_key[2], b.ancestor_key[2]
            t_min = min(len(ta), len(tb))
            if t_min > 0 and len(ta) != len(tb) and ta[:t_min] == tb[:t_min]:
                return True
    if a.norm_parts == b.norm_parts:
        return True
    min_len = min(len(a.norm_parts), len(b.norm_parts))
    if min_len >= 2 and len(a.norm_parts) != len(b.norm_parts) and a.norm_parts[:min_len] == b.norm_parts[:min_len]:
        return True
    return False


def _derive_receipt_output_paths(
    receipt_path: str | Path,
    audit_ledger_path: str | Path | None = None,
) -> list[tuple[str, str | Path]]:
    r_str = os.fspath(receipt_path)
    if "\x00" in r_str:
        raise ValueError("invalid path for --receipt: embedded null byte")
    r_path = Path(r_str)
    stem = r_path.with_suffix("") if r_path.suffix == ".json" else r_path
    outputs: list[tuple[str, str | Path]] = [
        ("--receipt", r_path),
        ("--receipt (derived .html)", Path(f"{stem}.html")),
        ("--receipt (derived .key)", Path(f"{stem}.key")),
    ]
    if audit_ledger_path:
        outputs.append(("--audit-ledger", audit_ledger_path))
    else:
        outputs.append(("--receipt (derived .ledger.jsonl)", Path(f"{stem}.ledger.jsonl")))
    return outputs


def _collect_cli_io_paths(
    args: argparse.Namespace,
    *,
    default_subcommand: str | None = None,
) -> tuple[list[tuple[str, str | Path]], list[tuple[str, str | Path]]]:
    subcommand = getattr(args, "subcommand", None) or default_subcommand
    outputs: list[tuple[str, str | Path]] = []
    inputs: list[tuple[str, str | Path]] = []

    if subcommand == "discover":
        if getattr(args, "output", None):
            outputs.append(("--output", args.output))
        if getattr(args, "emit_wrapped_mcp", None):
            outputs.append(("--emit-wrapped-mcp", args.emit_wrapped_mcp))
    elif subcommand == "init":
        if getattr(args, "output", None):
            outputs.append(("--output", args.output))
        if getattr(args, "upstream_ca", None):
            inputs.append(("--upstream-ca", args.upstream_ca))
    elif subcommand in ("run", "wrap"):
        receipt = getattr(args, "receipt", None)
        audit_ledger = getattr(args, "audit_ledger", None)
        if receipt:
            outputs.extend(_derive_receipt_output_paths(receipt, audit_ledger))
        elif audit_ledger:
            outputs.append(("--audit-ledger", audit_ledger))

        if getattr(args, "policy", None):
            inputs.append(("--policy", args.policy))
        if getattr(args, "upstream_ca", None):
            inputs.append(("--upstream-ca", args.upstream_ca))
        if subcommand == "wrap":
            cwd = Path.cwd().resolve()
            env_file = getattr(args, "env_file", None)
            if env_file:
                inputs.append(("--env-file", env_file))
            elif (cwd / ".env").exists():
                inputs.append(("./.env", cwd / ".env"))

            schema_file = getattr(args, "schema_file", None)
            if schema_file:
                inputs.append(("--schema-file", schema_file))
            elif (cwd / ".env.schema").exists():
                inputs.append(("./.env.schema", cwd / ".env.schema"))

    return outputs, inputs


def _check_output_conflicts(
    args: argparse.Namespace,
    *,
    default_subcommand: str | None = None,
) -> str | None:
    try:
        raw_outputs, raw_inputs = _collect_cli_io_paths(args, default_subcommand=default_subcommand)
        if not raw_outputs:
            return None
        out_ids = [_build_path_identity(label, path) for label, path in raw_outputs]
        in_ids = [_build_path_identity(label, path) for label, path in raw_inputs]
    except ValueError as exc:
        return str(exc)

    for out_id in out_ids:
        if out_id.target_is_dir:
            return f"output path conflict: {out_id.label} ('{out_id.raw_path}') points to an existing directory"
        if out_id.invalid_parent is not None:
            return (
                f"output path conflict: {out_id.label} ('{out_id.raw_path}') "
                f"traverses non-directory '{out_id.invalid_parent}'"
            )

    for idx, first in enumerate(out_ids):
        for second in out_ids[idx + 1 :]:
            if _paths_conflict(first, second):
                return (
                    f"output path conflict between {first.label} ('{first.raw_path}') "
                    f"and {second.label} ('{second.raw_path}')"
                )

    for out_id in out_ids:
        for in_id in in_ids:
            if in_id.target_is_dir:
                continue
            if _paths_conflict(out_id, in_id):
                return (
                    f"output path conflict between {out_id.label} ('{out_id.raw_path}') "
                    f"and input {in_id.label} ('{in_id.raw_path}')"
                )

    return None


_MINIMAL_OS_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "PWD",
        "SHLVL",
        "PYTHONPATH",
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "NODE_PATH",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
        "DYLD_LIBRARY_PATH",
        "LD_LIBRARY_PATH",
    }
)


def _build_sanitized_child_env(
    *,
    base_env: dict[str, str],
    sealed_secrets: dict[str, tuple[str, str]],  # env_name -> (handle, raw_value)
    plain_env: dict[str, str] | None = None,
    include_ambient_env: bool = True,
) -> dict[str, str]:
    """Construct a zero-leak child process environment (R4-02).

    - When `include_ambient_env=False`, starts strictly from `_MINIMAL_OS_ENV_ALLOWLIST` + `plain_env`
      so unscanned ambient credentials can NEVER leak into the child process.
    - Replaces every sealed secret variable with its opaque `veil_sec_*` handle.
    - Scans ALL remaining inherited env values for exact OR substring occurrences of any sealed
      secret value (blocking alias variables like `GH_TOKEN` and composite variables like
      `AUTH_HDR="Bearer <raw>"`), substituting the opaque handle.
    """
    if include_ambient_env:
        child_env = dict(base_env)
    else:
        child_env = {k: v for k, v in base_env.items() if k in _MINIMAL_OS_ENV_ALLOWLIST}

    if plain_env:
        for k, v in plain_env.items():
            child_env[k] = v

    # Sort raw values longest-first for deterministic substring scrubbing
    raw_pairs: list[tuple[str, str]] = []
    for env_name, (handle, raw_value) in sealed_secrets.items():
        child_env[env_name] = handle
        if raw_value:
            raw_pairs.append((raw_value, handle))
    raw_pairs.sort(key=lambda kv: len(kv[0]), reverse=True)

    if raw_pairs:
        for ek, ev in list(child_env.items()):
            if ek in sealed_secrets:
                continue
            new_ev = ev
            for raw_val, handle in raw_pairs:
                if raw_val == new_ev:
                    new_ev = handle
                    break
                if len(raw_val) >= 4 and raw_val in new_ev:
                    new_ev = new_ev.replace(raw_val, handle)
            if new_ev != ev:
                child_env[ek] = new_ev

    return child_env


def _cmd_run(args: argparse.Namespace) -> int:
    if not getattr(args, "_output_conflicts_checked", False):
        conflict_err = _check_output_conflicts(args, default_subcommand="run")
        if conflict_err is not None:
            print(f"sorka run: {conflict_err}", file=sys.stderr)
            return 2
    command = _strip_double_dash(args.command)
    if not command:
        print("sorka run: missing target command after '--'", file=sys.stderr)
        return 2

    cfg = load_config_file(args.policy)
    broker, env_handles = build_broker_from_config(
        cfg,
        upstream_cafile=args.upstream_ca,
        endorsement_handler=_resolve_endorse_mode(args.endorse),
    )
    proxy = VeilCapHTTPProxy(
        broker,
        host="127.0.0.1",
        port=args.port,
        enable_https_mitm=not args.no_https_mitm,
    )
    proxy.start()

    try:
        sealed_map = {spec.env_name: (env_handles[spec.env_name], spec.raw_value) for spec in cfg.secrets}
        child_env = _build_sanitized_child_env(
            base_env=dict(os.environ),
            sealed_secrets=sealed_map,
            plain_env=None,
            include_ambient_env=True,
        )
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            child_env[key] = proxy.proxy_url
        child_env["NO_PROXY"] = ""
        child_env["no_proxy"] = ""
        child_env["VEILCAP_PROXY_URL"] = proxy.proxy_url

        deny_read_dirs: list[str] = []
        if proxy.enable_https_mitm:
            ca_bundle = str(proxy.ca_bundle_path)
            ca_cert = str(proxy.ca_cert_path)
            child_env["SSL_CERT_FILE"] = ca_bundle
            child_env["REQUESTS_CA_BUNDLE"] = ca_bundle
            child_env["CURL_CA_BUNDLE"] = ca_bundle
            child_env["NODE_EXTRA_CA_CERTS"] = ca_cert
            child_env["VEILCAP_CA_CERT"] = ca_cert
            deny_read_dirs.append(str(proxy.ca_private_dir))

        child_tmpdir_ctx = (
            tempfile.TemporaryDirectory(prefix="veilcap_child_tmp_") if args.sandbox else nullcontext(None)
        )
        try:
            with child_tmpdir_ctx as child_tmpdir:
                sb_writable = list(args.sandbox_write_dir or ())
                if child_tmpdir is not None:
                    sb_writable.append(child_tmpdir)
                    child_env["TMPDIR"] = child_tmpdir
                    child_env["TEMP"] = child_tmpdir
                    child_env["TMP"] = child_tmpdir
                sb_ctx = (
                    SandboxWrapper(
                        proxy_port=proxy.port,
                        writable_dirs=sb_writable,
                        deny_read_dirs=deny_read_dirs,
                    )
                    if args.sandbox
                    else nullcontext(None)
                )
                with sb_ctx as sb:
                    exec_cmd = sb.wrap_command(command) if sb is not None else command
                    proc = subprocess.run(exec_cmd, env=child_env)
        except SandboxError as exc:
            print(f"[sorka sandbox error] {exc}", file=sys.stderr)
            return 2

        if args.audit:
            denies = [e for e in broker.audit_log if e.decision == "DENY"]
            allows = [e for e in broker.audit_log if e.decision.startswith("ALLOW")]
            print(
                f"[sorka audit] allow={len(allows)} deny={len(denies)} I_ctx={broker.context_integrity.name}",
                file=sys.stderr,
            )
            for ev in denies:
                print(
                    f"[sorka DENY] boundary={ev.boundary} target={ev.target} code={ev.code} detail={ev.detail}",
                    file=sys.stderr,
                )
        if args.receipt:
            bundle = broker.export_receipt(
                args.receipt,
                ledger_path=args.audit_ledger,
            )
            print(
                f"[sorka receipt] wrote {bundle['receipt']} (+ {bundle['html']}, {bundle['ledger']})",
                file=sys.stderr,
            )
        elif args.audit_ledger:
            broker.audit_ledger.write_jsonl(args.audit_ledger)
        return proc.returncode
    finally:
        proxy.stop()


def _cmd_mcp_proxy(args: argparse.Namespace) -> int:
    command = _strip_double_dash(args.command)
    if not command:
        print("sorka mcp-proxy: missing MCP server command after '--'", file=sys.stderr)
        return 2

    cfg = load_config_file(args.policy)
    broker, _handles = build_broker_from_config(
        cfg,
        endorsement_handler=_resolve_endorse_mode(args.endorse),
    )
    proxy = VeilCapStdioMCPProxy(
        broker,
        backend_command=command,
        server_id=args.server_id,
        advertise_combinators=not args.no_combinators,
    )
    proxy.serve(sys.stdin, sys.stdout)
    if args.audit:
        denies = [e for e in broker.audit_log if e.decision == "DENY"]
        allows = [e for e in broker.audit_log if e.decision.startswith("ALLOW")]
        print(
            f"[sorka mcp-proxy audit] allow={len(allows)} deny={len(denies)} I_ctx={broker.context_integrity.name}",
            file=sys.stderr,
        )
    return 0


def _cmd_mcp_http_proxy(args: argparse.Namespace) -> int:
    cfg = load_config_file(args.policy)
    broker, _handles = build_broker_from_config(
        cfg,
        upstream_cafile=args.upstream_ca,
        endorsement_handler=_resolve_endorse_mode(args.endorse),
    )
    proxy = VeilCapHTTPMCPProxy(
        broker,
        upstream_url=args.upstream,
        host=args.host,
        port=args.port,
        endpoint_path=args.endpoint,
        server_id=args.server_id,
        upstream_cafile=args.upstream_ca,
        advertise_combinators=not args.no_combinators,
    )
    print(f"[sorka mcp-http-proxy] listening on {proxy.url} -> {args.upstream}", file=sys.stderr, flush=True)
    try:
        proxy.serve_forever()
    finally:
        if args.audit:
            denies = [e for e in broker.audit_log if e.decision == "DENY"]
            allows = [e for e in broker.audit_log if e.decision.startswith("ALLOW")]
            print(
                f"[sorka mcp-http-proxy audit] allow={len(allows)} deny={len(denies)} I_ctx={broker.context_integrity.name}",
                file=sys.stderr,
            )
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    if not getattr(args, "_output_conflicts_checked", False):
        conflict_err = _check_output_conflicts(args, default_subcommand="init")
        if conflict_err is not None:
            print(f"sorka init: {conflict_err}", file=sys.stderr)
            return 2
    command = _strip_double_dash(args.command)
    if args.upstream:
        tools = inspect_http_mcp_server(args.upstream, upstream_cafile=args.upstream_ca)
    elif command:
        tools = inspect_stdio_mcp_server(command)
    else:
        print("sorka init: provide either --upstream <url> or a STDIO MCP command after '--'", file=sys.stderr)
        return 2

    policy_doc = infer_policy_from_tools(
        tools,
        server_id=args.server_id,
        quarantine_external=args.quarantine_external,
    )
    rendered = json.dumps(policy_doc, indent=2, sort_keys=False) + "\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        meta = policy_doc["_veilcap_init"]
        print(
            f"[sorka init] wrote {args.output} ({meta['tool_count']} tools, manifest_sha256={meta['manifest_sha256'][:16]}...)",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(rendered)
    return 0


def _cmd_discover(args: argparse.Namespace) -> int:
    if not getattr(args, "_output_conflicts_checked", False):
        conflict_err = _check_output_conflicts(args, default_subcommand="discover")
        if conflict_err is not None:
            print(f"sorka discover: {conflict_err}", file=sys.stderr)
            return 2
    profile = SecurityProfile(args.profile)
    report = discover_environment(
        home_dir=args.home,
        project_dir=args.project,
        profile=profile,
    )
    if args.output:
        Path(args.output).write_text(
            json.dumps(report.policy_document, indent=2) + "\n",
            encoding="utf-8",
        )
    if args.emit_wrapped_mcp:
        wrapped_doc = emit_wrapped_mcp_config(
            report,
            policy_path=args.output or "sorka.policy.json",
        )
        Path(args.emit_wrapped_mcp).write_text(
            json.dumps(wrapped_doc, indent=2) + "\n",
            encoding="utf-8",
        )

    if args.json:
        payload = report.to_dict()
        if args.output:
            payload["policy_written"] = args.output
        if args.emit_wrapped_mcp:
            payload["wrapped_mcp_written"] = args.emit_wrapped_mcp
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(format_discovery_text(report))
        if args.output:
            print(f"Wrote policy: {args.output}", file=sys.stderr)
        if args.emit_wrapped_mcp:
            print(f"Wrote wrapped MCP config: {args.emit_wrapped_mcp}", file=sys.stderr)
    return 0


def _execute_wrapped_command(
    *,
    command: list[str],
    cfg: LoadedConfig,
    plain_env: dict[str, str],
    port: int,
    upstream_ca: str | None,
    no_https_mitm: bool,
    sandbox: bool,
    sandbox_write_dirs: list[str],
    endorse: str | None,
    audit: bool,
    receipt: str | None = None,
    audit_ledger: str | None = None,
    include_ambient_env: bool = True,
) -> int:
    broker, env_handles = build_broker_from_config(
        cfg,
        upstream_cafile=upstream_ca,
        endorsement_handler=_resolve_endorse_mode(endorse),
    )
    proxy = VeilCapHTTPProxy(
        broker,
        host="127.0.0.1",
        port=port,
        enable_https_mitm=not no_https_mitm,
    )
    proxy.start()

    try:
        sealed_map = {spec.env_name: (env_handles[spec.env_name], spec.raw_value) for spec in cfg.secrets}
        child_env = _build_sanitized_child_env(
            base_env=dict(os.environ),
            sealed_secrets=sealed_map,
            plain_env=plain_env,
            include_ambient_env=include_ambient_env,
        )

        for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            child_env[key] = proxy.proxy_url
        child_env["NO_PROXY"] = ""
        child_env["no_proxy"] = ""
        child_env["VEILCAP_PROXY_URL"] = proxy.proxy_url
        child_env["VEILCAP_PROFILE"] = cfg.policy.profile.value

        deny_read_dirs: list[str] = []
        if proxy.enable_https_mitm:
            ca_bundle = str(proxy.ca_bundle_path)
            ca_cert = str(proxy.ca_cert_path)
            child_env["SSL_CERT_FILE"] = ca_bundle
            child_env["REQUESTS_CA_BUNDLE"] = ca_bundle
            child_env["CURL_CA_BUNDLE"] = ca_bundle
            child_env["NODE_EXTRA_CA_CERTS"] = ca_cert
            child_env["VEILCAP_CA_CERT"] = ca_cert
            deny_read_dirs.append(str(proxy.ca_private_dir))

        child_tmpdir_ctx = (
            tempfile.TemporaryDirectory(prefix="veilcap_child_tmp_") if sandbox else nullcontext(None)
        )
        try:
            with child_tmpdir_ctx as child_tmpdir:
                sb_writable = list(sandbox_write_dirs or ())
                if child_tmpdir is not None:
                    sb_writable.append(child_tmpdir)
                    child_env["TMPDIR"] = child_tmpdir
                    child_env["TEMP"] = child_tmpdir
                    child_env["TMP"] = child_tmpdir
                sb_ctx = (
                    SandboxWrapper(
                        proxy_port=proxy.port,
                        writable_dirs=sb_writable,
                        deny_read_dirs=deny_read_dirs,
                    )
                    if sandbox
                    else nullcontext(None)
                )
                with sb_ctx as sb:
                    exec_cmd = sb.wrap_command(command) if sb is not None else command
                    proc = subprocess.run(exec_cmd, env=child_env)
        except SandboxError as exc:
            print(f"[sorka sandbox error] {exc}", file=sys.stderr)
            return 2

        if audit:
            denies = [e for e in broker.audit_log if e.decision == "DENY"]
            allows = [e for e in broker.audit_log if e.decision.startswith("ALLOW")]
            print(
                f"[sorka audit] profile={cfg.policy.profile.value} secrets={len(cfg.secrets)} "
                f"allow={len(allows)} deny={len(denies)} I_ctx={broker.context_integrity.name}",
                file=sys.stderr,
            )
            for ev in denies:
                print(
                    f"[sorka DENY] boundary={ev.boundary} target={ev.target} code={ev.code} detail={ev.detail}",
                    file=sys.stderr,
                )
        if receipt:
            bundle = broker.export_receipt(receipt, ledger_path=audit_ledger)
            print(
                f"[sorka receipt] wrote {bundle['receipt']} (+ {bundle['html']}, {bundle['ledger']})",
                file=sys.stderr,
            )
        elif audit_ledger:
            broker.audit_ledger.write_jsonl(audit_ledger)
        return proc.returncode
    finally:
        proxy.stop()


def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    res: VerificationResult = verify_receipt_files(
        args.receipt,
        ledger_path=args.ledger,
        key_path=args.key,
        require_clean_lineage=bool(getattr(args, "require_clean_lineage", False)),
    )
    if args.json:
        sys.stdout.write(json.dumps(res.to_dict(), indent=2) + "\n")
    else:
        if res.ok:
            s = res.receipt_summary
            print(
                f"[VALID] Sorka compliance receipt verified ({res.verified_events} chained events, "
                f"secrets_sealed={s.get('secrets_sealed', 0)}, plaintext_exposures={s.get('plaintext_secret_exposures', 0)}, "
                f"attacks_blocked={s.get('attacks_blocked', 0)})"
            )
        else:
            print(f"[TAMPER DETECTED] Receipt verification FAILED ({len(res.errors)} error(s)):", file=sys.stderr)
            for err in res.errors:
                print(f"  - {err}", file=sys.stderr)
    return 0 if res.ok else 1


def _cmd_wrap(args: argparse.Namespace) -> int:
    if not getattr(args, "_output_conflicts_checked", False):
        conflict_err = _check_output_conflicts(args, default_subcommand="wrap")
        if conflict_err is not None:
            print(f"sorka wrap: {conflict_err}", file=sys.stderr)
            return 2
    command = _strip_double_dash(args.command)
    if not command:
        print("sorka wrap: missing target command after '--'", file=sys.stderr)
        return 2

    profile = SecurityProfile(args.profile)
    cwd = Path.cwd().resolve()

    env_file: Path | None = Path(args.env_file) if args.env_file else None
    schema_file: Path | None = Path(args.schema_file) if args.schema_file else None
    allowed_root: Path | None = None

    if env_file is None and (cwd / ".env").exists():
        env_file = cwd / ".env"
        allowed_root = cwd
    if schema_file is None and (cwd / ".env.schema").exists():
        schema_file = cwd / ".env.schema"
        allowed_root = cwd

    try:
        file_vars, anns = load_env_and_schema(
            env_file=env_file,
            schema_file=schema_file,
            allowed_root=allowed_root,
        )
    except ProviderConfigError as exc:
        print(f"[sorka wrap error] {exc}", file=sys.stderr)
        return 2

    base_cfg: LoadedConfig | None = None
    if args.policy:
        base_cfg = load_config_file(args.policy, extra_vars=file_vars)

    # Combine ambient environment (unless disabled) + loaded .env file (.env takes precedence)
    merged_vars: dict[str, str] = {}
    if not args.no_ambient_env:
        merged_vars.update(os.environ)
    merged_vars.update(file_vars)

    auto_res = build_auto_policy(
        merged_vars,
        annotations=anns,
        profile=profile,
        base_config=base_cfg,
    )

    return _execute_wrapped_command(
        command=command,
        cfg=auto_res.loaded_config,
        plain_env=auto_res.plain_env,
        port=args.port,
        upstream_ca=args.upstream_ca,
        no_https_mitm=args.no_https_mitm,
        sandbox=args.sandbox,
        sandbox_write_dirs=list(args.sandbox_write_dir or ()),
        endorse=args.endorse,
        audit=args.audit,
        receipt=args.receipt,
        audit_ledger=args.audit_ledger,
        include_ambient_env=not args.no_ambient_env,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sorka",
        description="Sorka by Shipmate mediates HTTP and MCP calls and keeps credentials out of wrapped processes.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_doctor = sub.add_parser("doctor", help="Check workspace configuration without making changes")
    p_doctor.add_argument("path", nargs="?", type=Path, default=Path("."))
    p_doctor.add_argument("--dry-run", action="store_true", default=True, help="Read-only (always enabled)")
    p_doctor.set_defaults(func=doctor)

    p_demo = sub.add_parser("demo", help="Run an offline credential protection demonstration")
    p_demo.add_argument(
        "--provenance",
        "--smart-receipts",
        dest="provenance",
        action="store_true",
        help="Run the Sorka v2 Smart Receipts & Inkscrub provenance pass walkthrough",
    )
    p_demo.set_defaults(func=demo)

    p_run = sub.add_parser(
        "run",
        help="Run any unmodified command with secrets replaced by opaque Sorka handles and HTTP/HTTPS routed through the local proxy.",
    )
    p_run.add_argument("--policy", required=True, help="Path to Sorka JSON policy file")
    p_run.add_argument("--port", type=int, default=0, help="Local loopback port for the HTTP proxy (default: ephemeral)")
    p_run.add_argument("--upstream-ca", default=None, help="Optional custom CA bundle PEM for verifying local/private HTTPS upstreams")
    p_run.add_argument("--no-https-mitm", action="store_true", help="Disable ephemeral-CA HTTPS CONNECT MITM (reject CONNECT)")
    p_run.add_argument("--sandbox", action="store_true", help="Enforce OS-level network & credential confinement (macOS Seatbelt)")
    p_run.add_argument(
        "--sandbox-write-dir",
        action="append",
        default=[],
        help="Additional writable directory permitted under --sandbox (repeatable)",
    )
    p_run.add_argument("--endorse", choices=("none", "interactive"), default="none", help="Step-up endorsement mode for unpinned targets")
    p_run.add_argument("--audit", action="store_true", help="Print Sorka audit summary to stderr on exit")
    p_run.add_argument("--receipt", default=None, help="Write signed JSON+HTML compliance receipt bundle to this path")
    p_run.add_argument("--audit-ledger", default=None, help="Optional explicit path for hash-chained JSONL audit ledger")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Unmodified command to execute (after '--')")
    p_run.set_defaults(func=_cmd_run)

    p_mcp = sub.add_parser(
        "mcp-proxy",
        help="Wrap any unmodified local STDIO MCP server with cryptographic tool pinning, leaf sealing, and authority-slot mediation.",
    )
    p_mcp.add_argument("--policy", required=True, help="Path to Sorka JSON policy file")
    p_mcp.add_argument("--server-id", default="stdio_backend", help="Server identifier in audit logs")
    p_mcp.add_argument("--no-combinators", action="store_true", help="Do not advertise built-in veil_* combinators in tools/list")
    p_mcp.add_argument("--endorse", choices=("none", "interactive"), default="none", help="Step-up endorsement mode for unpinned targets")
    p_mcp.add_argument("--audit", action="store_true", help="Print Sorka audit summary to stderr on EOF")
    p_mcp.add_argument("command", nargs=argparse.REMAINDER, help="Unmodified STDIO MCP server command (after '--')")
    p_mcp.set_defaults(func=_cmd_mcp_proxy)

    p_mcp_http = sub.add_parser(
        "mcp-http-proxy",
        help="Wrap any unmodified Streamable-HTTP / SSE MCP server with Sorka Invariants I1-I6.",
    )
    p_mcp_http.add_argument("--policy", required=True, help="Path to Sorka JSON policy file")
    p_mcp_http.add_argument("--upstream", required=True, help="Upstream HTTP/HTTPS MCP endpoint URL")
    p_mcp_http.add_argument("--upstream-ca", default=None, help="Optional custom CA PEM for verifying HTTPS upstream MCP server")
    p_mcp_http.add_argument("--host", default="127.0.0.1", help="Local bind host (default: 127.0.0.1)")
    p_mcp_http.add_argument("--port", type=int, default=0, help="Local bind port (default: ephemeral)")
    p_mcp_http.add_argument("--endpoint", default="/mcp", help="Local MCP HTTP endpoint path (default: /mcp)")
    p_mcp_http.add_argument("--server-id", default="http_mcp_backend", help="Server identifier in audit logs")
    p_mcp_http.add_argument("--no-combinators", action="store_true", help="Do not advertise built-in veil_* combinators in tools/list")
    p_mcp_http.add_argument("--endorse", choices=("none", "interactive"), default="none", help="Step-up endorsement mode for unpinned targets")
    p_mcp_http.add_argument("--audit", action="store_true", help="Print Sorka audit summary to stderr on shutdown")
    p_mcp_http.set_defaults(func=_cmd_mcp_http_proxy)

    p_init = sub.add_parser(
        "init",
        help="Inspect any unmodified MCP server (STDIO or HTTP), pin its SHA-256 manifest, and auto-infer an editable policy.json.",
    )
    p_init.add_argument("--output", "-o", default=None, help="Output policy JSON file path (default: stdout)")
    p_init.add_argument("--server-id", default="stdio_backend", help="Server ID to bind pinned_manifests to")
    p_init.add_argument("--upstream", default=None, help="Optional Streamable-HTTP MCP URL instead of STDIO command")
    p_init.add_argument("--upstream-ca", default=None, help="Optional CA PEM for HTTPS --upstream MCP server")
    p_init.add_argument(
        "--quarantine-external",
        action="store_true",
        help="Mark inferred read-only external untrusted tools with `quarantined: true`",
    )
    p_init.add_argument("command", nargs=argparse.REMAINDER, help="Unmodified STDIO MCP server command (after '--')")
    p_init.set_defaults(func=_cmd_init)

    p_discover = sub.add_parser(
        "discover",
        help="Read-only scan of Claude Desktop, Claude Code, Cursor, Windsurf & .env files for exposed secrets and unpinned MCP servers.",
    )
    p_discover.add_argument("--home", default=None, help="Override home directory to scan (default: current user home)")
    p_discover.add_argument("--project", default=None, help="Override project directory to scan (default: cwd)")
    p_discover.add_argument(
        "--profile",
        choices=("secrets-only", "strict"),
        default="secrets-only",
        help="Target security profile for generated policy (default: secrets-only)",
    )
    p_discover.add_argument("--output", "-o", default=None, help="Write auto-generated sorka.policy.json to this path")
    p_discover.add_argument(
        "--emit-wrapped-mcp",
        default=None,
        help="Optional path to emit wrapped mcpServers JSON routing discovered MCP servers through sorka mcp-proxy",
    )
    p_discover.add_argument("--json", action="store_true", help="Emit discovery report as JSON")
    p_discover.set_defaults(func=_cmd_discover)

    p_wrap = sub.add_parser(
        "wrap",
        help="Zero-config 1-command drop-in: auto-seal .env & ambient secrets into veil_sec_* handles and proxy HTTP/HTTPS.",
    )
    p_wrap.add_argument(
        "--profile",
        choices=("secrets-only", "strict"),
        default="secrets-only",
        help="Security profile: 'secrets-only' (zero-friction default) or 'strict' (full dual-lattice)",
    )
    p_wrap.add_argument("--env-file", default=None, help="Path to .env file (auto-detects ./.env if present)")
    p_wrap.add_argument("--schema-file", default=None, help="Path to .env.schema file (auto-detects ./.env.schema if present)")
    p_wrap.add_argument("--policy", default=None, help="Optional extra JSON policy file to merge")
    p_wrap.add_argument("--no-ambient-env", action="store_true", help="Do not scan ambient os.environ (only --env-file / --policy)")
    p_wrap.add_argument("--port", type=int, default=0, help="Local loopback port for the HTTP proxy (default: ephemeral)")
    p_wrap.add_argument("--upstream-ca", default=None, help="Optional custom CA bundle PEM for verifying local/private HTTPS upstreams")
    p_wrap.add_argument("--no-https-mitm", action="store_true", help="Disable ephemeral-CA HTTPS CONNECT MITM (reject CONNECT)")
    p_wrap.add_argument("--sandbox", action="store_true", help="Enforce OS-level network & credential confinement (macOS Seatbelt)")
    p_wrap.add_argument(
        "--sandbox-write-dir",
        action="append",
        default=[],
        help="Additional writable directory permitted under --sandbox (repeatable)",
    )
    p_wrap.add_argument("--endorse", choices=("none", "interactive"), default="none", help="Step-up endorsement mode for unpinned targets")
    p_wrap.add_argument("--audit", action="store_true", help="Print Sorka audit summary to stderr on exit")
    p_wrap.add_argument("--receipt", default=None, help="Write signed JSON+HTML compliance receipt bundle to this path")
    p_wrap.add_argument("--audit-ledger", default=None, help="Optional explicit path for hash-chained JSONL audit ledger")
    p_wrap.add_argument("command", nargs=argparse.REMAINDER, help="Unmodified command to execute (after '--')")
    p_wrap.set_defaults(func=_cmd_wrap)

    p_verify = sub.add_parser(
        "verify-receipt",
        help="Deterministically verify a signed Sorka compliance receipt and hash-chained JSONL audit ledger.",
    )
    p_verify.add_argument("receipt", help="Path to signed receipt JSON file")
    p_verify.add_argument("--ledger", default=None, help="Path to hash-chained JSONL ledger (defaults to sibling .ledger.jsonl)")
    p_verify.add_argument("--key", default=None, help="Path to session signing key file (defaults to sibling .key)")
    p_verify.add_argument(
        "--require-clean-lineage",
        action="store_true",
        help="Fail verification if any provenance-authorized action did not have clean single-source lineage",
    )
    p_verify.add_argument("--json", action="store_true", help="Emit machine-readable JSON verification result")
    p_verify.set_defaults(func=_cmd_verify_receipt)

    parsed = parser.parse_args(argv)
    conflict_err = _check_output_conflicts(parsed)
    if conflict_err is not None:
        print(f"sorka {parsed.subcommand}: {conflict_err}", file=sys.stderr)
        return 2
    setattr(parsed, "_output_conflicts_checked", True)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
