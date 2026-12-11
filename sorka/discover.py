"""Read-only `sorka discover` scanner for Claude Desktop, Claude Code, Cursor, Windsurf, and `.env` files.

Inspired by `snyk/agent-scan`: enumerates exposed plaintext secrets and unpinned MCP servers across
local agent configurations without modifying any source file, and generates a ready-to-use
`sorka.policy.json` plus optional wrapped MCP configuration.

Security invariants:
  - Strictly read-only on all scanned configs.
  - Enforces strict root containment (`--home` / `--project`): refuses symlinks escaping outside root.
  - NEVER prints or serializes raw plaintext secret values in reports, policies, or wrapped MCP configs.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .lattice import SecurityProfile
from .providers import (
    ProviderConfigError,
    _safe_resolve_within,
    build_auto_policy,
    export_policy_document,
    load_env_and_schema,
    looks_like_secret,
    match_provider,
    secret_fingerprint,
)


@dataclass(frozen=True)
class SecretFinding:
    env_name: str
    source: str
    client: str
    provider: str
    scoped: bool
    fingerprint: str  # Non-reversible 12-hex SHA-256 prefix (never plaintext!)


@dataclass(frozen=True)
class MCPServerFinding:
    client: str
    source: str
    server_name: str
    transport: str  # "stdio" | "http"
    command: tuple[str, ...] = ()
    url: str | None = None
    pinned: bool = False
    exposed_env_secrets: tuple[str, ...] = ()


@dataclass
class DiscoveryReport:
    home_dir: str
    project_dir: str
    scanned_files: list[str] = field(default_factory=list)
    secrets: list[SecretFinding] = field(default_factory=list)
    mcp_servers: list[MCPServerFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    policy_document: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "home_dir": self.home_dir,
            "project_dir": self.project_dir,
            "scanned_files": list(self.scanned_files),
            "summary": {
                "exposed_secrets": len(self.secrets),
                "unscoped_fail_closed_secrets": sum(1 for s in self.secrets if not s.scoped),
                "mcp_servers_total": len(self.mcp_servers),
                "unpinned_mcp_servers": sum(1 for m in self.mcp_servers if not m.pinned),
            },
            "secrets": [
                {
                    "env_name": s.env_name,
                    "source": s.source,
                    "client": s.client,
                    "provider": s.provider,
                    "scoped": s.scoped,
                    "fingerprint": s.fingerprint,
                }
                for s in self.secrets
            ],
            "mcp_servers": [
                {
                    "client": m.client,
                    "source": m.source,
                    "server_name": m.server_name,
                    "transport": m.transport,
                    "command": list(m.command),
                    "url": m.url,
                    "pinned": m.pinned,
                    "exposed_env_secrets": list(m.exposed_env_secrets),
                }
                for m in self.mcp_servers
            ],
            "warnings": list(self.warnings),
        }


def _is_already_wrapped(cmd: list[str]) -> bool:
    launchers = {"sorka", "veilcap"}
    subcommands = {"mcp-proxy", "mcp-http-proxy"}
    return any(
        Path(launcher).name in launchers and subcommand in subcommands
        for launcher, subcommand in zip(cmd, cmd[1:])
    )


def _scan_mcp_servers_map(
    mcp_map: Any,
    *,
    client: str,
    source: str,
    findings_servers: list[MCPServerFinding],
    findings_secrets: list[SecretFinding],
    collected_env: dict[str, str],
) -> None:
    if not isinstance(mcp_map, dict):
        return
    for srv_name, cfg in sorted(mcp_map.items()):
        if not isinstance(cfg, dict):
            continue
        raw_cmd = cfg.get("command")
        raw_args = cfg.get("args", [])
        raw_url = cfg.get("url") or cfg.get("serverUrl")

        cmd_parts: list[str] = []
        if isinstance(raw_cmd, str) and raw_cmd.strip():
            cmd_parts.append(raw_cmd.strip())
            if isinstance(raw_args, list):
                cmd_parts.extend(str(a) for a in raw_args)

        transport = "http" if (raw_url and not cmd_parts) else "stdio"
        pinned = _is_already_wrapped(cmd_parts) if cmd_parts else False

        exposed_here: list[str] = []
        srv_env = cfg.get("env")
        if isinstance(srv_env, dict):
            for ek, ev in sorted(srv_env.items()):
                if not isinstance(ek, str) or not isinstance(ev, str) or not ev:
                    continue
                if ev.startswith("veil_sec_") or ev.startswith("${"):
                    continue
                if looks_like_secret(ek, ev):
                    prov = match_provider(ek, ev)
                    prov_id = prov.provider_id if prov is not None else "unknown:fail-closed"
                    scoped = bool(prov is not None and prov.allow_http and prov.hosts)
                    exposed_here.append(ek)
                    findings_secrets.append(
                        SecretFinding(
                            env_name=ek,
                            source=f"{source} [mcpServers.{srv_name}.env]",
                            client=client,
                            provider=prov_id,
                            scoped=scoped,
                            fingerprint=secret_fingerprint(ev),
                        )
                    )
                    collected_env.setdefault(ek, ev)

        findings_servers.append(
            MCPServerFinding(
                client=client,
                source=source,
                server_name=str(srv_name),
                transport=transport,
                command=tuple(cmd_parts),
                url=str(raw_url) if raw_url else None,
                pinned=pinned,
                exposed_env_secrets=tuple(exposed_here),
            )
        )


def discover_environment(
    *,
    home_dir: str | Path | None = None,
    project_dir: str | Path | None = None,
    profile: SecurityProfile = SecurityProfile.SECRETS_ONLY,
) -> DiscoveryReport:
    """Scan local agent configs & project `.env` files strictly within `(home_dir, project_dir)`."""
    home = Path(home_dir).resolve() if home_dir is not None else Path.home().resolve()
    project = Path(project_dir).resolve() if project_dir is not None else Path.cwd().resolve()

    report = DiscoveryReport(home_dir=str(home), project_dir=str(project))
    collected_env: dict[str, str] = {}

    # 1. Scan known MCP client config files (strictly bounded within home or project root!)
    mcp_candidates: list[tuple[str, Path, Path]] = [
        ("Claude Desktop (macOS)", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json", home),
        ("Claude Desktop (Linux)", home / ".config" / "Claude" / "claude_desktop_config.json", home),
        ("Claude Code (Global)", home / ".claude.json", home),
        ("Claude Code (Project)", project / ".mcp.json", project),
        ("Cursor (Global)", home / ".cursor" / "mcp.json", home),
        ("Cursor (Project)", project / ".cursor" / "mcp.json", project),
        ("Windsurf (Global)", home / ".codeium" / "windsurf" / "mcp_config.json", home),
    ]

    seen_resolved: set[Path] = set()
    for client_label, cand_path, boundary_root in mcp_candidates:
        if not cand_path.exists() and not cand_path.is_symlink():
            continue
        try:
            safe_path = _safe_resolve_within(cand_path, boundary_root)
        except ProviderConfigError as exc:
            report.warnings.append(f"skipped {cand_path}: {exc}")
            continue
        if safe_path in seen_resolved:
            continue
        seen_resolved.add(safe_path)
        report.scanned_files.append(str(safe_path))

        try:
            doc = json.loads(safe_path.read_text(encoding="utf-8"))
        except Exception as exc:
            report.warnings.append(f"failed to parse JSON {safe_path}: {exc}")
            continue
        if not isinstance(doc, dict):
            continue

        # Standard top-level `mcpServers`
        _scan_mcp_servers_map(
            doc.get("mcpServers"),
            client=client_label,
            source=str(safe_path),
            findings_servers=report.mcp_servers,
            findings_secrets=report.secrets,
            collected_env=collected_env,
        )
        # Claude Code `~/.claude.json` also stores per-project `projects[path].mcpServers`
        projects_map = doc.get("projects")
        if isinstance(projects_map, dict):
            for proj_key, proj_cfg in sorted(projects_map.items()):
                if isinstance(proj_cfg, dict) and isinstance(proj_cfg.get("mcpServers"), dict):
                    _scan_mcp_servers_map(
                        proj_cfg.get("mcpServers"),
                        client=f"{client_label} ({proj_key})",
                        source=str(safe_path),
                        findings_servers=report.mcp_servers,
                        findings_secrets=report.secrets,
                        collected_env=collected_env,
                    )

    # 2. Scan project `.env.schema`, `.env`, `.env.local` (strictly bounded within project root!)
    schema_path = project / ".env.schema"
    has_schema = schema_path.exists() or schema_path.is_symlink()
    env_annotations = {}
    if has_schema:
        try:
            safe_schema = _safe_resolve_within(schema_path, project)
            report.scanned_files.append(str(safe_schema))
            s_vars, env_annotations = load_env_and_schema(schema_file=safe_schema, allowed_root=project)
            for k, v in s_vars.items():
                collected_env.setdefault(k, v)
        except ProviderConfigError as exc:
            report.warnings.append(f"skipped {schema_path}: {exc}")
            has_schema = False

    for env_name_file in (".env", ".env.local"):
        ep = project / env_name_file
        if not ep.exists() and not ep.is_symlink():
            continue
        try:
            safe_ep = _safe_resolve_within(ep, project)
        except ProviderConfigError as exc:
            report.warnings.append(f"skipped {ep}: {exc}")
            continue
        report.scanned_files.append(str(safe_ep))
        try:
            e_vars, e_anns = load_env_and_schema(
                env_file=safe_ep,
                schema_file=schema_path if has_schema else None,
                allowed_root=project,
            )
        except ProviderConfigError as exc:
            report.warnings.append(f"failed to parse {safe_ep}: {exc}")
            continue

        for k, v in sorted(e_vars.items()):
            if not v or v.startswith("veil_sec_"):
                continue
            ann = env_annotations.get(k)
            prov = match_provider(k, v)
            if ann is not None and not ann.seal and prov is None:
                continue
            if (ann is not None and ann.seal) or prov is not None or looks_like_secret(k, v):
                prov_id = (
                    f"schema:{prov.provider_id if prov else 'custom'}"
                    if (ann is not None and ann.has_scope())
                    else (prov.provider_id if prov is not None else "unknown:fail-closed")
                )
                scoped = bool(
                    (ann is not None and ann.has_scope() and ann.hosts)
                    or (prov is not None and prov.allow_http and prov.hosts)
                )
                report.secrets.append(
                    SecretFinding(
                        env_name=k,
                        source=str(safe_ep),
                        client=f"Project {env_name_file}",
                        provider=prov_id,
                        scoped=scoped,
                        fingerprint=secret_fingerprint(v),
                    )
                )
                collected_env[k] = v

    # 3. Generate ready-to-use `sorka.policy.json` (ZERO plaintext values!)
    auto_res = build_auto_policy(collected_env, annotations=env_annotations, profile=profile)
    report.policy_document = export_policy_document(
        auto_res,
        note="Auto-generated by `sorka discover`. Secrets reference `from_env` (no plaintext stored).",
    )
    return report


def emit_wrapped_mcp_config(
    report: DiscoveryReport,
    *,
    policy_path: str = "sorka.policy.json",
    python_executable: str | None = None,
) -> dict[str, Any]:
    """Emit a wrapped `mcpServers` config routing discovered STDIO servers through `sorka mcp-proxy`.

    Strips any exposed plaintext secrets from server `env` blocks (forcing resolution via Sorka policy).
    """
    py = python_executable or sys.executable
    wrapped: dict[str, Any] = {}
    for srv in report.mcp_servers:
        key = srv.server_name
        if key in wrapped:
            key = f"{srv.server_name}_{len(wrapped)}"
        if srv.transport == "stdio" and srv.command:
            if srv.pinned:
                wrapped[key] = {
                    "command": srv.command[0],
                    "args": list(srv.command[1:]),
                }
            else:
                wrapped[key] = {
                    "command": py,
                    "args": [
                        "-m",
                        "sorka",
                        "mcp-proxy",
                        "--policy",
                        policy_path,
                        "--server-id",
                        srv.server_name,
                        "--",
                        *srv.command,
                    ],
                }
        elif srv.transport == "http" and srv.url:
            wrapped[key] = {
                "_note": f"Run `sorka mcp-http-proxy --policy {policy_path} --server-id {srv.server_name} --upstream {srv.url}`",
                "upstream_url": srv.url,
            }
    return {"mcpServers": wrapped}


def format_discovery_text(report: DiscoveryReport) -> str:
    """Format a crisp human-readable terminal report for `sorka discover`."""
    lines: list[str] = []
    lines.append("Sorka by Shipmate discovery report (read-only)")
    lines.append(f"  Home:    {report.home_dir}")
    lines.append(f"  Project: {report.project_dir}")
    lines.append(f"  Scanned: {len(report.scanned_files)} file(s)")
    lines.append("")

    unpinned_count = sum(1 for m in report.mcp_servers if not m.pinned)
    unscoped_count = sum(1 for s in report.secrets if not s.scoped)
    lines.append(
        f"Summary: {len(report.secrets)} exposed plaintext secret(s) "
        f"({unscoped_count} unknown/fail-closed), "
        f"{len(report.mcp_servers)} MCP server(s) ({unpinned_count} unpinned)"
    )

    if report.secrets:
        lines.append("\nExposed Plaintext Secrets (fingerprinted; raw values never printed):")
        for s in report.secrets:
            status = "auto-scoped" if s.scoped else "FAIL-CLOSED (scope required)"
            lines.append(
                f"  - {s.env_name} [{s.provider}] ({status}) sha256:{s.fingerprint}  <- {s.client} ({s.source})"
            )

    if report.mcp_servers:
        lines.append("\nDiscovered MCP Servers:")
        for m in report.mcp_servers:
            pin_lbl = "PINNED" if m.pinned else "UNPINNED"
            sec_lbl = f" exposed_secrets={list(m.exposed_env_secrets)}" if m.exposed_env_secrets else ""
            target = " ".join(m.command) if m.command else (m.url or "<unknown>")
            lines.append(f"  - {m.server_name} [{pin_lbl}, {m.transport}] {target}{sec_lbl}  <- {m.client}")

    if report.warnings:
        lines.append("\nWarnings:")
        for w in report.warnings:
            lines.append(f"  ! {w}")

    return "\n".join(lines) + "\n"
