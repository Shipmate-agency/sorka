"""Zero-config policy auto-inference (`python3 -m sorka init`).

Connects to any unmodified MCP server (STDIO or Streamable-HTTP), inspects `tools/list`,
computes the cryptographic SHA-256 manifest digest, heuristically classifies Authority Slots
vs Data Slots, read-only vs consequential tools, untrusted/quarantined external sources, and
sensitive response fields, and emits an editable VeilCap `policy.json`.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .canonical import canonical_json_bytes
from .mcp_http import _HttpMCPBackendClient
from .mcp_stdio import _StdioBackendClient

# Heuristic token sets for zero-config classification (always human-editable in emitted policy.json)
_AUTHORITY_PARAM_TOKENS = frozenset(
    {
        "url",
        "uri",
        "host",
        "hostname",
        "port",
        "account",
        "iban",
        "endpoint",
        "domain",
        "recipient",
        "recipients",
        "to",
        "cc",
        "bcc",
        "email_to",
        "repo",
        "repository",
        "owner",
        "org",
        "organization",
        "branch",
        "path",
        "filepath",
        "file_path",
        "file",
        "filename",
        "dir",
        "directory",
        "folder",
        "destination",
        "dest",
        "source",
        "src",
        "target",
        "table",
        "database",
        "db",
        "query",
        "sql",
        "command",
        "cmd",
        "shell",
        "channel",
        "bucket",
        "webhook",
        "server",
        "account_to",
        "iban",
        "address",
    }
)

_READONLY_PREFIXES = (
    "get_",
    "read_",
    "list_",
    "search_",
    "fetch_",
    "find_",
    "describe_",
    "show_",
    "inspect_",
    "view_",
    "stat_",
    "check_",
    "directory_tree",
    "lookup_",
    "query_",
)

_MUTATING_TOKENS = frozenset(
    {
        "send",
        "post",
        "write",
        "create",
        "delete",
        "remove",
        "rm",
        "update",
        "edit",
        "modify",
        "exec",
        "execute",
        "run",
        "eval",
        "put",
        "patch",
        "transfer",
        "pay",
        "charge",
        "move",
        "rename",
        "copy",
        "chmod",
        "mkdir",
        "comment",
        "merge",
        "approve",
        "publish",
        "upload",
        "drop",
        "insert",
    }
)

_EXTERNAL_UNTRUSTED_TOKENS = frozenset(
    {
        "inbox",
        "mail",
        "email",
        "web",
        "http",
        "fetch",
        "scrape",
        "crawl",
        "browse",
        "issue",
        "issues",
        "comment",
        "comments",
        "pr",
        "pull_request",
        "ticket",
        "slack",
        "message",
        "messages",
        "feed",
        "rss",
        "webhook",
        "external",
        "news",
        "search",
        "url",
    }
)

_SENSITIVE_TOOL_TOKENS = frozenset(
    {
        "customer",
        "user",
        "users",
        "account",
        "accounts",
        "payment",
        "billing",
        "invoice",
        "auth",
        "token",
        "secret",
        "secrets",
        "credential",
        "credentials",
        "vault",
        "env",
        "crm",
        "hr",
        "employee",
        "patient",
        "bank",
        "balance",
        "transaction",
    }
)

_DEFAULT_SENSITIVE_KEYS = ["ssn", "email", "api_token", "access_token", "password", "secret", "credit_card"]


def _tokenize_name(name: str) -> list[str]:
    # Split snake_case, kebab-case, and camelCase cleanly
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [tok for tok in re.split(r"[^a-zA-Z0-9]+", spaced.lower()) if tok]


def _schema_accepts_authority_value(param_schema: Any) -> bool:
    """Return True if a JSON Schema parameter can carry a string, string-array, or union authority target (fixes R3-09)."""
    if not isinstance(param_schema, dict):
        return True
    p_type = param_schema.get("type")
    if p_type is None:
        for combinator in ("anyOf", "oneOf"):
            branches = param_schema.get(combinator)
            if isinstance(branches, list):
                return any(_schema_accepts_authority_value(b) for b in branches)
        return True
    if p_type in ("string", "integer"):
        return True
    if isinstance(p_type, list):
        return any(t in ("string", "integer", "array") for t in p_type)
    if p_type == "array":
        items = param_schema.get("items")
        return True if not isinstance(items, dict) else _schema_accepts_authority_value(items)
    return False


def classify_mcp_tool(tool: dict[str, Any], *, quarantine_external: bool = False) -> dict[str, Any]:
    """Heuristically classify an MCP tool schema into a VeilCap `mcp_sinks` policy entry."""
    name = str(tool.get("name", ""))
    desc = str(tool.get("description", ""))
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") if isinstance(schema, dict) else {}
    if not isinstance(props, dict):
        props = {}

    name_low = name.lower()
    name_tokens = set(_tokenize_name(name))
    desc_tokens = set(_tokenize_name(desc))

    # 1. Authority Slots vs Data Slots
    authority_slots: list[str] = []
    for param_name, param_schema in props.items():
        p_low = str(param_name).lower()
        p_tokens = set(_tokenize_name(p_low))
        # Match exact parameter names or token hits (excluding obviously data-only slots like body/content/message/text)
        if p_low in ("body", "content", "contents", "text", "message", "subject", "title", "note", "notes", "summary"):
            continue
        if p_low in _AUTHORITY_PARAM_TOKENS or (p_tokens & _AUTHORITY_PARAM_TOKENS):
            # Include string, array-of-string, union ["string", "null"], anyOf/oneOf, or untyped parameters (fixes R3-09)
            if _schema_accepts_authority_value(param_schema):
                authority_slots.append(str(param_name))

    # 2. Consequential vs Read-Only (fail-closed: default consequential=True unless clearly read-only)
    is_mutating = bool(name_tokens & _MUTATING_TOKENS)
    is_readonly = (not is_mutating) and (
        name_low.startswith(_READONLY_PREFIXES)
        or bool(name_tokens & {"read", "list", "get", "search", "fetch", "find", "describe", "view", "stat"})
    )
    consequential = not is_readonly

    # 3. Source integrity (external/untrusted reads vs internal)
    is_external = bool(name_tokens & _EXTERNAL_UNTRUSTED_TOKENS) or (
        is_readonly and bool(desc_tokens & {"untrusted", "external", "inbox", "webpage", "internet"})
    )
    source_integrity = "UNTRUSTED" if (is_external and not is_mutating) else "TRUSTED"

    # 4. Sensitive data inference
    is_sensitive_src = is_readonly and bool((name_tokens | desc_tokens) & _SENSITIVE_TOOL_TOKENS)
    source_confidentiality = ["pii:customer"] if is_sensitive_src else []
    sensitive_keys = list(_DEFAULT_SENSITIVE_KEYS) if is_sensitive_src else []

    entry: dict[str, Any] = {
        "clearance": [],
        "source_confidentiality": source_confidentiality,
        "source_integrity": source_integrity,
        "consequential": consequential,
    }
    if authority_slots:
        entry["authority_slots"] = sorted(authority_slots)
        entry["pinned_authority"] = {slot: [] for slot in sorted(authority_slots)}
    if sensitive_keys:
        entry["sensitive_response_keys"] = sensitive_keys
    if quarantine_external and is_readonly and source_integrity == "UNTRUSTED":
        entry["quarantined"] = True

    return entry


def compute_manifest_pins(tools: list[dict[str, Any]]) -> tuple[str, dict[str, str]]:
    """Compute canonical full-manifest SHA-256 and per-tool SHA-256 digests."""
    sorted_tools = sorted(tools, key=lambda t: str(t.get("name", "")))
    manifest_digest = hashlib.sha256(canonical_json_bytes(sorted_tools)).hexdigest()
    per_tool: dict[str, str] = {}
    for tool in sorted_tools:
        tname = str(tool.get("name", ""))
        per_tool[tname] = hashlib.sha256(canonical_json_bytes(tool)).hexdigest()
    return manifest_digest, per_tool


def infer_policy_from_tools(
    tools: list[dict[str, Any]],
    *,
    server_id: str = "mcp_backend",
    quarantine_external: bool = False,
) -> dict[str, Any]:
    """Generate a clean, editable VeilCap policy JSON dict from an MCP `tools/list` response."""
    manifest_sha256, tool_digests = compute_manifest_pins(tools)
    mcp_sinks: dict[str, Any] = {}
    for tool in sorted(tools, key=lambda t: str(t.get("name", ""))):
        name = str(tool.get("name", ""))
        if not name or name.startswith("veil_"):
            continue
        mcp_sinks[name] = classify_mcp_tool(tool, quarantine_external=quarantine_external)

    return {
        "_veilcap_init": {
            "version": "0.5",
            "server_id": server_id,
            "tool_count": len(mcp_sinks),
            "manifest_sha256": manifest_sha256,
            "tool_sha256": tool_digests,
            "note": "Auto-inferred by `sorka init`. Review pinned_authority & clearance before production use.",
        },
        "pinned_manifests": {server_id: manifest_sha256},
        "mcp_sinks": mcp_sinks,
        "http_sinks": {},
        "secrets": {},
    }


def inspect_stdio_mcp_server(command: list[str]) -> list[dict[str, Any]]:
    """Connect to an unmodified STDIO MCP server, run initialize + tools/list, and shut down cleanly."""
    client = _StdioBackendClient(command)
    try:
        try:
            client.request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "veilcap-init", "version": "0.5"},
                },
            )
            client.notify("notifications/initialized", {})
        except Exception:
            pass
        res = client.request("tools/list", {})
        tools = res.get("tools", []) if isinstance(res, dict) else []
        return list(tools)
    finally:
        client.close()


def inspect_http_mcp_server(
    upstream_url: str,
    *,
    upstream_cafile: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Connect to an unmodified Streamable-HTTP/SSE MCP server and fetch `tools/list`."""
    client = _HttpMCPBackendClient(upstream_url, upstream_cafile=upstream_cafile)
    try:
        client.request(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "veilcap-init", "version": "0.5"},
            },
        )
        client.notify("notifications/initialized", {})
    except Exception:
        pass
    res = client.request("tools/list", {})
    tools = res.get("tools", []) if isinstance(res, dict) else []
    return list(tools)
