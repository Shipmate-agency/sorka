"""Declarative JSON policy & secret-registration loader for VeilCap drop-in CLI/adapters."""

from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .endorse import EndorsementCallback
from .lattice import Integrity, Policy, ScopePredicate, SecurityProfile, SinkSpec
from .membrane import VeilCapBroker
from .provenance import ProvenanceRule, ValueKind

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env(obj: Any, extra_vars: dict[str, str] | None = None) -> Any:
    """Expand ${VAR} placeholders in JSON string keys/values using extra_vars + os.environ."""
    lookup = dict(os.environ)
    if extra_vars:
        lookup.update(extra_vars)

    def _sub(s: str) -> str:
        return _ENV_VAR_RE.sub(lambda m: lookup.get(m.group(1), m.group(0)), s)

    if isinstance(obj, dict):
        return {_sub(str(k)): _expand_env(v, extra_vars) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand_env(x, extra_vars) for x in obj]
    if isinstance(obj, str):
        return _sub(obj)
    return obj


@dataclass
class SecretSpec:
    env_name: str
    raw_value: str
    domain: str
    scope: ScopePredicate


@dataclass
class LoadedConfig:
    policy: Policy
    secrets: list[SecretSpec] = field(default_factory=list)


def _parse_scope(raw: dict[str, Any] | None) -> ScopePredicate:
    if not raw:
        return ScopePredicate()
    hosts = frozenset(raw["hosts"]) if "hosts" in raw else None
    ports = frozenset(int(p) for p in raw["ports"]) if "ports" in raw else None
    prefixes = tuple(str(p) for p in raw["path_prefixes"]) if "path_prefixes" in raw else None
    methods = frozenset(str(m).upper() for m in raw["methods"]) if "methods" in raw else None
    schemes = frozenset(str(s).lower() for s in raw["schemes"]) if "schemes" in raw else None
    sinks = frozenset(raw["sinks"]) if "sinks" in raw else None
    slots = frozenset(raw["slots"]) if "slots" in raw else None
    return ScopePredicate(
        allowed_hosts=hosts,
        allowed_ports=ports,
        allowed_path_prefixes=prefixes,
        allowed_methods=methods,
        allowed_schemes=schemes,
        allowed_sinks=sinks,
        allowed_slots=slots,
        allow_http=raw.get("allow_http"),
        allow_mcp=raw.get("allow_mcp"),
    )


def _parse_sink(name: str, raw: dict[str, Any]) -> SinkSpec:
    integrity_name = str(raw.get("source_integrity", "TRUSTED")).upper()
    integrity = Integrity.UNTRUSTED if integrity_name == "UNTRUSTED" else Integrity.TRUSTED

    pinned_auth = {
        str(k): frozenset(str(v) for v in vals)
        for k, vals in raw.get("pinned_authority", {}).items()
    }
    predicates: dict[str, Any] = {}
    for slot_name, suffix in raw.get("pinned_authority_suffixes", {}).items():
        suf = str(suffix).lower()
        predicates[str(slot_name)] = lambda val, _s=suf: val.lower().endswith(_s)
    for slot_name, prefix in raw.get("pinned_authority_prefixes", {}).items():
        pre = str(prefix)
        predicates[str(slot_name)] = lambda val, _p=pre: val.startswith(_p)

    return SinkSpec(
        name=str(raw.get("name", name)),
        clearance=frozenset(raw.get("clearance", ())),
        source_confidentiality=frozenset(raw.get("source_confidentiality", ())),
        source_integrity=integrity,
        consequential=bool(raw.get("consequential", True)),
        allowed_schemes=(
            frozenset(str(s).lower() for s in raw["allowed_schemes"])
            if "allowed_schemes" in raw and raw["allowed_schemes"] is not None
            else None
        ),
        authority_slots=frozenset(raw.get("authority_slots", ())),
        pinned_authority=pinned_auth,
        pinned_authority_predicates=predicates,
        always_pin_authority=bool(raw.get("always_pin_authority", False)),
        secret_allowed_slots=frozenset(raw.get("secret_allowed_slots", ())),
        sensitive_response_keys=frozenset(raw.get("sensitive_response_keys", ())),
        reflecting=bool(raw.get("reflecting", False)),
        quarantined=bool(raw.get("quarantined", False)),
        quarantine_schema={str(k): str(v) for k, v in raw.get("quarantine_schema", {}).items()},
    )


def load_config_dict(raw_cfg: dict[str, Any], *, extra_vars: dict[str, str] | None = None) -> LoadedConfig:
    cfg = _expand_env(raw_cfg, extra_vars)

    mcp_sinks: dict[str, SinkSpec] = {}
    for tool_name, s_raw in cfg.get("mcp_sinks", {}).items():
        mcp_sinks[tool_name] = _parse_sink(tool_name, s_raw)

    http_sinks: dict[str, SinkSpec] = {}
    pinned_http_destinations: dict[str, tuple[str, ...]] = {}
    for host_port, s_raw in cfg.get("http_sinks", {}).items():
        hp_low = host_port.lower()
        http_sinks[hp_low] = _parse_sink(hp_low, s_raw)
        if "pinned_paths" in s_raw:
            pinned_http_destinations[hp_low] = tuple(str(p) for p in s_raw["pinned_paths"])

    for host_port, prefixes in cfg.get("pinned_http_destinations", {}).items():
        pinned_http_destinations[host_port.lower()] = tuple(str(p) for p in prefixes)

    pinned_manifests = {str(k): str(v) for k, v in cfg.get("pinned_manifests", {}).items()}
    raw_profile = cfg.get("profile", "strict")
    profile = SecurityProfile(str(raw_profile).lower())

    _ALLOWED_PROVENANCE_RULE_KEYS = frozenset(
        {
            "source_tool",
            "source_selector_arg",
            "sink_boundary",
            "sink_tool",
            "authority_slot",
            "value_kind",
            "grounded_data_slots",
            "forbid_other_untrusted_sources",
            "max_uses",
            "ttl_seconds",
            "require_selector_in_prompt",
            "required_prompt_keywords",
            "allow_html_provenance",
        }
    )
    def _require_bool(obj: dict[str, Any], key: str, default: bool) -> bool:
        if key not in obj:
            return default
        v = obj[key]
        if not isinstance(v, bool):
            raise ValueError(f"provenance_rules.{key} must be a boolean, got {v!r}")
        return v

    provenance_rules: list[ProvenanceRule] = []
    for r_raw in cfg.get("provenance_rules", ()):
        if not isinstance(r_raw, dict):
            raise ValueError("provenance_rules entries must be JSON objects")
        unknown_keys = set(r_raw.keys()) - _ALLOWED_PROVENANCE_RULE_KEYS
        if unknown_keys:
            raise ValueError(f"unknown provenance_rules key(s): {sorted(unknown_keys)}")
        vk_raw = r_raw.get("value_kind")
        vk = ValueKind(str(vk_raw).lower()) if vk_raw is not None else None
        ttl_val = float(r_raw.get("ttl_seconds", 60.0))
        if not math.isfinite(ttl_val) or ttl_val <= 0:
            raise ValueError(f"invalid provenance_rules ttl_seconds: {ttl_val!r}")
        provenance_rules.append(
            ProvenanceRule(
                source_tool=str(r_raw["source_tool"]),
                source_selector_arg=(
                    str(r_raw["source_selector_arg"])
                    if r_raw.get("source_selector_arg") is not None
                    else None
                ),
                sink_boundary=str(r_raw.get("sink_boundary", "mcp")),
                sink_tool=str(r_raw["sink_tool"]),
                authority_slot=str(r_raw["authority_slot"]),
                value_kind=vk,
                grounded_data_slots=frozenset(str(x) for x in r_raw.get("grounded_data_slots", ())),
                forbid_other_untrusted_sources=_require_bool(r_raw, "forbid_other_untrusted_sources", True),
                max_uses=int(r_raw.get("max_uses", 1)),
                ttl_seconds=ttl_val,
                require_selector_in_prompt=_require_bool(r_raw, "require_selector_in_prompt", True),
                required_prompt_keywords=frozenset(str(x) for x in r_raw.get("required_prompt_keywords", ())),
                allow_html_provenance=_require_bool(r_raw, "allow_html_provenance", False),
            )
        )
    trusted_prompt_raw = cfg.get("trusted_prompt")
    trusted_prompt = str(trusted_prompt_raw) if trusted_prompt_raw is not None else None

    policy = Policy(
        mcp_sinks=mcp_sinks,
        http_sinks=http_sinks,
        pinned_http_destinations=pinned_http_destinations,
        pinned_manifests=pinned_manifests,
        profile=profile,
        provenance_rules=tuple(provenance_rules),
        trusted_prompt=trusted_prompt,
    )

    merged_env = dict(os.environ)
    if extra_vars:
        merged_env.update(extra_vars)

    secret_specs: list[SecretSpec] = []
    for env_name, sec_raw in cfg.get("secrets", {}).items():
        if "value" in sec_raw:
            raw_val = str(sec_raw["value"])
        elif "from_env" in sec_raw:
            src_var = str(sec_raw["from_env"])
            raw_val = merged_env.get(src_var, "")
            if not raw_val:
                raise ValueError(f"secret {env_name!r} references unset environment variable {src_var!r}")
        else:
            raw_val = merged_env.get(env_name, "")
            if not raw_val:
                raise ValueError(f"secret {env_name!r} has neither 'value' nor set env var {env_name!r}")

        secret_specs.append(
            SecretSpec(
                env_name=env_name,
                raw_value=raw_val,
                domain=str(sec_raw["domain"]),
                scope=_parse_scope(sec_raw.get("scope")),
            )
        )

    return LoadedConfig(policy=policy, secrets=secret_specs)


def load_config_file(path: str | Path, *, extra_vars: dict[str, str] | None = None) -> LoadedConfig:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return load_config_dict(raw, extra_vars=extra_vars)


def build_broker_from_config(
    cfg: LoadedConfig,
    *,
    upstream_cafile: str | Path | None = None,
    endorsement_handler: EndorsementCallback | None = None,
) -> tuple[VeilCapBroker, dict[str, str]]:
    """Create a VeilCapBroker and register all configured secrets, returning (broker, env_handles)."""
    broker = VeilCapBroker(
        cfg.policy,
        upstream_cafile=upstream_cafile,
        endorsement_handler=endorsement_handler,
    )
    env_handles: dict[str, str] = {}
    for spec in cfg.secrets:
        handle = broker.register_secret(spec.raw_value, domain=spec.domain, scope=spec.scope)
        env_handles[spec.env_name] = handle
    return broker, env_handles
