"""Dual-lattice security labels, bounded top/bottom scope semilattice, and sink specifications."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from .provenance import ProvenanceRule


class Integrity(IntEnum):
    """Biba integrity lattice: UNTRUSTED (0) < TRUSTED (1)."""

    UNTRUSTED = 0
    TRUSTED = 1

    def meet(self, other: "Integrity") -> "Integrity":
        return Integrity(min(int(self), int(other)))


class CellKind(str, Enum):
    """Distinguishes non-inspectable credentials from sealed confidential data."""

    SECRET = "sec"
    DATA = "dat"


class SlotKind(str, Enum):
    """Static Biba partition between Authority Slots A(S) and Data Slots D(S)."""

    AUTHORITY = "authority"
    DATA = "data"


class SecurityProfile(str, Enum):
    """Execution security profile controlling data-vs-secret sealing ergonomics.

    - STRICT: Full dual-lattice mode sealing both `veil_sec_*` credentials AND `veil_dat_*` sensitive data.
    - SECRETS_ONLY: Zero-friction coding-agent default for `sorka wrap` — keeps normal code/docs/tool
      outputs 100% readable while enforcing non-materializable `veil_sec_*` handles for ALL secrets,
      strict host/scheme/port/path/slot pinning, full-manifest SHA-256 MCP pinning, reflection quarantine,
      and Biba integrity protection against secret exfiltration & untrusted-context escalation.
    """

    STRICT = "strict"
    SECRETS_ONLY = "secrets-only"


@dataclass(frozen=True)
class Label:
    """Dual security label l = (C, I) in 2^P_dom x {UNTRUSTED, TRUSTED}."""

    confidentiality: frozenset[str] = frozenset()
    integrity: Integrity = Integrity.TRUSTED

    def join(self, other: "Label") -> "Label":
        """Lattice join: confidentiality grows monotonically; integrity degrades monotonically."""
        return Label(
            confidentiality=self.confidentiality | other.confidentiality,
            integrity=self.integrity.meet(other.integrity),
        )

    def flows_to(self, clearance: frozenset[str]) -> bool:
        """Check C <= clearance."""
        return self.confidentiality.issubset(clearance)


@dataclass(frozen=True)
class ScopePredicate:
    """Product meet-semilattice Pi_HTTP x Pi_MCP for capability attenuation (VeilCap v0.3).

    Algebraic representation (fixes R1-04 empty-set inversion & R2-01 cross-boundary inversion):
      - `allow_http` and `allow_mcp` are explicit boolean boundary capability bits.
        Constraining only HTTP dimensions sets `allow_mcp=False`; constraining only MCP
        dimensions sets `allow_http=False`.
      - On each dimension: `None` = TOP (unconstrained within that boundary),
        `frozenset()` / `()` = absorbing BOTTOM (unconditionally denies).
      - `intersect(a, b)` takes component-wise meet AND boolean conjunction
        `(a.allow_http and b.allow_http, a.allow_mcp and b.allow_mcp)`, so
        HTTP-only meet MCP-only strictly collapses to BOTTOM (`allow_http=False, allow_mcp=False`).
    """

    allowed_hosts: frozenset[str] | None = None
    allowed_ports: frozenset[int] | None = None
    allowed_path_prefixes: tuple[str, ...] | None = None
    allowed_methods: frozenset[str] | None = None
    allowed_schemes: frozenset[str] | None = None
    allowed_sinks: frozenset[str] | None = None
    allowed_slots: frozenset[str] | None = None
    allow_http: bool | None = None
    allow_mcp: bool | None = None
    _explicit_http: bool = field(default=False, init=False, repr=False, compare=False)
    _explicit_mcp: bool = field(default=False, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        has_http_dims = (
            self.allowed_hosts is not None
            or self.allowed_ports is not None
            or self.allowed_path_prefixes is not None
            or self.allowed_methods is not None
            or self.allowed_schemes is not None
        )
        has_mcp_dims = self.allowed_sinks is not None

        object.__setattr__(self, "_explicit_http", self.allow_http is True)
        object.__setattr__(self, "_explicit_mcp", self.allow_mcp is True)
        eff_http = (not (has_mcp_dims and not has_http_dims)) if self.allow_http is None else bool(self.allow_http)
        eff_mcp = (not (has_http_dims and not has_mcp_dims)) if self.allow_mcp is None else bool(self.allow_mcp)
        object.__setattr__(self, "allow_http", eff_http)
        object.__setattr__(self, "allow_mcp", eff_mcp)

    @classmethod
    def bottom(cls) -> "ScopePredicate":
        """Explicit bottom element (denies all destinations across all boundaries)."""
        return cls(
            allowed_hosts=frozenset(),
            allowed_ports=frozenset(),
            allowed_path_prefixes=(),
            allowed_methods=frozenset(),
            allowed_schemes=frozenset(),
            allowed_sinks=frozenset(),
            allowed_slots=frozenset(),
            allow_http=False,
            allow_mcp=False,
        )

    def matches_http(
        self,
        *,
        host: str,
        port: int,
        normalized_path: str,
        method: str,
        slot: str,
        scheme: str | None = None,
    ) -> tuple[bool, str]:
        if not self.allow_http:
            return False, "cell scope forbids HTTP boundary"
        if self.allowed_schemes is not None:
            if not self.allowed_schemes or not scheme or scheme.lower() not in {s.lower() for s in self.allowed_schemes}:
                return False, f"scheme {scheme!r} outside cell scope {sorted(self.allowed_schemes)}"
        if self.allowed_hosts is not None:
            if not self.allowed_hosts or host.lower() not in {h.lower() for h in self.allowed_hosts}:
                return False, f"host {host!r} outside cell scope {sorted(self.allowed_hosts)}"
        if self.allowed_ports is not None:
            if not self.allowed_ports or port not in self.allowed_ports:
                return False, f"port {port} outside cell scope {sorted(self.allowed_ports)}"
        if self.allowed_methods is not None:
            if not self.allowed_methods or method.upper() not in {m.upper() for m in self.allowed_methods}:
                return False, f"method {method!r} outside cell scope {sorted(self.allowed_methods)}"
        if self.allowed_path_prefixes is not None:
            if not self.allowed_path_prefixes or not any(
                _path_has_prefix(normalized_path, p) for p in self.allowed_path_prefixes
            ):
                return (
                    False,
                    f"path {normalized_path!r} outside cell path scope {self.allowed_path_prefixes}",
                )
        if self.allowed_slots is not None:
            if not self.allowed_slots or slot.lower() not in {s.lower() for s in self.allowed_slots}:
                return False, f"slot {slot!r} not permitted for cell (allowed: {sorted(self.allowed_slots)})"
        return True, "ok"

    def matches_mcp(self, *, sink_name: str, slot: str) -> tuple[bool, str]:
        if not self.allow_mcp:
            return False, "cell scope forbids MCP boundary"
        if self.allowed_sinks is not None:
            if not self.allowed_sinks or sink_name not in self.allowed_sinks:
                return False, f"sink {sink_name!r} outside cell scope {sorted(self.allowed_sinks)}"
        if self.allowed_slots is not None:
            if not self.allowed_slots or slot.lower() not in {s.lower() for s in self.allowed_slots}:
                return False, f"slot {slot!r} not permitted for cell (allowed: {sorted(self.allowed_slots)})"
        return True, "ok"

    def intersect(self, other: "ScopePredicate") -> "ScopePredicate":
        """Meet operation in the bounded product semilattice Pi_HTTP x Pi_MCP.

        Guarantees a meet b <= a and a meet b <= b across all dimensions and boundaries!
        """
        eff_http = bool(self.allow_http and other.allow_http)
        eff_mcp = bool(self.allow_mcp and other.allow_mcp)

        def _inter_set(a: frozenset | None, b: frozenset | None) -> frozenset | None:
            if a is None:
                return b
            if b is None:
                return a
            return a & b  # Empty result stays frozenset() == BOTTOM!

        if self.allowed_path_prefixes is None:
            prefixes = other.allowed_path_prefixes
        elif other.allowed_path_prefixes is None:
            prefixes = self.allowed_path_prefixes
        else:
            merged: list[str] = []
            for p1 in self.allowed_path_prefixes:
                for p2 in other.allowed_path_prefixes:
                    if _path_has_prefix(p1, p2):
                        merged.append(p1)
                    elif _path_has_prefix(p2, p1):
                        merged.append(p2)
            prefixes = tuple(dict.fromkeys(merged))  # () == BOTTOM if disjoint!

        return ScopePredicate(
            allowed_hosts=_inter_set(self.allowed_hosts, other.allowed_hosts),
            allowed_ports=_inter_set(self.allowed_ports, other.allowed_ports),
            allowed_path_prefixes=prefixes,
            allowed_methods=_inter_set(self.allowed_methods, other.allowed_methods),
            allowed_schemes=_inter_set(
                None if self.allowed_schemes is None else frozenset(s.lower() for s in self.allowed_schemes),
                None if other.allowed_schemes is None else frozenset(s.lower() for s in other.allowed_schemes),
            ),
            allowed_sinks=_inter_set(self.allowed_sinks, other.allowed_sinks),
            allowed_slots=_inter_set(self.allowed_slots, other.allowed_slots),
            allow_http=eff_http,
            allow_mcp=eff_mcp,
        )

    def is_narrower_or_equal(self, other: "ScopePredicate") -> bool:
        """Exact partial-order check self <= other in the bounded product semilattice Pi_HTTP x Pi_MCP."""
        if self.allow_http and not other.allow_http:
            return False
        if self.allow_mcp and not other.allow_mcp:
            return False

        if self.allow_http:
            if other.allowed_schemes is not None:
                if self.allowed_schemes is None:
                    return False
                if not {s.lower() for s in self.allowed_schemes}.issubset({s.lower() for s in other.allowed_schemes}):
                    return False
            if other.allowed_hosts is not None:
                if self.allowed_hosts is None:
                    return False
                if not {h.lower() for h in self.allowed_hosts}.issubset({h.lower() for h in other.allowed_hosts}):
                    return False
            if other.allowed_ports is not None:
                if self.allowed_ports is None or not self.allowed_ports.issubset(other.allowed_ports):
                    return False
            if other.allowed_methods is not None:
                if self.allowed_methods is None:
                    return False
                if not {m.upper() for m in self.allowed_methods}.issubset({m.upper() for m in other.allowed_methods}):
                    return False
            if other.allowed_path_prefixes is not None:
                if self.allowed_path_prefixes is None:
                    return False
                for p in self.allowed_path_prefixes:
                    if not _is_canonical_scope_prefix(p):
                        return False
                    if not any(_path_has_prefix(p, bp) for bp in other.allowed_path_prefixes):
                        return False

        if self.allow_mcp:
            if other.allowed_sinks is not None:
                if self.allowed_sinks is None or not self.allowed_sinks.issubset(other.allowed_sinks):
                    return False

        if (self.allow_http or self.allow_mcp) and other.allowed_slots is not None:
            if self.allowed_slots is None:
                return False
            if not {s.lower() for s in self.allowed_slots}.issubset({s.lower() for s in other.allowed_slots}):
                return False

        return True

    def attenuate(self, requested: "ScopePredicate") -> "ScopePredicate":
        """Strictly narrow this scope by `requested`, failing closed on ANY widening attempt.

        Dimensions left as `None` in `requested` inherit this parent's restriction (no widening).
        Any explicit dimension in `requested` that includes values outside `self` raises `ValueError`.
        """
        req_has_http = (
            requested.allowed_hosts is not None
            or requested.allowed_ports is not None
            or requested.allowed_path_prefixes is not None
            or requested.allowed_methods is not None
            or requested.allowed_schemes is not None
        )
        req_has_mcp = requested.allowed_sinks is not None

        if not self.allow_http and (req_has_http or requested._explicit_http):
            raise ValueError("scope widening rejected: parent forbids HTTP boundary")
        if not self.allow_mcp and (req_has_mcp or requested._explicit_mcp):
            raise ValueError("scope widening rejected: parent forbids MCP boundary")

        if requested.allowed_schemes is not None and self.allowed_schemes is not None:
            req_sc = {s.lower() for s in requested.allowed_schemes}
            par_sc = {s.lower() for s in self.allowed_schemes}
            if not req_sc.issubset(par_sc):
                raise ValueError(
                    f"scope widening rejected: requested schemes {sorted(req_sc)} exceed parent {sorted(par_sc)}"
                )

        if requested.allowed_hosts is not None and self.allowed_hosts is not None:
            req_hosts = {h.lower() for h in requested.allowed_hosts}
            par_hosts = {h.lower() for h in self.allowed_hosts}
            if not req_hosts.issubset(par_hosts):
                raise ValueError(
                    f"scope widening rejected: requested hosts {sorted(req_hosts)} exceed parent {sorted(par_hosts)}"
                )

        if requested.allowed_ports is not None and self.allowed_ports is not None:
            if not requested.allowed_ports.issubset(self.allowed_ports):
                raise ValueError(
                    f"scope widening rejected: requested ports {sorted(requested.allowed_ports)} "
                    f"exceed parent {sorted(self.allowed_ports)}"
                )

        if requested.allowed_methods is not None and self.allowed_methods is not None:
            req_m = {m.upper() for m in requested.allowed_methods}
            par_m = {m.upper() for m in self.allowed_methods}
            if not req_m.issubset(par_m):
                raise ValueError(
                    f"scope widening rejected: requested methods {sorted(req_m)} exceed parent {sorted(par_m)}"
                )

        if requested.allowed_path_prefixes is not None:
            for p in requested.allowed_path_prefixes:
                if not _is_canonical_scope_prefix(p):
                    raise ValueError(f"scope widening rejected: non-canonical path prefix {p!r}")
            if self.allowed_path_prefixes is not None:
                for rp in requested.allowed_path_prefixes:
                    if not any(_path_has_prefix(rp, pp) for pp in self.allowed_path_prefixes):
                        raise ValueError(
                            f"scope widening rejected: requested path prefix {rp!r} "
                            f"outside parent prefixes {self.allowed_path_prefixes}"
                        )

        if requested.allowed_sinks is not None and self.allowed_sinks is not None:
            if not requested.allowed_sinks.issubset(self.allowed_sinks):
                raise ValueError(
                    f"scope widening rejected: requested sinks {sorted(requested.allowed_sinks)} "
                    f"exceed parent {sorted(self.allowed_sinks)}"
                )

        if requested.allowed_slots is not None and self.allowed_slots is not None:
            req_sl = {s.lower() for s in requested.allowed_slots}
            par_sl = {s.lower() for s in self.allowed_slots}
            if not req_sl.issubset(par_sl):
                raise ValueError(
                    f"scope widening rejected: requested slots {sorted(req_sl)} exceed parent {sorted(par_sl)}"
                )

        narrowed = self.intersect(requested)
        if not narrowed.is_narrower_or_equal(self):
            raise ValueError("scope widening rejected: attenuated scope failed partial-order verification")
        return narrowed


def _is_canonical_scope_prefix(prefix: str) -> bool:
    """Reject traversal segments, protocol-relative '//', percent-encoding, or control chars in scope prefixes."""
    if not isinstance(prefix, str) or not prefix.startswith("/") or prefix.startswith("//"):
        return False
    if any(ch in prefix for ch in ("\\", "%", "?", "#")) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in prefix):
        return False
    segs = prefix.split("/")
    for seg in segs[1:]:
        if seg in (".", ".."):
            return False
    return True


def _path_has_prefix(path: str, prefix: str) -> bool:
    """Segment-safe path prefix check rejecting POSIX '//' protocol-relative paths."""
    if not path.startswith("/") or path.startswith("//"):
        return False
    norm_prefix = prefix.rstrip("/")
    if norm_prefix == "":
        return path.startswith("/")
    return path == norm_prefix or path.startswith(norm_prefix + "/")


@dataclass(frozen=True)
class SinkSpec:
    """Policy descriptor for an MCP tool or HTTP service endpoint."""

    name: str
    # Confidentiality domains this sink is cleared to receive (dependent on authority pins if authority_slots non-empty)
    clearance: frozenset[str] = frozenset()
    # Confidentiality domains attached to sensitive leaves returned by this sink
    source_confidentiality: frozenset[str] = frozenset()
    # Integrity level of outputs produced by this sink (UNTRUSTED taints I_ctx!)
    source_integrity: Integrity = Integrity.TRUSTED
    # Whether invoking this sink has consequential external/stateful effects
    consequential: bool = True
    # Optional HTTP scheme allowlist (e.g. frozenset({"https"}) to forbid cleartext HTTP downgrade, fixes R3-02)
    allowed_schemes: frozenset[str] | None = None
    # Authority slot names A(S) -> allowed pinned values (or predicates)
    authority_slots: frozenset[str] = frozenset()
    pinned_authority: dict[str, frozenset[str]] = field(default_factory=dict)
    # Optional custom validator for pinned authority values (e.g., domain suffix '@our-org.internal')
    pinned_authority_predicates: dict[str, Callable[[str], bool]] = field(default_factory=dict)
    # If True, authority_slots MUST satisfy pins under ALL I_ctx (e.g., parameterized SQL templates)
    always_pin_authority: bool = False
    # Allowed cell kinds per slot name (default: DATA allowed in data slots, SECRET only in explicit auth slots)
    secret_allowed_slots: frozenset[str] = frozenset()
    # Sensitive JSON field names in responses from this sink to leaf-seal in place
    sensitive_response_keys: frozenset[str] = frozenset()
    # Whether sink is expected to reflect inputs (non-reflecting sinks still run reflection barrier)
    reflecting: bool = False
    # v0.5 Quarantined Read Sub-Scope: when True (on read-only consequential=False sinks),
    # untrusted responses are sealed in-TCB as opaque UNTRUSTED Data handles (or bounded
    # quarantine_schema projections) so Plane U never ingests raw untrusted text and I_ctx is preserved.
    quarantined: bool = False
    # Optional bounded schema projection for quarantined reads: {trusted_key: "int" | "bool" | "handle"}
    quarantine_schema: dict[str, str] = field(default_factory=dict)


@dataclass
class Policy:
    """Session-wide VeilCap policy covering MCP tools and HTTP origins."""

    mcp_sinks: dict[str, SinkSpec] = field(default_factory=dict)
    http_sinks: dict[str, SinkSpec] = field(default_factory=dict)
    # Default HTTP pinned authority destinations (host:port -> allowed path prefixes)
    pinned_http_destinations: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # Optional pre-pinned MCP server manifests (server_id -> sha256 digest from `veilcap init`)
    pinned_manifests: dict[str, str] = field(default_factory=dict)
    # Global sensitive JSON keys always re-sealed when response derives from confidential/secret calls
    global_sensitive_keys: frozenset[str] = frozenset(
        {
            "access_token",
            "refresh_token",
            "id_token",
            "api_key",
            "api_token",
            "secret",
            "client_secret",
            "private_key",
            "password",
            "token",
            "ssn",
            "credit_card",
            "card_number",
            "authorization",
        }
    )
    # Minimum chunk length for reflection sliding-window scanning
    reflection_min_chunk: int = 8
    # Execution profile: SecurityProfile.STRICT (full dual-lattice) or SecurityProfile.SECRETS_ONLY
    profile: SecurityProfile = SecurityProfile.STRICT
    # Sorka v2: Declarative value-level provenance bridge rules & optional trusted user prompt
    provenance_rules: tuple["ProvenanceRule", ...] = ()
    trusted_prompt: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.profile, str) and not isinstance(self.profile, SecurityProfile):
            self.profile = SecurityProfile(self.profile)
        elif not isinstance(self.profile, SecurityProfile):
            raise ValueError(f"invalid VeilCap security profile: {self.profile!r}")

    @property
    def is_secrets_only(self) -> bool:
        return self.profile == SecurityProfile.SECRETS_ONLY

    def get_mcp_sink(self, tool_name: str) -> SinkSpec | None:
        return self.mcp_sinks.get(tool_name)

    def get_http_sink(self, host_port: str) -> SinkSpec | None:
        return self.http_sinks.get(host_port.lower())
