"""Built-in Provider Scope Registry (30+ real-world providers) and strict `.env` / `.env.schema` auto-importer.

Every recognized credential is automatically sealed into a non-materializable `veil_sec_*` handle
and bound strictly to its canonical HTTPS API host(s) and allowed authentication header slot(s).
Unknown secrets are STILL sealed and fail closed (`ScopePredicate.bottom()`) unless explicitly
scoped via a validated `.env.schema` `# @veilcap ...` annotation or JSON policy.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .canonical import CanonicalParseError, canonicalize_hostname, parse_canonical_url
from .config import LoadedConfig, SecretSpec
from .lattice import (
    Integrity,
    Policy,
    ScopePredicate,
    SecurityProfile,
    SinkSpec,
    _is_canonical_scope_prefix,
)

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SLOT_RE = re.compile(r"^(header|query|body|mcp):[A-Za-z0-9._\-]+$")
_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9:._\-]{0,63}$")
_DIRECTIVE_PREFIX_RE = re.compile(r"^#\s*@veilcap\b(.*)$")
_DIRECTIVE_KV_RE = re.compile(r"([a-zA-Z_]+)=([^\s#]+)")

_SECRET_NAME_EXACT = frozenset(
    {
        "API_KEY",
        "API_TOKEN",
        "AUTH_TOKEN",
        "ACCESS_TOKEN",
        "REFRESH_TOKEN",
        "BEARER_TOKEN",
        "SECRET",
        "SECRET_KEY",
        "CLIENT_SECRET",
        "PRIVATE_KEY",
        "PASSWORD",
        "PASSWD",
        "SIGNING_KEY",
        "ENCRYPTION_KEY",
        "MASTER_KEY",
        "JWT_SECRET",
        "SESSION_SECRET",
        "WEBHOOK_SECRET",
        "DATABASE_URL",
        "DB_PASSWORD",
    }
)

_SECRET_NAME_SUFFIXES = (
    "_API_KEY",
    "_API_TOKEN",
    "_API_SECRET",
    "_ACCESS_KEY",
    "_ACCESS_KEY_ID",
    "_ACCESS_TOKEN",
    "_AUTH_TOKEN",
    "_BOT_TOKEN",
    "_CLIENT_SECRET",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_DSN",
    "_ENCRYPTION_KEY",
    "_MASTER_KEY",
    "_PASS",
    "_PASSWD",
    "_PASSWORD",
    "_PAT",
    "_PRIVATE_KEY",
    "_REFRESH_TOKEN",
    "_SECRET",
    "_SECRET_KEY",
    "_SERVICE_ROLE_KEY",
    "_SESSION_TOKEN",
    "_SIGNING_KEY",
    "_TOKEN",
    "_WEBHOOK_SECRET",
)

_PUBLIC_VAR_PREFIXES = ("PUBLIC_", "NEXT_PUBLIC_", "VITE_", "REACT_APP_", "NUXT_PUBLIC_")
_IGNORED_SYSTEM_VARS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "SHELL",
        "PWD",
        "OLDPWD",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
        "TERM",
        "COLORTERM",
        "EDITOR",
        "VISUAL",
        "SHLVL",
        "LOGNAME",
        "HOSTNAME",
        "DISPLAY",
        "SSH_AUTH_SOCK",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "VEILCAP_PROXY_URL",
        "VEILCAP_CA_CERT",
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "PYTHONPATH",
        "NODE_ENV",
        "PORT",
        "HOST",
        "DEBUG",
        "LOG_LEVEL",
        "TZ",
    }
)


class ProviderConfigError(ValueError):
    """Raised on malformed, unsafe, or symlink-escaping `.env` / `.env.schema` input."""


@dataclass(frozen=True)
class ProviderSpec:
    """Canonical API host, scheme, and slot binding for a real-world credential provider."""

    provider_id: str
    display_name: str
    env_names: frozenset[str]
    value_prefixes: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    ports: tuple[int, ...] = (443,)
    schemes: tuple[str, ...] = ("https",)
    path_prefixes: tuple[str, ...] = ("/",)
    slots: tuple[str, ...] = ("header:authorization",)
    allow_http: bool = True

    @property
    def domain(self) -> str:
        return f"secret:{self.provider_id}"


# 34 real-world providers (HTTPS-only by default; DB/connection URLs fail-closed on HTTP!)
PROVIDER_REGISTRY: tuple[ProviderSpec, ...] = (
    ProviderSpec(
        provider_id="openai",
        display_name="OpenAI",
        env_names=frozenset({"OPENAI_API_KEY", "OPENAI_KEY"}),
        value_prefixes=("sk-proj-", "sk-svcacct-", "sk-admin-"),
        hosts=("api.openai.com",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="anthropic",
        display_name="Anthropic",
        env_names=frozenset({"ANTHROPIC_API_KEY", "CLAUDE_API_KEY"}),
        value_prefixes=("sk-ant-",),
        hosts=("api.anthropic.com",),
        slots=("header:x-api-key", "header:authorization"),
    ),
    ProviderSpec(
        provider_id="gemini",
        display_name="Google Gemini",
        env_names=frozenset({"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY"}),
        value_prefixes=("AIza",),
        hosts=("generativelanguage.googleapis.com",),
        slots=("header:x-goog-api-key", "header:authorization"),
    ),
    ProviderSpec(
        provider_id="github",
        display_name="GitHub",
        env_names=frozenset({"GITHUB_TOKEN", "GH_TOKEN", "GITHUB_PAT", "GITHUB_PERSONAL_ACCESS_TOKEN"}),
        value_prefixes=("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
        hosts=("api.github.com", "uploads.github.com"),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="stripe",
        display_name="Stripe",
        env_names=frozenset({"STRIPE_SECRET_KEY", "STRIPE_API_KEY", "STRIPE_RESTRICTED_KEY"}),
        value_prefixes=("sk_live_", "sk_test_", "rk_live_", "rk_test_"),
        hosts=("api.stripe.com", "files.stripe.com"),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="slack",
        display_name="Slack",
        env_names=frozenset({"SLACK_BOT_TOKEN", "SLACK_USER_TOKEN", "SLACK_API_TOKEN", "SLACK_TOKEN"}),
        value_prefixes=("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xapp-"),
        hosts=("slack.com", "api.slack.com"),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="supabase",
        display_name="Supabase",
        env_names=frozenset(
            {
                "SUPABASE_SERVICE_ROLE_KEY",
                "SUPABASE_ACCESS_TOKEN",
                "SUPABASE_SECRET_KEY",
                "SUPABASE_API_KEY",
            }
        ),
        value_prefixes=("sbp_", "sb_secret_"),
        hosts=("api.supabase.com",),
        slots=("header:authorization", "header:apikey"),
    ),
    ProviderSpec(
        provider_id="cloudflare",
        display_name="Cloudflare",
        env_names=frozenset({"CLOUDFLARE_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_KEY"}),
        value_prefixes=("cfut_", "cfat_"),
        hosts=("api.cloudflare.com",),
        slots=("header:authorization", "header:x-auth-key"),
    ),
    ProviderSpec(
        provider_id="linear",
        display_name="Linear",
        env_names=frozenset({"LINEAR_API_KEY", "LINEAR_TOKEN"}),
        value_prefixes=("lin_api_",),
        hosts=("api.linear.app",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="vercel",
        display_name="Vercel",
        env_names=frozenset({"VERCEL_TOKEN", "VERCEL_API_TOKEN"}),
        value_prefixes=(),
        hosts=("api.vercel.com",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="aws",
        display_name="AWS",
        env_names=frozenset({"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}),
        value_prefixes=("AKIA", "ASIA"),
        hosts=("sts.amazonaws.com", "s3.amazonaws.com"),
        slots=("header:authorization", "header:x-amz-security-token"),
    ),
    ProviderSpec(
        provider_id="npm",
        display_name="npm Registry",
        env_names=frozenset({"NPM_TOKEN", "NODE_AUTH_TOKEN"}),
        value_prefixes=("npm_",),
        hosts=("registry.npmjs.org",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="pypi",
        display_name="PyPI",
        env_names=frozenset({"PYPI_API_TOKEN", "TWINE_PASSWORD"}),
        value_prefixes=("pypi-",),
        hosts=("upload.pypi.org", "pypi.org"),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="database",
        display_name="Database Connection URL (HTTP-Denied)",
        env_names=frozenset(
            {
                "DATABASE_URL",
                "POSTGRES_URL",
                "POSTGRESQL_URL",
                "MYSQL_URL",
                "REDIS_URL",
                "MONGODB_URI",
                "DIRECT_URL",
            }
        ),
        value_prefixes=("postgres://", "postgresql://", "mysql://", "mongodb+srv://", "rediss://"),
        hosts=(),
        ports=(),
        schemes=(),
        path_prefixes=(),
        slots=(),
        allow_http=False,  # Fail-closed on HTTP! DB credentials must NEVER leave over HTTP.
    ),
    ProviderSpec(
        provider_id="twilio",
        display_name="Twilio",
        env_names=frozenset({"TWILIO_AUTH_TOKEN", "TWILIO_API_SECRET", "TWILIO_API_KEY"}),
        value_prefixes=(),
        hosts=("api.twilio.com",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="resend",
        display_name="Resend",
        env_names=frozenset({"RESEND_API_KEY"}),
        value_prefixes=("re_",),
        hosts=("api.resend.com",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="sendgrid",
        display_name="SendGrid",
        env_names=frozenset({"SENDGRID_API_KEY"}),
        value_prefixes=("SG.",),
        hosts=("api.sendgrid.com",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="gitlab",
        display_name="GitLab",
        env_names=frozenset({"GITLAB_TOKEN", "GL_TOKEN", "GITLAB_PRIVATE_TOKEN"}),
        value_prefixes=("glpat-", "gloas-", "gldt-"),
        hosts=("gitlab.com",),
        slots=("header:private-token", "header:authorization"),
    ),
    ProviderSpec(
        provider_id="huggingface",
        display_name="Hugging Face",
        env_names=frozenset({"HF_TOKEN", "HUGGING_FACE_HUB_TOKEN", "HUGGINGFACE_API_KEY"}),
        value_prefixes=("hf_",),
        hosts=("huggingface.co", "api-inference.huggingface.co"),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="groq",
        display_name="Groq",
        env_names=frozenset({"GROQ_API_KEY"}),
        value_prefixes=("gsk_",),
        hosts=("api.groq.com",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="xai",
        display_name="xAI",
        env_names=frozenset({"XAI_API_KEY"}),
        value_prefixes=("xai-",),
        hosts=("api.x.ai",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="openrouter",
        display_name="OpenRouter",
        env_names=frozenset({"OPENROUTER_API_KEY"}),
        value_prefixes=("sk-or-v1-",),
        hosts=("openrouter.ai",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="replicate",
        display_name="Replicate",
        env_names=frozenset({"REPLICATE_API_TOKEN"}),
        value_prefixes=("r8_",),
        hosts=("api.replicate.com",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="pinecone",
        display_name="Pinecone",
        env_names=frozenset({"PINECONE_API_KEY"}),
        value_prefixes=("pcsk_",),
        hosts=("api.pinecone.io",),
        slots=("header:api-key",),
    ),
    ProviderSpec(
        provider_id="posthog",
        display_name="PostHog",
        env_names=frozenset({"POSTHOG_API_KEY", "POSTHOG_PERSONAL_API_KEY"}),
        value_prefixes=("phx_", "phc_"),
        hosts=("app.posthog.com", "us.posthog.com", "eu.posthog.com"),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="sentry",
        display_name="Sentry",
        env_names=frozenset({"SENTRY_AUTH_TOKEN"}),
        value_prefixes=("sntrys_", "sntryu_"),
        hosts=("sentry.io",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="datadog",
        display_name="Datadog",
        env_names=frozenset({"DD_API_KEY", "DATADOG_API_KEY", "DD_APP_KEY", "DATADOG_APP_KEY"}),
        value_prefixes=(),
        hosts=("api.datadoghq.com", "api.datadoghq.eu"),
        slots=("header:dd-api-key", "header:dd-application-key"),
    ),
    ProviderSpec(
        provider_id="digitalocean",
        display_name="DigitalOcean",
        env_names=frozenset({"DIGITALOCEAN_ACCESS_TOKEN", "DO_API_TOKEN"}),
        value_prefixes=("dop_v1_", "doo_v1_"),
        hosts=("api.digitalocean.com",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="flyio",
        display_name="Fly.io",
        env_names=frozenset({"FLY_API_TOKEN"}),
        value_prefixes=("fo1_", "fm2_"),
        hosts=("api.machines.dev", "api.fly.io"),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="discord",
        display_name="Discord",
        env_names=frozenset({"DISCORD_BOT_TOKEN", "DISCORD_TOKEN"}),
        value_prefixes=(),
        hosts=("discord.com",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="notion",
        display_name="Notion",
        env_names=frozenset({"NOTION_API_KEY", "NOTION_TOKEN"}),
        value_prefixes=("ntn_", "secret_"),
        hosts=("api.notion.com",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="firecrawl",
        display_name="Firecrawl",
        env_names=frozenset({"FIRECRAWL_API_KEY"}),
        value_prefixes=("fc-",),
        hosts=("api.firecrawl.dev",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="perplexity",
        display_name="Perplexity",
        env_names=frozenset({"PERPLEXITY_API_KEY", "PPLX_API_KEY"}),
        value_prefixes=("pplx-",),
        hosts=("api.perplexity.ai",),
        slots=("header:authorization",),
    ),
    ProviderSpec(
        provider_id="mistral",
        display_name="Mistral AI",
        env_names=frozenset({"MISTRAL_API_KEY"}),
        value_prefixes=(),
        hosts=("api.mistral.ai",),
        slots=("header:authorization",),
    ),
)

_PROVIDER_BY_ENV: dict[str, ProviderSpec] = {
    env_name: spec for spec in PROVIDER_REGISTRY for env_name in spec.env_names
}
_PROVIDER_BY_ID: dict[str, ProviderSpec] = {spec.provider_id: spec for spec in PROVIDER_REGISTRY}


def get_provider(provider_id: str) -> ProviderSpec | None:
    return _PROVIDER_BY_ID.get(provider_id.lower())


def match_provider(env_name: str, value: str = "") -> ProviderSpec | None:
    """Match an environment variable name and/or value prefix to a canonical ProviderSpec."""
    up = env_name.upper()
    if up in _PROVIDER_BY_ENV:
        return _PROVIDER_BY_ENV[up]
    if value:
        for spec in PROVIDER_REGISTRY:
            for pref in spec.value_prefixes:
                if value.startswith(pref):
                    return spec
    return None


def looks_like_secret(env_name: str, value: str = "") -> bool:
    """Determine whether an env var is a secret (either known provider, secret naming, or token prefix)."""
    up = env_name.upper()
    if up in _IGNORED_SYSTEM_VARS:
        return False
    if match_provider(env_name, value) is not None:
        return True
    if any(up.startswith(pref) for pref in _PUBLIC_VAR_PREFIXES):
        return False
    if up in _SECRET_NAME_EXACT:
        return True
    if any(up.endswith(suf) for suf in _SECRET_NAME_SUFFIXES):
        return True
    return False


def secret_fingerprint(raw_value: str) -> str:
    """Non-reversible short SHA-256 fingerprint for display/reporting (NEVER leaks plaintext!)."""
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()[:12]


@dataclass(frozen=True)
class SchemaAnnotation:
    """Validated `# @veilcap ...` scope directive from `.env.schema` (or `.env`)."""

    hosts: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    schemes: tuple[str, ...] = ()
    path_prefixes: tuple[str, ...] = ()
    slots: tuple[str, ...] = ()
    domain: str | None = None
    seal: bool = True  # explicit `@veilcap public=true` can opt out non-secret vars

    def has_scope(self) -> bool:
        return bool(self.hosts or self.slots or self.path_prefixes)


def _safe_resolve_within(path: Path, allowed_root: Path | None) -> Path:
    """Resolve `path` and fail closed if a symlink escapes `allowed_root`."""
    resolved = path.resolve(strict=True)
    if allowed_root is not None:
        root_res = allowed_root.resolve(strict=True)
        try:
            resolved.relative_to(root_res)
        except ValueError as exc:
            raise ProviderConfigError(
                f"refusing to read path {path} resolving outside workspace root {allowed_root}"
            ) from exc
    if not resolved.is_file():
        raise ProviderConfigError(f"expected regular file: {path}")
    return resolved


def parse_veilcap_directive(comment_line: str) -> SchemaAnnotation:
    """Parse and strictly validate a `# @veilcap host=... slot=...` directive line."""
    m = _DIRECTIVE_PREFIX_RE.match(comment_line.strip())
    if not m:
        raise ProviderConfigError(f"not a @veilcap directive: {comment_line!r}")
    body = m.group(1).strip()
    if not body:
        raise ProviderConfigError("empty @veilcap directive")

    # Strip any trailing comment text after an unescaped '#' is impossible because we check token coverage
    pos = 0
    kvs: list[tuple[str, str]] = []
    for tok in body.split():
        if "=" not in tok:
            raise ProviderConfigError(f"malformed @veilcap token {tok!r} (expected key=value)")
        k, v = tok.split("=", 1)
        kvs.append((k.strip().lower(), v.strip()))
        pos += 1
    if pos == 0:
        raise ProviderConfigError("empty @veilcap directive")

    hosts: list[str] = []
    ports: list[int] = []
    schemes: list[str] = []
    paths: list[str] = []
    slots: list[str] = []
    domain: str | None = None
    seal = True

    allowed_keys = {"host", "hosts", "port", "ports", "scheme", "schemes", "path", "paths", "slot", "slots", "domain", "public"}
    for k, v in kvs:
        if k not in allowed_keys:
            raise ProviderConfigError(f"unknown @veilcap directive key: {k!r}")
        if not v:
            raise ProviderConfigError(f"empty value for @veilcap key {k!r}")

        if k in ("host", "hosts"):
            for raw_h in v.split(","):
                raw_h = raw_h.strip()
                if not raw_h or "*" in raw_h:
                    raise ProviderConfigError(f"invalid/wildcard @veilcap host: {raw_h!r}")
                # Allow host:port shorthand or plain host
                if ":" in raw_h and not raw_h.startswith("["):
                    h_part, p_part = raw_h.rsplit(":", 1)
                    try:
                        p_num = int(p_part)
                    except ValueError as exc:
                        raise ProviderConfigError(f"invalid port in @veilcap host {raw_h!r}") from exc
                    if not (1 <= p_num <= 65535):
                        raise ProviderConfigError(f"port out of range in @veilcap host {raw_h!r}")
                    try:
                        canon_h = canonicalize_hostname(h_part)
                    except CanonicalParseError as exc:
                        raise ProviderConfigError(f"invalid @veilcap host {raw_h!r}: {exc}") from exc
                    if canon_h not in hosts:
                        hosts.append(canon_h)
                    if p_num not in ports:
                        ports.append(p_num)
                else:
                    try:
                        canon_h = canonicalize_hostname(raw_h.strip("[]"))
                    except CanonicalParseError as exc:
                        raise ProviderConfigError(f"invalid @veilcap host {raw_h!r}: {exc}") from exc
                    if canon_h not in hosts:
                        hosts.append(canon_h)
        elif k in ("port", "ports"):
            for raw_p in v.split(","):
                try:
                    p_num = int(raw_p.strip())
                except ValueError as exc:
                    raise ProviderConfigError(f"invalid @veilcap port: {raw_p!r}") from exc
                if not (1 <= p_num <= 65535):
                    raise ProviderConfigError(f"@veilcap port out of range: {p_num}")
                if p_num not in ports:
                    ports.append(p_num)
        elif k in ("scheme", "schemes"):
            for raw_s in v.split(","):
                sc = raw_s.strip().lower()
                if sc not in ("https", "http"):
                    raise ProviderConfigError(f"invalid @veilcap scheme: {sc!r}")
                if sc not in schemes:
                    schemes.append(sc)
        elif k in ("path", "paths"):
            for raw_path in v.split(","):
                rp = raw_path.strip()
                if not _is_canonical_scope_prefix(rp):
                    raise ProviderConfigError(f"non-canonical @veilcap path prefix: {rp!r}")
                if rp not in paths:
                    paths.append(rp)
        elif k in ("slot", "slots"):
            for raw_slot in v.split(","):
                rs = raw_slot.strip()
                if not _SLOT_RE.fullmatch(rs):
                    raise ProviderConfigError(f"invalid @veilcap slot: {rs!r}")
                sl_low = rs.lower()
                if sl_low not in slots:
                    slots.append(sl_low)
        elif k == "domain":
            dom = v.lower()
            if not _DOMAIN_RE.fullmatch(dom):
                raise ProviderConfigError(f"invalid @veilcap domain: {dom!r}")
            domain = dom if dom.startswith("secret:") else f"secret:{dom}"
        elif k == "public":
            if v.lower() not in ("true", "false"):
                raise ProviderConfigError(f"invalid @veilcap public flag: {v!r}")
            seal = v.lower() != "true"

    return SchemaAnnotation(
        hosts=tuple(hosts),
        ports=tuple(ports),
        schemes=tuple(schemes),
        path_prefixes=tuple(paths),
        slots=tuple(slots),
        domain=domain,
        seal=seal,
    )


def _merge_annotations(items: list[SchemaAnnotation]) -> SchemaAnnotation:
    hosts: list[str] = []
    ports: list[int] = []
    schemes: list[str] = []
    paths: list[str] = []
    slots: list[str] = []
    domain: str | None = None
    seal = True
    for ann in items:
        for h in ann.hosts:
            if h not in hosts:
                hosts.append(h)
        for p in ann.ports:
            if p not in ports:
                ports.append(p)
        for s in ann.schemes:
            if s not in schemes:
                schemes.append(s)
        for path in ann.path_prefixes:
            if path not in paths:
                paths.append(path)
        for sl in ann.slots:
            if sl not in slots:
                slots.append(sl)
        if ann.domain is not None:
            domain = ann.domain
        if not ann.seal:
            seal = False
    return SchemaAnnotation(
        hosts=tuple(hosts),
        ports=tuple(ports),
        schemes=tuple(schemes),
        path_prefixes=tuple(paths),
        slots=tuple(slots),
        domain=domain,
        seal=seal,
    )


def _unquote_env_value(raw_val: str) -> str:
    """Parse `.env` value with a quote-state lexer that strips trailing `# comments` outside quotes."""
    val = raw_val.strip()
    if not val:
        return ""
    if val[0] in ("'", '"'):
        quote = val[0]
        buf: list[str] = []
        i = 1
        n = len(val)
        closed = False
        while i < n:
            ch = val[i]
            if quote == '"' and ch == "\\" and i + 1 < n:
                nxt = val[i + 1]
                if nxt == "n":
                    buf.append("\n")
                elif nxt == "r":
                    buf.append("\r")
                elif nxt == "t":
                    buf.append("\t")
                elif nxt == '"':
                    buf.append('"')
                elif nxt == "\\":
                    buf.append("\\")
                else:
                    buf.append("\\")
                    buf.append(nxt)
                i += 2
                continue
            if ch == quote:
                trailing = val[i + 1 :].strip()
                if not trailing or trailing.startswith("#"):
                    closed = True
                    break
            buf.append(ch)
            i += 1
        if closed:
            return "".join(buf)
    # Unquoted value: strip trailing `# comment` only when preceded by whitespace
    m = re.search(r"\s+#.*$", val)
    if m:
        val = val[: m.start()].rstrip()
    return val


def parse_env_text(
    text: str,
    *,
    allow_annotations: bool = True,
) -> tuple[dict[str, str], dict[str, SchemaAnnotation]]:
    """Parse `.env` or `.env.schema` content cleanly.

    Security invariant: `# @veilcap ...` annotations ONLY attach to the immediately following
    `KEY=...` assignment (never inline inside values, never bleeding across blank lines).
    """
    env_vars: dict[str, str] = {}
    annotations: dict[str, SchemaAnnotation] = {}
    pending: list[SchemaAnnotation] = []

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            pending.clear()
            continue
        if stripped.startswith("#"):
            if allow_annotations and _DIRECTIVE_PREFIX_RE.match(stripped):
                try:
                    pending.append(parse_veilcap_directive(stripped))
                except ProviderConfigError as exc:
                    raise ProviderConfigError(f"line {lineno}: {exc}") from exc
            continue

        line = stripped
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            pending.clear()
            continue
        key, raw_val = line.split("=", 1)
        key = key.strip()
        if not _ENV_KEY_RE.fullmatch(key):
            pending.clear()
            continue
        env_vars[key] = _unquote_env_value(raw_val)
        if pending:
            annotations[key] = _merge_annotations(pending)
            pending.clear()

    return env_vars, annotations


def load_env_and_schema(
    *,
    env_file: str | Path | None = None,
    schema_file: str | Path | None = None,
    allowed_root: Path | None = None,
) -> tuple[dict[str, str], dict[str, SchemaAnnotation]]:
    """Load `.env` values and `.env.schema` annotations with strict precedence & symlink safety.

    Precedence rule: If `.env.schema` is provided/present, its annotations are authoritative and
    `.env` CANNOT inject `@veilcap` annotations (blocking untrusted `.env` comment host-hijacking).
    """
    schema_vars: dict[str, str] = {}
    schema_anns: dict[str, SchemaAnnotation] = {}
    has_schema = False

    if schema_file is not None:
        sp = Path(schema_file)
        if sp.exists() or sp.is_symlink():
            safe_sp = _safe_resolve_within(sp, allowed_root)
            schema_vars, schema_anns = parse_env_text(
                safe_sp.read_text(encoding="utf-8"),
                allow_annotations=True,
            )
            has_schema = True

    env_vars: dict[str, str] = {}
    if env_file is not None:
        ep = Path(env_file)
        if ep.exists() or ep.is_symlink():
            safe_ep = _safe_resolve_within(ep, allowed_root)
            # Security invariant (R4-01): `.env` value files NEVER supply `@veilcap` policy directives;
            # only dedicated `.env.schema` files may carry `@veilcap` annotations.
            env_vars, _ = parse_env_text(
                safe_ep.read_text(encoding="utf-8"),
                allow_annotations=False,
            )

    # Merge: schema defaults (non-empty) < .env actual values; only `.env.schema` supplies annotations
    merged_vars = {k: v for k, v in schema_vars.items() if v}
    merged_vars.update(env_vars)
    merged_anns = schema_anns
    return merged_vars, merged_anns


def _infer_supabase_project_host(env_vars: dict[str, str]) -> str | None:
    """Safely extract `<project-ref>.supabase.co` from `SUPABASE_URL` if strictly valid HTTPS Supabase host."""
    raw_url = env_vars.get("SUPABASE_URL", "").strip()
    if not raw_url:
        return None
    try:
        cu = parse_canonical_url(raw_url)
    except CanonicalParseError:
        return None
    if cu.scheme != "https" or cu.port != 443:
        return None
    if cu.host.endswith(".supabase.co") or cu.host.endswith(".supabase.in"):
        return cu.host
    return None


@dataclass
class AutoPolicyResult:
    """Result of auto-scoping environment variables & `.env.schema` into a VeilCap LoadedConfig."""

    loaded_config: LoadedConfig
    plain_env: dict[str, str] = field(default_factory=dict)
    secret_providers: dict[str, str] = field(default_factory=dict)
    unscoped_secrets: list[str] = field(default_factory=list)


def build_auto_policy(
    env_vars: dict[str, str],
    *,
    annotations: dict[str, SchemaAnnotation] | None = None,
    profile: SecurityProfile = SecurityProfile.SECRETS_ONLY,
    base_config: LoadedConfig | None = None,
) -> AutoPolicyResult:
    """Construct a fail-closed VeilCap `LoadedConfig` from env vars + provider registry + `.env.schema`.

    Rules:
      1. Recognized provider secrets -> bound strictly to canonical HTTPS host(s) & auth header slot(s).
      2. Explicit `.env.schema` `# @veilcap` annotations -> bound strictly to validated host/port/scheme/path/slot.
      3. Unknown secrets (no provider match & no `@veilcap` host) -> STILL sealed with `ScopePredicate.bottom()`
         (cannot unseal to ANY HTTP host or MCP tool until explicitly scoped!).
      4. Non-secret env vars stay in `plain_env` untouched (`0.0%` agent blindness!).
    """
    anns = annotations or {}
    http_sinks: dict[str, SinkSpec] = dict(base_config.policy.http_sinks) if base_config else {}
    mcp_sinks: dict[str, SinkSpec] = dict(base_config.policy.mcp_sinks) if base_config else {}
    pinned_http: dict[str, tuple[str, ...]] = (
        dict(base_config.policy.pinned_http_destinations) if base_config else {}
    )
    pinned_manifests: dict[str, str] = dict(base_config.policy.pinned_manifests) if base_config else {}
    secrets: list[SecretSpec] = list(base_config.secrets) if base_config else []
    existing_secret_names = {s.env_name for s in secrets}

    plain_env: dict[str, str] = {}
    secret_providers: dict[str, str] = {}
    unscoped_secrets: list[str] = []

    supabase_proj_host = _infer_supabase_project_host(env_vars)

    def _register_http_sink(
        host: str,
        port: int,
        *,
        domain: str,
        schemes: frozenset[str],
        slots: frozenset[str],
        path_prefixes: tuple[str, ...],
    ) -> None:
        hp = f"{host.lower()}:{port}"
        prev = http_sinks.get(hp)
        if prev is None:
            http_sinks[hp] = SinkSpec(
                name=hp,
                clearance=frozenset({domain}),
                # External/multi-tenant provider APIs default to UNTRUSTED source integrity (R4-01)
                source_integrity=Integrity.UNTRUSTED,
                consequential=True,
                allowed_schemes=schemes,
                secret_allowed_slots=slots,
            )
        else:
            merged_schemes = (
                (prev.allowed_schemes | schemes) if prev.allowed_schemes is not None else schemes
            )
            http_sinks[hp] = SinkSpec(
                name=prev.name,
                clearance=prev.clearance | frozenset({domain}),
                source_confidentiality=prev.source_confidentiality,
                source_integrity=prev.source_integrity,
                consequential=prev.consequential,
                allowed_schemes=merged_schemes,
                authority_slots=prev.authority_slots,
                pinned_authority=prev.pinned_authority,
                pinned_authority_predicates=prev.pinned_authority_predicates,
                always_pin_authority=prev.always_pin_authority,
                secret_allowed_slots=prev.secret_allowed_slots | slots,
                sensitive_response_keys=prev.sensitive_response_keys,
                reflecting=prev.reflecting,
                quarantined=prev.quarantined,
                quarantine_schema=prev.quarantine_schema,
            )
        # Never auto-pin "/" across an entire multi-tenant host (R4-01); only pin explicit non-root tenant prefixes
        explicit_prefixes = tuple(p for p in path_prefixes if p != "/")
        if explicit_prefixes:
            existing_paths = pinned_http.get(hp, ())
            merged_paths = tuple(dict.fromkeys(existing_paths + explicit_prefixes))
            if merged_paths:
                pinned_http[hp] = merged_paths

    for env_name, raw_val in env_vars.items():
        if env_name in existing_secret_names:
            continue
        if not raw_val:
            plain_env[env_name] = raw_val
            continue

        ann = anns.get(env_name)
        provider = match_provider(env_name, raw_val)

        # Explicit `@veilcap public=true` opts out ONLY if it does NOT match a known provider credential!
        if ann is not None and not ann.seal and provider is None:
            plain_env[env_name] = raw_val
            continue

        is_secret = (ann is not None and ann.seal) or (provider is not None) or looks_like_secret(env_name, raw_val)
        if not is_secret:
            plain_env[env_name] = raw_val
            continue

        # Determine domain & ScopePredicate (R4-01: schema annotations on known providers can ONLY narrow!)
        if ann is not None and ann.has_scope():
            domain = ann.domain or (provider.domain if provider else f"secret:{env_name.lower()}")
            if provider is not None and not provider.allow_http:
                # Non-HTTP credentials (e.g. DATABASE_URL) CANNOT be widened to HTTP by annotations!
                scope = ScopePredicate.bottom()
                unscoped_secrets.append(env_name)
                secret_providers[env_name] = f"schema:{provider.provider_id}:fail-closed"
            else:
                hosts = ann.hosts or (provider.hosts if provider else ())
                schemes = ann.schemes or (provider.schemes if provider else ("https",))
                if ann.ports:
                    ports = ann.ports
                elif provider and provider.ports and not ann.hosts:
                    ports = provider.ports
                else:
                    default_ports: list[int] = []
                    for sc in schemes:
                        p = 443 if sc == "https" else 80
                        if p not in default_ports:
                            default_ports.append(p)
                    ports = tuple(default_ports)
                paths = ann.path_prefixes or (provider.path_prefixes if provider else ("/",))
                slots = ann.slots or (provider.slots if provider else ("header:authorization",))

                if hosts:
                    req_scope = ScopePredicate(
                        allowed_hosts=frozenset(hosts),
                        allowed_ports=frozenset(ports),
                        allowed_schemes=frozenset(schemes),
                        allowed_path_prefixes=paths,
                        allowed_slots=frozenset(slots),
                        allow_http=True,
                        allow_mcp=False,
                    )
                    if provider is not None:
                        prov_hosts = list(provider.hosts)
                        if provider.provider_id == "supabase" and supabase_proj_host and supabase_proj_host not in prov_hosts:
                            prov_hosts.append(supabase_proj_host)
                        prov_scope = ScopePredicate(
                            allowed_hosts=frozenset(prov_hosts),
                            allowed_ports=frozenset(provider.ports),
                            allowed_schemes=frozenset(provider.schemes),
                            allowed_path_prefixes=provider.path_prefixes,
                            allowed_slots=frozenset(provider.slots),
                            allow_http=True,
                            allow_mcp=False,
                        )
                        try:
                            scope = prov_scope.attenuate(req_scope)
                        except ValueError:
                            # Schema attempted to widen a known provider -> keep strict provider scope!
                            scope = prov_scope
                    else:
                        scope = req_scope

                    if scope.allow_http and scope.allowed_hosts and scope.allowed_ports:
                        for h in scope.allowed_hosts:
                            for p in scope.allowed_ports:
                                _register_http_sink(
                                    h,
                                    p,
                                    domain=domain,
                                    schemes=scope.allowed_schemes or frozenset({"https"}),
                                    slots=scope.allowed_slots or frozenset({"header:authorization"}),
                                    path_prefixes=scope.allowed_path_prefixes or ("/",),
                                )
                else:
                    scope = ScopePredicate.bottom()
                    unscoped_secrets.append(env_name)
                secret_providers[env_name] = f"schema:{provider.provider_id if provider else 'custom'}"

        elif provider is not None:
            domain = provider.domain
            hosts = list(provider.hosts)
            if provider.provider_id == "supabase" and supabase_proj_host and supabase_proj_host not in hosts:
                hosts.append(supabase_proj_host)
            if not provider.allow_http or not hosts:
                scope = ScopePredicate.bottom()
                unscoped_secrets.append(env_name)
            else:
                scope = ScopePredicate(
                    allowed_hosts=frozenset(hosts),
                    allowed_ports=frozenset(provider.ports),
                    allowed_schemes=frozenset(provider.schemes),
                    allowed_path_prefixes=provider.path_prefixes,
                    allowed_slots=frozenset(provider.slots),
                    allow_http=True,
                    allow_mcp=False,
                )
                for h in hosts:
                    for p in provider.ports:
                        _register_http_sink(
                            h,
                            p,
                            domain=domain,
                            schemes=frozenset(provider.schemes),
                            slots=frozenset(provider.slots),
                            path_prefixes=provider.path_prefixes,
                        )
            secret_providers[env_name] = provider.provider_id

        else:
            # Fail-closed for unknown secrets! Sealed so plaintext never enters child,
            # and ScopePredicate.bottom() ensures it can NEVER unseal anywhere until explicitly scoped.
            domain = f"secret:unknown:{env_name.lower()}"
            scope = ScopePredicate.bottom()
            secret_providers[env_name] = "unknown:fail-closed"
            unscoped_secrets.append(env_name)

        secrets.append(
            SecretSpec(
                env_name=env_name,
                raw_value=raw_val,
                domain=domain,
                scope=scope,
            )
        )

    policy = Policy(
        mcp_sinks=mcp_sinks,
        http_sinks=http_sinks,
        pinned_http_destinations=pinned_http,
        pinned_manifests=pinned_manifests,
        profile=profile,
    )
    return AutoPolicyResult(
        loaded_config=LoadedConfig(policy=policy, secrets=secrets),
        plain_env=plain_env,
        secret_providers=secret_providers,
        unscoped_secrets=unscoped_secrets,
    )


def export_policy_document(
    auto_res: AutoPolicyResult,
    *,
    note: str = "Auto-generated by Sorka. Review allowed hosts/paths before production use.",
) -> dict[str, Any]:
    """Serialize an AutoPolicyResult into a clean JSON policy using `from_env` (NEVER writes raw secrets!)."""
    cfg = auto_res.loaded_config
    http_sinks_doc: dict[str, Any] = {}
    for hp, sink in sorted(cfg.policy.http_sinks.items()):
        entry: dict[str, Any] = {
            "clearance": sorted(sink.clearance),
            "source_integrity": sink.source_integrity.name,
            "consequential": sink.consequential,
        }
        if sink.allowed_schemes is not None:
            entry["allowed_schemes"] = sorted(sink.allowed_schemes)
        if sink.secret_allowed_slots:
            entry["secret_allowed_slots"] = sorted(sink.secret_allowed_slots)
        if hp in cfg.policy.pinned_http_destinations:
            entry["pinned_paths"] = list(cfg.policy.pinned_http_destinations[hp])
        http_sinks_doc[hp] = entry

    secrets_doc: dict[str, Any] = {}
    for spec in sorted(cfg.secrets, key=lambda s: s.env_name):
        scope_doc: dict[str, Any] = {
            "allow_http": bool(spec.scope.allow_http),
            "allow_mcp": bool(spec.scope.allow_mcp),
        }
        if spec.scope.allowed_hosts is not None:
            scope_doc["hosts"] = sorted(spec.scope.allowed_hosts)
        if spec.scope.allowed_ports is not None:
            scope_doc["ports"] = sorted(spec.scope.allowed_ports)
        if spec.scope.allowed_schemes is not None:
            scope_doc["schemes"] = sorted(spec.scope.allowed_schemes)
        if spec.scope.allowed_path_prefixes is not None:
            scope_doc["path_prefixes"] = list(spec.scope.allowed_path_prefixes)
        if spec.scope.allowed_slots is not None:
            scope_doc["slots"] = sorted(spec.scope.allowed_slots)

        secrets_doc[spec.env_name] = {
            "from_env": spec.env_name,
            "domain": spec.domain,
            "provider": auto_res.secret_providers.get(spec.env_name, "unknown"),
            "scope": scope_doc,
        }

    return {
        "_veilcap_meta": {
            "version": "0.8",
            "note": note,
            "secret_count": len(secrets_doc),
            "unscoped_fail_closed": list(auto_res.unscoped_secrets),
        },
        "profile": cfg.policy.profile.value,
        "pinned_manifests": dict(cfg.policy.pinned_manifests),
        "mcp_sinks": {},
        "http_sinks": http_sinks_doc,
        "secrets": secrets_doc,
    }
