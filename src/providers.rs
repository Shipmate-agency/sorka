//! Built-in 34-provider scope registry and strict `.env` / `.env.schema` auto-importer.
//!
//! Every recognized credential is sealed into a non-materializable `veil_sec_*` handle and bound
//! strictly to its canonical HTTPS API host(s) and authentication header slot(s).
//! Unknown secrets and database connection URLs are STILL sealed and fail closed
//! (`ScopePredicate::bottom()`) unless explicitly scoped via a validated `.env.schema` `# @veilcap`
//! directive or JSON policy.

use crate::canonical::{canonicalize_hostname, parse_canonical_url};
use crate::lattice::{
    is_canonical_scope_prefix, Integrity, LoadedConfig, Policy, ScopePredicate, SecretSpec,
    SecurityProfile, SinkSpec,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors raised on malformed, unsafe, or symlink-escaping `.env` / `.env.schema` inputs.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProviderConfigError {
    #[error("provider config error: {0}")]
    Invalid(String),
    #[error("path safety error: {0}")]
    PathEscape(String),
    #[error("I/O error: {0}")]
    Io(String),
}

/// Canonical API host, scheme, and slot binding for a real-world credential provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderSpec {
    pub provider_id: &'static str,
    pub display_name: &'static str,
    pub env_names: &'static [&'static str],
    pub value_prefixes: &'static [&'static str],
    pub hosts: &'static [&'static str],
    pub ports: &'static [u16],
    pub schemes: &'static [&'static str],
    pub path_prefixes: &'static [&'static str],
    pub slots: &'static [&'static str],
    pub allow_http: bool,
}

impl ProviderSpec {
    pub fn domain(&self) -> String {
        format!("secret:{}", self.provider_id)
    }
}

/// 34 real-world providers (HTTPS-only by default; DB connection URLs fail-closed on HTTP).
pub const PROVIDER_REGISTRY: &[ProviderSpec] = &[
    ProviderSpec {
        provider_id: "openai",
        display_name: "OpenAI",
        env_names: &["OPENAI_API_KEY", "OPENAI_KEY"],
        value_prefixes: &["sk-proj-", "sk-svcacct-", "sk-admin-"],
        hosts: &["api.openai.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "anthropic",
        display_name: "Anthropic",
        env_names: &["ANTHROPIC_API_KEY", "CLAUDE_API_KEY"],
        value_prefixes: &["sk-ant-"],
        hosts: &["api.anthropic.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:x-api-key", "header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "gemini",
        display_name: "Google Gemini",
        env_names: &[
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "GOOGLE_GENERATIVE_AI_API_KEY",
        ],
        value_prefixes: &["AIza"],
        hosts: &["generativelanguage.googleapis.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:x-goog-api-key", "header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "github",
        display_name: "GitHub",
        env_names: &[
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "GITHUB_PAT",
            "GITHUB_PERSONAL_ACCESS_TOKEN",
        ],
        value_prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
        hosts: &["api.github.com", "uploads.github.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "stripe",
        display_name: "Stripe",
        env_names: &[
            "STRIPE_SECRET_KEY",
            "STRIPE_API_KEY",
            "STRIPE_RESTRICTED_KEY",
        ],
        value_prefixes: &["sk_live_", "sk_test_", "rk_live_", "rk_test_"],
        hosts: &["api.stripe.com", "files.stripe.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "slack",
        display_name: "Slack",
        env_names: &[
            "SLACK_BOT_TOKEN",
            "SLACK_USER_TOKEN",
            "SLACK_API_TOKEN",
            "SLACK_TOKEN",
        ],
        value_prefixes: &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xapp-"],
        hosts: &["slack.com", "api.slack.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "supabase",
        display_name: "Supabase",
        env_names: &[
            "SUPABASE_SERVICE_ROLE_KEY",
            "SUPABASE_ACCESS_TOKEN",
            "SUPABASE_SECRET_KEY",
            "SUPABASE_API_KEY",
        ],
        value_prefixes: &["sbp_", "sb_secret_"],
        hosts: &["api.supabase.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization", "header:apikey"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "cloudflare",
        display_name: "Cloudflare",
        env_names: &["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_KEY"],
        value_prefixes: &["cfut_", "cfat_"],
        hosts: &["api.cloudflare.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization", "header:x-auth-key"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "linear",
        display_name: "Linear",
        env_names: &["LINEAR_API_KEY", "LINEAR_TOKEN"],
        value_prefixes: &["lin_api_"],
        hosts: &["api.linear.app"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "vercel",
        display_name: "Vercel",
        env_names: &["VERCEL_TOKEN", "VERCEL_API_TOKEN"],
        value_prefixes: &[],
        hosts: &["api.vercel.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "aws",
        display_name: "AWS",
        env_names: &[
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
        ],
        value_prefixes: &["AKIA", "ASIA"],
        hosts: &["sts.amazonaws.com", "s3.amazonaws.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization", "header:x-amz-security-token"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "npm",
        display_name: "npm Registry",
        env_names: &["NPM_TOKEN", "NODE_AUTH_TOKEN"],
        value_prefixes: &["npm_"],
        hosts: &["registry.npmjs.org"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "pypi",
        display_name: "PyPI",
        env_names: &["PYPI_API_TOKEN", "TWINE_PASSWORD"],
        value_prefixes: &["pypi-"],
        hosts: &["upload.pypi.org", "pypi.org"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "database",
        display_name: "Database Connection URL (HTTP-Denied)",
        env_names: &[
            "DATABASE_URL",
            "POSTGRES_URL",
            "POSTGRESQL_URL",
            "MYSQL_URL",
            "REDIS_URL",
            "MONGODB_URI",
            "DIRECT_URL",
        ],
        value_prefixes: &[
            "postgres://",
            "postgresql://",
            "mysql://",
            "mongodb+srv://",
            "redis://",
            "rediss://",
            "mongodb://",
        ],
        hosts: &[],
        ports: &[],
        schemes: &[],
        path_prefixes: &[],
        slots: &[],
        allow_http: false, // Fail-closed on HTTP! DB credentials must NEVER leave over HTTP.
    },
    ProviderSpec {
        provider_id: "twilio",
        display_name: "Twilio",
        env_names: &["TWILIO_AUTH_TOKEN", "TWILIO_API_SECRET", "TWILIO_API_KEY"],
        value_prefixes: &[],
        hosts: &["api.twilio.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "resend",
        display_name: "Resend",
        env_names: &["RESEND_API_KEY"],
        value_prefixes: &["re_"],
        hosts: &["api.resend.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "sendgrid",
        display_name: "SendGrid",
        env_names: &["SENDGRID_API_KEY"],
        value_prefixes: &["SG."],
        hosts: &["api.sendgrid.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "gitlab",
        display_name: "GitLab",
        env_names: &["GITLAB_TOKEN", "GL_TOKEN", "GITLAB_PRIVATE_TOKEN"],
        value_prefixes: &["glpat-", "gloas-", "gldt-"],
        hosts: &["gitlab.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:private-token", "header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "huggingface",
        display_name: "Hugging Face",
        env_names: &[
            "HF_TOKEN",
            "HUGGING_FACE_HUB_TOKEN",
            "HUGGINGFACE_API_KEY",
        ],
        value_prefixes: &["hf_"],
        hosts: &["huggingface.co", "api-inference.huggingface.co"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "groq",
        display_name: "Groq",
        env_names: &["GROQ_API_KEY"],
        value_prefixes: &["gsk_"],
        hosts: &["api.groq.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "xai",
        display_name: "xAI",
        env_names: &["XAI_API_KEY"],
        value_prefixes: &["xai-"],
        hosts: &["api.x.ai"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "openrouter",
        display_name: "OpenRouter",
        env_names: &["OPENROUTER_API_KEY"],
        value_prefixes: &["sk-or-v1-"],
        hosts: &["openrouter.ai"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "replicate",
        display_name: "Replicate",
        env_names: &["REPLICATE_API_TOKEN"],
        value_prefixes: &["r8_"],
        hosts: &["api.replicate.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "pinecone",
        display_name: "Pinecone",
        env_names: &["PINECONE_API_KEY"],
        value_prefixes: &["pcsk_"],
        hosts: &["api.pinecone.io"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:api-key"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "posthog",
        display_name: "PostHog",
        env_names: &["POSTHOG_API_KEY", "POSTHOG_PERSONAL_API_KEY"],
        value_prefixes: &["phx_", "phc_"],
        hosts: &["app.posthog.com", "us.posthog.com", "eu.posthog.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "sentry",
        display_name: "Sentry",
        env_names: &["SENTRY_AUTH_TOKEN"],
        value_prefixes: &["sntrys_", "sntryu_"],
        hosts: &["sentry.io"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "datadog",
        display_name: "Datadog",
        env_names: &[
            "DD_API_KEY",
            "DATADOG_API_KEY",
            "DD_APP_KEY",
            "DATADOG_APP_KEY",
        ],
        value_prefixes: &[],
        hosts: &["api.datadoghq.com", "api.datadoghq.eu"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:dd-api-key", "header:dd-application-key"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "digitalocean",
        display_name: "DigitalOcean",
        env_names: &["DIGITALOCEAN_ACCESS_TOKEN", "DO_API_TOKEN"],
        value_prefixes: &["dop_v1_", "doo_v1_"],
        hosts: &["api.digitalocean.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "flyio",
        display_name: "Fly.io",
        env_names: &["FLY_API_TOKEN"],
        value_prefixes: &["fo1_", "fm2_"],
        hosts: &["api.machines.dev", "api.fly.io"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "discord",
        display_name: "Discord",
        env_names: &["DISCORD_BOT_TOKEN", "DISCORD_TOKEN"],
        value_prefixes: &[],
        hosts: &["discord.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "notion",
        display_name: "Notion",
        env_names: &["NOTION_API_KEY", "NOTION_TOKEN"],
        value_prefixes: &["ntn_", "secret_"],
        hosts: &["api.notion.com"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "firecrawl",
        display_name: "Firecrawl",
        env_names: &["FIRECRAWL_API_KEY"],
        value_prefixes: &["fc-"],
        hosts: &["api.firecrawl.dev"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "perplexity",
        display_name: "Perplexity",
        env_names: &["PERPLEXITY_API_KEY", "PPLX_API_KEY"],
        value_prefixes: &["pplx-"],
        hosts: &["api.perplexity.ai"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
    ProviderSpec {
        provider_id: "mistral",
        display_name: "Mistral AI",
        env_names: &["MISTRAL_API_KEY"],
        value_prefixes: &[],
        hosts: &["api.mistral.ai"],
        ports: &[443],
        schemes: &["https"],
        path_prefixes: &["/"],
        slots: &["header:authorization"],
        allow_http: true,
    },
];

const SECRET_NAME_EXACT: &[&str] = &[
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
];

const SECRET_NAME_SUFFIXES: &[&str] = &[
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
];

const PUBLIC_VAR_PREFIXES: &[&str] = &[
    "PUBLIC_",
    "NEXT_PUBLIC_",
    "VITE_",
    "REACT_APP_",
    "NUXT_PUBLIC_",
];

const IGNORED_SYSTEM_VARS: &[&str] = &[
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
];

/// Look up a provider by its canonical lowercase `provider_id`.
pub fn get_provider(provider_id: &str) -> Option<&'static ProviderSpec> {
    let low = provider_id.to_ascii_lowercase();
    PROVIDER_REGISTRY.iter().find(|p| p.provider_id == low)
}

/// Match an environment variable name and/or value prefix to a canonical [`ProviderSpec`].
pub fn match_provider(env_name: &str, value: &str) -> Option<&'static ProviderSpec> {
    let up = env_name.to_ascii_uppercase();
    for spec in PROVIDER_REGISTRY {
        if spec.env_names.iter().any(|&n| n == up) {
            return Some(spec);
        }
    }
    if !value.is_empty() {
        for spec in PROVIDER_REGISTRY {
            if spec.value_prefixes.iter().any(|&p| value.starts_with(p)) {
                return Some(spec);
            }
        }
    }
    None
}

/// Determine whether an environment variable looks like a secret.
pub fn looks_like_secret(env_name: &str, value: &str) -> bool {
    let up = env_name.to_ascii_uppercase();
    if IGNORED_SYSTEM_VARS.iter().any(|&v| v == up) {
        return false;
    }
    if match_provider(env_name, value).is_some() {
        return true;
    }
    if PUBLIC_VAR_PREFIXES.iter().any(|&p| up.starts_with(p)) {
        return false;
    }
    if SECRET_NAME_EXACT.iter().any(|&n| n == up) {
        return true;
    }
    SECRET_NAME_SUFFIXES.iter().any(|&s| up.ends_with(s))
}

/// Non-reversible short SHA-256 fingerprint (12 hex chars) for display/audit (NEVER leaks plaintext!).
pub fn secret_fingerprint(raw_value: &str) -> String {
    let digest = Sha256::digest(raw_value.as_bytes());
    hex::encode(&digest[..6])
}

/// Validated `# @veilcap ...` scope directive from `.env.schema` (or `.env`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaAnnotation {
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
    pub schemes: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub slots: Vec<String>,
    pub domain: Option<String>,
    pub seal: bool,
}

impl Default for SchemaAnnotation {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            ports: Vec::new(),
            schemes: Vec::new(),
            path_prefixes: Vec::new(),
            slots: Vec::new(),
            domain: None,
            seal: true,
        }
    }
}

impl SchemaAnnotation {
    pub fn has_scope(&self) -> bool {
        !self.hosts.is_empty() || !self.slots.is_empty() || !self.path_prefixes.is_empty()
    }
}

fn is_valid_env_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_valid_slot(slot: &str) -> bool {
    let Some((prefix, rest)) = slot.split_once(':') else {
        return false;
    };
    if !matches!(prefix, "header" | "query" | "body" | "mcp") {
        return false;
    }
    !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_domain(dom: &str) -> bool {
    let bytes = dom.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'.' | b'_' | b'-')
        })
}

fn strip_veilcap_directive_prefix(comment_line: &str) -> Option<&str> {
    let trimmed = comment_line.trim();
    let after_hash = trimmed.strip_prefix('#')?.trim_start();
    let after_tag = after_hash.strip_prefix("@veilcap")?;
    if after_tag.is_empty() || after_tag.as_bytes()[0].is_ascii_whitespace() {
        Some(after_tag.trim())
    } else {
        None
    }
}

/// Parse and strictly validate a `# @veilcap host=... slot=...` directive line.
pub fn parse_veilcap_directive(comment_line: &str) -> Result<SchemaAnnotation, ProviderConfigError> {
    let body = strip_veilcap_directive_prefix(comment_line).ok_or_else(|| {
        ProviderConfigError::Invalid(format!("not a @veilcap directive: {comment_line:?}"))
    })?;
    if body.is_empty() {
        return Err(ProviderConfigError::Invalid(
            "empty @veilcap directive".to_string(),
        ));
    }

    let mut ann = SchemaAnnotation::default();
    let mut token_count = 0usize;

    for tok in body.split_whitespace() {
        let Some((raw_k, raw_v)) = tok.split_once('=') else {
            return Err(ProviderConfigError::Invalid(format!(
                "malformed @veilcap token {tok:?} (expected key=value)"
            )));
        };
        let k = raw_k.trim().to_ascii_lowercase();
        let v = raw_v.trim();
        if v.is_empty() {
            return Err(ProviderConfigError::Invalid(format!(
                "empty value for @veilcap key {k:?}"
            )));
        }
        token_count += 1;

        match k.as_str() {
            "host" | "hosts" => {
                for raw_h in v.split(',') {
                    let raw_h = raw_h.trim();
                    if raw_h.is_empty() || raw_h.contains('*') {
                        return Err(ProviderConfigError::Invalid(format!(
                            "invalid/wildcard @veilcap host: {raw_h:?}"
                        )));
                    }
                    if raw_h.contains(':') && !raw_h.starts_with('[') {
                        let (h_part, p_part) = raw_h.rsplit_once(':').unwrap();
                        let p_num: u16 = p_part.parse().map_err(|_| {
                            ProviderConfigError::Invalid(format!(
                                "invalid port in @veilcap host {raw_h:?}"
                            ))
                        })?;
                        if p_num == 0 {
                            return Err(ProviderConfigError::Invalid(format!(
                                "port out of range in @veilcap host {raw_h:?}"
                            )));
                        }
                        let canon_h = canonicalize_hostname(h_part).map_err(|e| {
                            ProviderConfigError::Invalid(format!(
                                "invalid @veilcap host {raw_h:?}: {e}"
                            ))
                        })?;
                        if !ann.hosts.contains(&canon_h) {
                            ann.hosts.push(canon_h);
                        }
                        if !ann.ports.contains(&p_num) {
                            ann.ports.push(p_num);
                        }
                    } else {
                        let canon_h = canonicalize_hostname(raw_h).map_err(|e| {
                            ProviderConfigError::Invalid(format!(
                                "invalid @veilcap host {raw_h:?}: {e}"
                            ))
                        })?;
                        if !ann.hosts.contains(&canon_h) {
                            ann.hosts.push(canon_h);
                        }
                    }
                }
            }
            "port" | "ports" => {
                for raw_p in v.split(',') {
                    let p_num: u16 = raw_p.trim().parse().map_err(|_| {
                        ProviderConfigError::Invalid(format!("invalid @veilcap port: {raw_p:?}"))
                    })?;
                    if p_num == 0 {
                        return Err(ProviderConfigError::Invalid(
                            "@veilcap port out of range: 0".to_string(),
                        ));
                    }
                    if !ann.ports.contains(&p_num) {
                        ann.ports.push(p_num);
                    }
                }
            }
            "scheme" | "schemes" => {
                for raw_s in v.split(',') {
                    let sc = raw_s.trim().to_ascii_lowercase();
                    if sc != "https" && sc != "http" {
                        return Err(ProviderConfigError::Invalid(format!(
                            "invalid @veilcap scheme: {sc:?}"
                        )));
                    }
                    if !ann.schemes.contains(&sc) {
                        ann.schemes.push(sc);
                    }
                }
            }
            "path" | "paths" => {
                for raw_path in v.split(',') {
                    let rp = raw_path.trim();
                    if !is_canonical_scope_prefix(rp) {
                        return Err(ProviderConfigError::Invalid(format!(
                            "non-canonical @veilcap path prefix: {rp:?}"
                        )));
                    }
                    if !ann.path_prefixes.iter().any(|p| p == rp) {
                        ann.path_prefixes.push(rp.to_string());
                    }
                }
            }
            "slot" | "slots" => {
                for raw_slot in v.split(',') {
                    let rs = raw_slot.trim();
                    if !is_valid_slot(rs) {
                        return Err(ProviderConfigError::Invalid(format!(
                            "invalid @veilcap slot: {rs:?}"
                        )));
                    }
                    let sl_low = rs.to_ascii_lowercase();
                    if !ann.slots.contains(&sl_low) {
                        ann.slots.push(sl_low);
                    }
                }
            }
            "domain" => {
                let dom = v.to_ascii_lowercase();
                if !is_valid_domain(&dom) {
                    return Err(ProviderConfigError::Invalid(format!(
                        "invalid @veilcap domain: {dom:?}"
                    )));
                }
                ann.domain = Some(if dom.starts_with("secret:") {
                    dom
                } else {
                    format!("secret:{dom}")
                });
            }
            "public" => match v.to_ascii_lowercase().as_str() {
                "true" => ann.seal = false,
                "false" => ann.seal = true,
                _ => {
                    return Err(ProviderConfigError::Invalid(format!(
                        "invalid @veilcap public flag: {v:?}"
                    )));
                }
            },
            other => {
                return Err(ProviderConfigError::Invalid(format!(
                    "unknown @veilcap directive key: {other:?}"
                )));
            }
        }
    }

    if token_count == 0 {
        return Err(ProviderConfigError::Invalid(
            "empty @veilcap directive".to_string(),
        ));
    }

    Ok(ann)
}

fn merge_annotations(items: &[SchemaAnnotation]) -> SchemaAnnotation {
    let mut merged = SchemaAnnotation::default();
    for ann in items {
        for h in &ann.hosts {
            if !merged.hosts.contains(h) {
                merged.hosts.push(h.clone());
            }
        }
        for &p in &ann.ports {
            if !merged.ports.contains(&p) {
                merged.ports.push(p);
            }
        }
        for s in &ann.schemes {
            if !merged.schemes.contains(s) {
                merged.schemes.push(s.clone());
            }
        }
        for p in &ann.path_prefixes {
            if !merged.path_prefixes.contains(p) {
                merged.path_prefixes.push(p.clone());
            }
        }
        for sl in &ann.slots {
            if !merged.slots.contains(sl) {
                merged.slots.push(sl.clone());
            }
        }
        if let Some(ref d) = ann.domain {
            merged.domain = Some(d.clone());
        }
        if !ann.seal {
            merged.seal = false;
        }
    }
    merged
}

fn unquote_env_value(raw_val: &str) -> String {
    let val = raw_val.trim();
    if val.is_empty() {
        return String::new();
    }
    let bytes = val.as_bytes();
    if bytes.len() >= 2 && bytes[0] == bytes[bytes.len() - 1] && matches!(bytes[0], b'\'' | b'"') {
        let quote = bytes[0];
        let inner = &val[1..val.len() - 1];
        if quote == b'"' {
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next() {
                        Some('n') => out.push('\n'),
                        Some('r') => out.push('\r'),
                        Some('t') => out.push('\t'),
                        Some('"') => out.push('"'),
                        Some('\\') => out.push('\\'),
                        Some(other) => {
                            out.push('\\');
                            out.push(other);
                        }
                        None => out.push('\\'),
                    }
                } else {
                    out.push(c);
                }
            }
            return out;
        }
        return inner.to_string();
    }
    // Unquoted value: strip trailing `# comment` only when preceded by whitespace
    let mut prev_ws = false;
    for (idx, ch) in val.char_indices() {
        if ch == '#' && prev_ws {
            return val[..idx].trim_end().to_string();
        }
        prev_ws = ch.is_whitespace();
    }
    val.to_string()
}

/// Parsed `.env` / `.env.schema` key-values paired with their `# @veilcap` annotations.
pub type ParsedEnv = (BTreeMap<String, String>, BTreeMap<String, SchemaAnnotation>);

/// Parse `.env` or `.env.schema` text.
///
/// `# @veilcap ...` annotations ONLY attach to the immediately following `KEY=...` assignment
/// (never inline inside values, never bleeding across blank lines).
pub fn parse_env_text(
    text: &str,
    allow_annotations: bool,
) -> Result<ParsedEnv, ProviderConfigError> {
    let mut env_vars = BTreeMap::new();
    let mut annotations = BTreeMap::new();
    let mut pending: Vec<SchemaAnnotation> = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let lineno = idx + 1;
        let stripped = raw_line.trim();
        if stripped.is_empty() {
            pending.clear();
            continue;
        }
        if stripped.starts_with('#') {
            if allow_annotations && strip_veilcap_directive_prefix(stripped).is_some() {
                let ann = parse_veilcap_directive(stripped).map_err(|e| {
                    ProviderConfigError::Invalid(format!("line {lineno}: {e}"))
                })?;
                pending.push(ann);
            }
            continue;
        }

        let line = stripped
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(stripped);
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            pending.clear();
            continue;
        };
        let key = raw_key.trim();
        if !is_valid_env_key(key) {
            pending.clear();
            continue;
        }
        env_vars.insert(key.to_string(), unquote_env_value(raw_val));
        if !pending.is_empty() {
            annotations.insert(key.to_string(), merge_annotations(&pending));
            pending.clear();
        }
    }

    Ok((env_vars, annotations))
}

/// Resolve `path` and fail closed if a symlink escapes `allowed_root` or target is not a regular file.
fn safe_resolve_within(
    path: &Path,
    allowed_root: Option<&Path>,
) -> Result<PathBuf, ProviderConfigError> {
    let resolved = fs::canonicalize(path)
        .map_err(|e| ProviderConfigError::Io(format!("cannot resolve {}: {e}", path.display())))?;
    if let Some(root) = allowed_root {
        let root_res = fs::canonicalize(root).map_err(|e| {
            ProviderConfigError::Io(format!("cannot resolve root {}: {e}", root.display()))
        })?;
        if !resolved.starts_with(&root_res) {
            return Err(ProviderConfigError::PathEscape(format!(
                "refusing to read path {} resolving outside workspace root {}",
                path.display(),
                root.display()
            )));
        }
    }
    if !resolved.is_file() {
        return Err(ProviderConfigError::Invalid(format!(
            "expected regular file: {}",
            path.display()
        )));
    }
    Ok(resolved)
}

/// Load `.env` values and `.env.schema` annotations with strict precedence & symlink safety.
///
/// Precedence rule: If `.env.schema` is provided/present, its annotations are authoritative and
/// `.env` CANNOT inject `@veilcap` annotations (blocking untrusted `.env` comment host-hijacking).
pub fn load_env_and_schema(
    env_file: Option<&Path>,
    schema_file: Option<&Path>,
    allowed_root: Option<&Path>,
) -> Result<ParsedEnv, ProviderConfigError> {
    let mut schema_vars = BTreeMap::new();
    let mut schema_anns = BTreeMap::new();
    let mut has_schema = false;

    if let Some(sp) = schema_file {
        if sp.exists() || sp.is_symlink() {
            let safe_sp = safe_resolve_within(sp, allowed_root)?;
            let text = fs::read_to_string(&safe_sp)
                .map_err(|e| ProviderConfigError::Io(e.to_string()))?;
            let (sv, sa) = parse_env_text(&text, true)?;
            schema_vars = sv;
            schema_anns = sa;
            has_schema = true;
        }
    }

    let mut env_vars = BTreeMap::new();
    let mut env_anns = BTreeMap::new();
    if let Some(ep) = env_file {
        if ep.exists() || ep.is_symlink() {
            let safe_ep = safe_resolve_within(ep, allowed_root)?;
            let text = fs::read_to_string(&safe_ep)
                .map_err(|e| ProviderConfigError::Io(e.to_string()))?;
            let (ev, ea) = parse_env_text(&text, !has_schema)?;
            env_vars = ev;
            env_anns = ea;
        }
    }

    let mut merged_vars: BTreeMap<String, String> = schema_vars
        .into_iter()
        .filter(|(_, v)| !v.is_empty())
        .collect();
    merged_vars.extend(env_vars);
    let merged_anns = if has_schema { schema_anns } else { env_anns };
    Ok((merged_vars, merged_anns))
}

fn infer_supabase_project_host(env_vars: &BTreeMap<String, String>) -> Option<String> {
    let raw_url = env_vars.get("SUPABASE_URL")?.trim();
    if raw_url.is_empty() {
        return None;
    }
    let cu = parse_canonical_url(raw_url).ok()?;
    if cu.scheme != "https" || cu.port != 443 {
        return None;
    }
    if cu.host.ends_with(".supabase.co") || cu.host.ends_with(".supabase.in") {
        Some(cu.host)
    } else {
        None
    }
}

/// Result of auto-scoping environment variables & `.env.schema` into a VeilCap [`LoadedConfig`].
#[derive(Debug, Clone)]
pub struct AutoPolicyResult {
    pub loaded_config: LoadedConfig,
    pub plain_env: BTreeMap<String, String>,
    pub secret_providers: BTreeMap<String, String>,
    pub unscoped_secrets: Vec<String>,
}

/// Construct a fail-closed VeilCap [`LoadedConfig`] from env vars + provider registry + `.env.schema`.
pub fn build_auto_policy(
    env_vars: &BTreeMap<String, String>,
    annotations: Option<&BTreeMap<String, SchemaAnnotation>>,
    profile: SecurityProfile,
    base_config: Option<&LoadedConfig>,
) -> AutoPolicyResult {
    let empty_anns = BTreeMap::new();
    let anns = annotations.unwrap_or(&empty_anns);

    let mut http_sinks = base_config
        .map(|c| c.policy.http_sinks.clone())
        .unwrap_or_default();
    let mcp_sinks = base_config
        .map(|c| c.policy.mcp_sinks.clone())
        .unwrap_or_default();
    let mut pinned_http = base_config
        .map(|c| c.policy.pinned_http_destinations.clone())
        .unwrap_or_default();
    let pinned_manifests = base_config
        .map(|c| c.policy.pinned_manifests.clone())
        .unwrap_or_default();
    let mut secrets = base_config.map(|c| c.secrets.clone()).unwrap_or_default();
    let existing_secret_names: BTreeSet<String> =
        secrets.iter().map(|s| s.env_name.clone()).collect();

    let mut plain_env = BTreeMap::new();
    let mut secret_providers = BTreeMap::new();
    let mut unscoped_secrets = Vec::new();

    let supabase_proj_host = infer_supabase_project_host(env_vars);

    let mut register_http_sink = |host: &str,
                                  port: u16,
                                  domain: &str,
                                  schemes: &BTreeSet<String>,
                                  slots: &BTreeSet<String>,
                                  path_prefixes: &[String]| {
        let hp = format!("{}:{}", host.to_ascii_lowercase(), port);
        if let Some(prev) = http_sinks.get_mut(&hp) {
            prev.clearance.insert(domain.to_string());
            match prev.allowed_schemes {
                Some(ref mut prev_sc) => prev_sc.extend(schemes.iter().cloned()),
                None => prev.allowed_schemes = Some(schemes.clone()),
            }
            prev.secret_allowed_slots.extend(slots.iter().cloned());
        } else {
            let mut sink = SinkSpec::new(hp.clone());
            sink.clearance.insert(domain.to_string());
            sink.source_integrity = Integrity::Trusted;
            sink.consequential = true;
            sink.allowed_schemes = Some(schemes.clone());
            sink.secret_allowed_slots = slots.clone();
            http_sinks.insert(hp.clone(), sink);
        }

        let entry = pinned_http.entry(hp).or_default();
        for p in path_prefixes {
            if !entry.contains(p) {
                entry.push(p.clone());
            }
        }
    };

    for (env_name, raw_val) in env_vars {
        if existing_secret_names.contains(env_name) {
            continue;
        }
        if raw_val.is_empty() {
            plain_env.insert(env_name.clone(), raw_val.clone());
            continue;
        }

        let ann = anns.get(env_name);
        let provider = match_provider(env_name, raw_val);

        // Explicit `@veilcap public=true` opts out ONLY if it does NOT match a known provider credential!
        if let Some(a) = ann {
            if !a.seal && provider.is_none() {
                plain_env.insert(env_name.clone(), raw_val.clone());
                continue;
            }
        }

        let is_secret = ann.map(|a| a.seal).unwrap_or(false)
            || provider.is_some()
            || looks_like_secret(env_name, raw_val);
        if !is_secret {
            plain_env.insert(env_name.clone(), raw_val.clone());
            continue;
        }

        let (domain, scope) = if let Some(a) = ann.filter(|a| a.has_scope()) {
            let domain = a
                .domain
                .clone()
                .or_else(|| provider.map(|p| p.domain()))
                .unwrap_or_else(|| format!("secret:{}", env_name.to_ascii_lowercase()));
            let hosts: Vec<String> = if !a.hosts.is_empty() {
                a.hosts.clone()
            } else if let Some(p) = provider {
                p.hosts.iter().map(|s| s.to_string()).collect()
            } else {
                Vec::new()
            };
            let schemes: Vec<String> = if !a.schemes.is_empty() {
                a.schemes.clone()
            } else if let Some(p) = provider {
                p.schemes.iter().map(|s| s.to_string()).collect()
            } else {
                vec!["https".to_string()]
            };
            let ports: Vec<u16> = if !a.ports.is_empty() {
                a.ports.clone()
            } else if provider.is_some() && !provider.unwrap().ports.is_empty() && a.hosts.is_empty()
            {
                provider.unwrap().ports.to_vec()
            } else {
                let mut default_ports = Vec::new();
                for sc in &schemes {
                    let p = if sc == "https" { 443 } else { 80 };
                    if !default_ports.contains(&p) {
                        default_ports.push(p);
                    }
                }
                default_ports
            };
            let paths: Vec<String> = if !a.path_prefixes.is_empty() {
                a.path_prefixes.clone()
            } else if let Some(p) = provider {
                p.path_prefixes.iter().map(|s| s.to_string()).collect()
            } else {
                vec!["/".to_string()]
            };
            let slots: Vec<String> = if !a.slots.is_empty() {
                a.slots.clone()
            } else if let Some(p) = provider {
                p.slots.iter().map(|s| s.to_string()).collect()
            } else {
                vec!["header:authorization".to_string()]
            };

            let scope = if !hosts.is_empty() {
                let host_set: BTreeSet<String> = hosts.iter().cloned().collect();
                let port_set: BTreeSet<u16> = ports.iter().copied().collect();
                let scheme_set: BTreeSet<String> = schemes.iter().cloned().collect();
                let slot_set: BTreeSet<String> = slots.iter().cloned().collect();
                for h in &hosts {
                    for &p in &ports {
                        register_http_sink(h, p, &domain, &scheme_set, &slot_set, &paths);
                    }
                }
                let mut sb = ScopePredicate::builder();
                sb.allowed_hosts = Some(host_set);
                sb.allowed_ports = Some(port_set);
                sb.allowed_schemes = Some(scheme_set);
                sb.allowed_path_prefixes = Some(paths);
                sb.allowed_slots = Some(slot_set);
                sb.allow_http = Some(true);
                sb.allow_mcp = Some(false);
                sb.build()
            } else {
                unscoped_secrets.push(env_name.clone());
                ScopePredicate::bottom()
            };
            secret_providers.insert(
                env_name.clone(),
                format!(
                    "schema:{}",
                    provider.map(|p| p.provider_id).unwrap_or("custom")
                ),
            );
            (domain, scope)
        } else if let Some(prov) = provider {
            let domain = prov.domain();
            let mut hosts: Vec<String> = prov.hosts.iter().map(|s| s.to_string()).collect();
            if prov.provider_id == "supabase" {
                if let Some(ref supa_host) = supabase_proj_host {
                    if !hosts.contains(supa_host) {
                        hosts.push(supa_host.clone());
                    }
                }
            }
            let scope = if !prov.allow_http || hosts.is_empty() {
                unscoped_secrets.push(env_name.clone());
                ScopePredicate::bottom()
            } else {
                let host_set: BTreeSet<String> = hosts.iter().cloned().collect();
                let port_set: BTreeSet<u16> = prov.ports.iter().copied().collect();
                let scheme_set: BTreeSet<String> =
                    prov.schemes.iter().map(|s| s.to_string()).collect();
                let slot_set: BTreeSet<String> = prov.slots.iter().map(|s| s.to_string()).collect();
                let paths: Vec<String> = prov.path_prefixes.iter().map(|s| s.to_string()).collect();
                for h in &hosts {
                    for &p in prov.ports {
                        register_http_sink(h, p, &domain, &scheme_set, &slot_set, &paths);
                    }
                }
                let mut sb = ScopePredicate::builder();
                sb.allowed_hosts = Some(host_set);
                sb.allowed_ports = Some(port_set);
                sb.allowed_schemes = Some(scheme_set);
                sb.allowed_path_prefixes = Some(paths);
                sb.allowed_slots = Some(slot_set);
                sb.allow_http = Some(true);
                sb.allow_mcp = Some(false);
                sb.build()
            };
            secret_providers.insert(env_name.clone(), prov.provider_id.to_string());
            (domain, scope)
        } else {
            let domain = format!("secret:unknown:{}", env_name.to_ascii_lowercase());
            secret_providers.insert(env_name.clone(), "unknown:fail-closed".to_string());
            unscoped_secrets.push(env_name.clone());
            (domain, ScopePredicate::bottom())
        };

        secrets.push(SecretSpec {
            env_name: env_name.clone(),
            raw_value: Zeroizing::new(raw_val.clone()),
            domain,
            scope,
        });
    }

    let mut policy = Policy::new(profile);
    policy.mcp_sinks = mcp_sinks;
    policy.http_sinks = http_sinks;
    policy.pinned_http_destinations = pinned_http;
    policy.pinned_manifests = pinned_manifests;

    AutoPolicyResult {
        loaded_config: LoadedConfig { policy, secrets },
        plain_env,
        secret_providers,
        unscoped_secrets,
    }
}

/// Serialize an [`AutoPolicyResult`] into a clean JSON policy document using `from_env`
/// (NEVER writes raw secret values!).
pub fn export_policy_document(auto_res: &AutoPolicyResult, note: Option<&str>) -> Value {
    let note_str = note
        .unwrap_or("Auto-generated by Sorka. Review allowed hosts/paths before production use.");
    let cfg = &auto_res.loaded_config;

    let mut http_sinks_doc = Map::new();
    for (hp, sink) in &cfg.policy.http_sinks {
        let mut entry = Map::new();
        entry.insert(
            "clearance".to_string(),
            json!(sink.clearance.iter().cloned().collect::<Vec<_>>()),
        );
        entry.insert(
            "source_integrity".to_string(),
            json!(sink.source_integrity.as_str()),
        );
        entry.insert("consequential".to_string(), json!(sink.consequential));
        if let Some(ref sc) = sink.allowed_schemes {
            entry.insert(
                "allowed_schemes".to_string(),
                json!(sc.iter().cloned().collect::<Vec<_>>()),
            );
        }
        if !sink.secret_allowed_slots.is_empty() {
            entry.insert(
                "secret_allowed_slots".to_string(),
                json!(sink
                    .secret_allowed_slots
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()),
            );
        }
        if let Some(pinned) = cfg.policy.pinned_http_destinations.get(hp) {
            entry.insert("pinned_paths".to_string(), json!(pinned));
        }
        http_sinks_doc.insert(hp.clone(), Value::Object(entry));
    }

    let mut secrets_doc = Map::new();
    let mut sorted_secrets: Vec<&SecretSpec> = cfg.secrets.iter().collect();
    sorted_secrets.sort_by(|a, b| a.env_name.cmp(&b.env_name));

    for spec in sorted_secrets {
        let mut scope_doc = Map::new();
        scope_doc.insert("allow_http".to_string(), json!(spec.scope.allow_http));
        scope_doc.insert("allow_mcp".to_string(), json!(spec.scope.allow_mcp));
        if let Some(ref h) = spec.scope.allowed_hosts {
            scope_doc.insert(
                "hosts".to_string(),
                json!(h.iter().cloned().collect::<Vec<_>>()),
            );
        }
        if let Some(ref p) = spec.scope.allowed_ports {
            scope_doc.insert(
                "ports".to_string(),
                json!(p.iter().copied().collect::<Vec<_>>()),
            );
        }
        if let Some(ref sc) = spec.scope.allowed_schemes {
            scope_doc.insert(
                "schemes".to_string(),
                json!(sc.iter().cloned().collect::<Vec<_>>()),
            );
        }
        if let Some(ref pp) = spec.scope.allowed_path_prefixes {
            scope_doc.insert("path_prefixes".to_string(), json!(pp));
        }
        if let Some(ref sl) = spec.scope.allowed_slots {
            scope_doc.insert(
                "slots".to_string(),
                json!(sl.iter().cloned().collect::<Vec<_>>()),
            );
        }
        let prov = auto_res
            .secret_providers
            .get(&spec.env_name)
            .map(String::as_str)
            .unwrap_or("unknown");

        secrets_doc.insert(
            spec.env_name.clone(),
            json!({
                "from_env": spec.env_name,
                "domain": spec.domain,
                "provider": prov,
                "scope": Value::Object(scope_doc),
            }),
        );
    }

    json!({
        "_veilcap_meta": {
            "version": "0.1.0-rs",
            "note": note_str,
            "secret_count": secrets_doc.len(),
            "unscoped_fail_closed": auto_res.unscoped_secrets,
        },
        "profile": cfg.policy.profile.as_str(),
        "pinned_manifests": cfg.policy.pinned_manifests,
        "mcp_sinks": {},
        "http_sinks": Value::Object(http_sinks_doc),
        "secrets": Value::Object(secrets_doc),
    })
}
