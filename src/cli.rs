//! 1-Command Drop-In CLI for `sorka` (`wrap`, `run`, `mcp-proxy`, `verify-receipt`, `scrub`).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::audit::verify_receipt_files_with_options;
use crate::broker::VeilCapBroker;
use crate::config::load_config_file;
use crate::lattice::{LoadedConfig, SecurityProfile};
use crate::mcp::VeilCapStdioMcpProxy;
use crate::providers::{build_auto_policy, load_env_and_schema};
use crate::proxy::VeilCapHttpProxy;
use crate::sandbox::SandboxWrapper;

static CHILD_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

const MINIMAL_OS_ENV_ALLOWLIST: &[&str] = &[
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
];

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> io::Result<Self> {
        let uniq = CHILD_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut rb = [0u8; 8];
        getrandom::getrandom(&mut rb).map_err(|e| io::Error::other(e.to_string()))?;
        let dir = env::temp_dir().join(format!(
            "{prefix}{}_{}_{}",
            std::process::id(),
            uniq,
            hex::encode(rb)
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Construct a zero-leak child process environment.
///
/// - When `include_ambient_env == false`, starts strictly from `MINIMAL_OS_ENV_ALLOWLIST` + `plain_env`.
/// - Replaces every sealed secret variable with its opaque `veil_sec_*` handle.
/// - Scrubs ALL remaining inherited variables for exact OR substring (`len >= 4`) occurrences
///   of any sealed secret value (blocking alias variables like `GH_TOKEN` or composite
///   `AUTH_HDR="Bearer <raw>"`), substituting the opaque handle.
pub fn build_sanitized_child_env(
    base_env: &BTreeMap<String, String>,
    sealed_secrets: &BTreeMap<String, (String, String)>, // env_name -> (handle, raw_value)
    plain_env: Option<&BTreeMap<String, String>>,
    include_ambient_env: bool,
) -> BTreeMap<String, String> {
    let mut child_env: BTreeMap<String, String> = if include_ambient_env {
        base_env.clone()
    } else {
        base_env
            .iter()
            .filter(|(k, _)| MINIMAL_OS_ENV_ALLOWLIST.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };

    if let Some(plain) = plain_env {
        for (k, v) in plain {
            child_env.insert(k.clone(), v.clone());
        }
    }

    let mut raw_pairs: Vec<(&str, &str)> = Vec::new();
    for (env_name, (handle, raw_value)) in sealed_secrets {
        child_env.insert(env_name.clone(), handle.clone());
        if !raw_value.is_empty() {
            raw_pairs.push((raw_value.as_str(), handle.as_str()));
        }
    }
    raw_pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    if !raw_pairs.is_empty() {
        let keys: Vec<String> = child_env.keys().cloned().collect();
        for ek in keys {
            if sealed_secrets.contains_key(&ek) {
                continue;
            }
            if let Some(ev) = child_env.get(&ek).cloned() {
                let mut new_ev = ev.clone();
                for &(raw_val, handle) in &raw_pairs {
                    if new_ev == raw_val {
                        new_ev = handle.to_string();
                        break;
                    }
                    if raw_val.len() >= 4 && new_ev.contains(raw_val) {
                        new_ev = new_ev.replace(raw_val, handle);
                    }
                }
                if new_ev != ev {
                    child_env.insert(ek, new_ev);
                }
            }
        }
    }

    child_env
}

pub fn print_usage() {
    eprintln!(
        "Sorka by Shipmate v{} — capability mediation for HTTP and MCP\n\n\
         Usage:\n  \
           sorka wrap [--profile secrets-only|strict] [--env-file .env] [--schema-file .env.schema]\n               \
                        [--policy policy.json] [--no-ambient-env] [--port 0] [--upstream-ca ca.pem]\n               \
                        [--no-https-mitm] [--sandbox] [--sandbox-write-dir dir] [--audit]\n               \
                        [--receipt out.json] [--audit-ledger out.jsonl] -- <command...>\n  \
           sorka run --policy policy.json [--port 0] [--upstream-ca ca.pem] [--no-https-mitm]\n              \
                       [--sandbox] [--sandbox-write-dir dir] [--audit] [--receipt out.json]\n              \
                       [--audit-ledger out.jsonl] -- <command...>\n  \
           sorka proxy --policy policy.json [--server-id stdio_backend] [--no-combinators]\n                    \
                             [--audit] -- <mcp-server-command...>\n  \
           sorka verify-receipt <receipt.json> [--ledger <path>] [--key <path>] [--json] [--require-clean-lineage]\n  \
           sorka scrub [--in <path|->] [--out <path|->] [--stats]\n  \
           sorka doctor [--dry-run] [PATH]\n  \
           sorka demo [--provenance | --smart-receipts]\n  \
           sorka --version | --help",
        env!("CARGO_PKG_VERSION")
    );
}

fn split_on_double_dash(args: &[String]) -> (&[String], &[String]) {
    if let Some(idx) = args.iter().position(|a| a == "--") {
        (&args[..idx], &args[idx + 1..])
    } else {
        (args, &[])
    }
}

struct ExecWrappedOpts {
    command: Vec<String>,
    cfg: LoadedConfig,
    plain_env: BTreeMap<String, String>,
    port: u16,
    upstream_ca: Option<PathBuf>,
    no_https_mitm: bool,
    sandbox: bool,
    sandbox_write_dirs: Vec<PathBuf>,
    audit: bool,
    receipt: Option<PathBuf>,
    audit_ledger: Option<PathBuf>,
    include_ambient_env: bool,
}

fn execute_wrapped_command(opts: ExecWrappedOpts) -> ExitCode {
    let (broker, env_handles) =
        match VeilCapBroker::from_loaded_config(&opts.cfg, opts.upstream_ca.as_deref()) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("[sorka broker init error] {e}");
                return ExitCode::from(2);
            }
        };

    let mut proxy = match VeilCapHttpProxy::bind(
        broker.clone(),
        "127.0.0.1",
        opts.port,
        !opts.no_https_mitm,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[sorka proxy bind error] {e}");
            return ExitCode::from(2);
        }
    };
    proxy.start();

    let mut sealed_map = BTreeMap::new();
    for spec in &opts.cfg.secrets {
        if let Some(handle) = env_handles.get(&spec.env_name) {
            sealed_map.insert(
                spec.env_name.clone(),
                (handle.clone(), spec.raw_value.as_str().to_string()),
            );
        }
    }

    let base_env: BTreeMap<String, String> = env::vars().collect();
    let mut child_env = build_sanitized_child_env(
        &base_env,
        &sealed_map,
        Some(&opts.plain_env),
        opts.include_ambient_env,
    );

    let proxy_url = proxy.proxy_url();
    for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        child_env.insert(k.to_string(), proxy_url.clone());
    }
    child_env.insert("NO_PROXY".into(), String::new());
    child_env.insert("no_proxy".into(), String::new());
    child_env.insert("VEILCAP_PROXY_URL".into(), proxy_url);
    child_env.insert(
        "VEILCAP_PROFILE".into(),
        opts.cfg.policy.profile.as_str().to_string(),
    );

    let mut deny_read_dirs = Vec::new();
    if proxy.enable_https_mitm {
        match (proxy.ca_bundle_path(), proxy.ca_cert_path(), proxy.ca_private_dir()) {
            (Ok(ca_bundle), Ok(ca_cert), Ok(ca_priv)) => {
                let bundle_s = ca_bundle.to_string_lossy().into_owned();
                let cert_s = ca_cert.to_string_lossy().into_owned();
                child_env.insert("SSL_CERT_FILE".into(), bundle_s.clone());
                child_env.insert("REQUESTS_CA_BUNDLE".into(), bundle_s.clone());
                child_env.insert("CURL_CA_BUNDLE".into(), bundle_s);
                child_env.insert("NODE_EXTRA_CA_CERTS".into(), cert_s.clone());
                child_env.insert("VEILCAP_CA_CERT".into(), cert_s);
                deny_read_dirs.push(ca_priv);
            }
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                eprintln!("[sorka tls ca error] {e}");
                proxy.stop();
                return ExitCode::from(2);
            }
        }
    }

    let _child_tmp_guard = if opts.sandbox {
        match TempDirGuard::create("veilcap_child_tmp_") {
            Ok(g) => Some(g),
            Err(e) => {
                eprintln!("[sorka sandbox tmpdir error] {e}");
                proxy.stop();
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    let mut sb_writable = opts.sandbox_write_dirs.clone();
    if let Some(ref g) = _child_tmp_guard {
        let p = g.path().to_path_buf();
        let ps = p.to_string_lossy().into_owned();
        child_env.insert("TMPDIR".into(), ps.clone());
        child_env.insert("TEMP".into(), ps.clone());
        child_env.insert("TMP".into(), ps);
        sb_writable.push(p);
    }

    let _sb_guard = if opts.sandbox {
        match SandboxWrapper::enter(proxy.port, &sb_writable, &deny_read_dirs) {
            Ok(sb) => Some(sb),
            Err(e) => {
                eprintln!("[sorka sandbox error] {e}");
                proxy.stop();
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    let exec_cmd = if let Some(ref sb) = _sb_guard {
        sb.wrap_command(&opts.command)
    } else {
        opts.command.clone()
    };

    let Some((prog, prog_args)) = exec_cmd.split_first() else {
        eprintln!("[sorka] empty target command");
        proxy.stop();
        return ExitCode::from(2);
    };

    let exit_status = Command::new(prog)
        .args(prog_args)
        .env_clear()
        .envs(&child_env)
        .status();

    proxy.stop();

    if opts.audit {
        let events = broker.audit_log();
        let denies: Vec<_> = events.iter().filter(|e| e.decision == "DENY").collect();
        let allows = events
            .iter()
            .filter(|e| e.decision.starts_with("ALLOW"))
            .count();
        eprintln!(
            "[sorka audit] profile={} secrets={} allow={} deny={} I_ctx={}",
            opts.cfg.policy.profile.as_str(),
            opts.cfg.secrets.len(),
            allows,
            denies.len(),
            broker.context_integrity().as_str()
        );
        for ev in denies {
            eprintln!(
                "[sorka DENY] boundary={} target={} code={} detail={}",
                ev.boundary, ev.target, ev.code, ev.detail
            );
        }
    }

    if let Some(receipt_path) = opts.receipt {
        match broker.export_receipt(&receipt_path, opts.audit_ledger.as_deref(), None, None) {
            Ok(bundle) => {
                eprintln!(
                    "[sorka receipt] wrote {} (+ {}, {})",
                    bundle.receipt.display(),
                    bundle.html.display(),
                    bundle.ledger.display()
                );
            }
            Err(e) => {
                eprintln!("[sorka receipt error] {e}");
                return ExitCode::from(1);
            }
        }
    } else if let Some(ledger_path) = opts.audit_ledger {
        if let Err(e) = broker.audit_ledger.write_jsonl(&ledger_path) {
            eprintln!("[sorka ledger error] {e}");
            return ExitCode::from(1);
        }
    }

    match exit_status {
        Ok(status) => {
            let code = status.code().unwrap_or(1);
            ExitCode::from((code & 0xff) as u8)
        }
        Err(e) => {
            eprintln!("[sorka exec error] failed to run {prog:?}: {e}");
            ExitCode::from(127)
        }
    }
}

fn cmd_wrap(args: &[String]) -> ExitCode {
    let (flags, cmd) = split_on_double_dash(args);
    if cmd.is_empty() {
        eprintln!("sorka wrap: missing target command after '--'");
        return ExitCode::from(2);
    }

    let mut profile = SecurityProfile::SecretsOnly;
    let mut env_file: Option<PathBuf> = None;
    let mut schema_file: Option<PathBuf> = None;
    let mut policy_file: Option<PathBuf> = None;
    let mut no_ambient_env = false;
    let mut port: u16 = 0;
    let mut upstream_ca: Option<PathBuf> = None;
    let mut no_https_mitm = false;
    let mut sandbox = false;
    let mut sandbox_write_dirs: Vec<PathBuf> = Vec::new();
    let mut audit = false;
    let mut receipt: Option<PathBuf> = None;
    let mut audit_ledger: Option<PathBuf> = None;

    let mut i = 0;
    while i < flags.len() {
        match flags[i].as_str() {
            "--profile" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka wrap: --profile requires secrets-only|strict");
                    return ExitCode::from(2);
                };
                profile = match val.as_str() {
                    "secrets-only" => SecurityProfile::SecretsOnly,
                    "strict" => SecurityProfile::Strict,
                    other => {
                        eprintln!("sorka wrap: unknown --profile {other:?}");
                        return ExitCode::from(2);
                    }
                };
            }
            "--env-file" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka wrap: --env-file requires a path");
                    return ExitCode::from(2);
                };
                env_file = Some(PathBuf::from(val));
            }
            "--schema-file" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka wrap: --schema-file requires a path");
                    return ExitCode::from(2);
                };
                schema_file = Some(PathBuf::from(val));
            }
            "--policy" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka wrap: --policy requires a path");
                    return ExitCode::from(2);
                };
                policy_file = Some(PathBuf::from(val));
            }
            "--no-ambient-env" => no_ambient_env = true,
            "--port" => {
                i += 1;
                let Some(val) = flags.get(i).and_then(|s| s.parse::<u16>().ok()) else {
                    eprintln!("sorka wrap: --port requires a valid u16 port");
                    return ExitCode::from(2);
                };
                port = val;
            }
            "--upstream-ca" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka wrap: --upstream-ca requires a path");
                    return ExitCode::from(2);
                };
                upstream_ca = Some(PathBuf::from(val));
            }
            "--no-https-mitm" => no_https_mitm = true,
            "--sandbox" => sandbox = true,
            "--sandbox-write-dir" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka wrap: --sandbox-write-dir requires a path");
                    return ExitCode::from(2);
                };
                sandbox_write_dirs.push(PathBuf::from(val));
            }
            "--audit" => audit = true,
            "--receipt" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka wrap: --receipt requires a path");
                    return ExitCode::from(2);
                };
                receipt = Some(PathBuf::from(val));
            }
            "--audit-ledger" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka wrap: --audit-ledger requires a path");
                    return ExitCode::from(2);
                };
                audit_ledger = Some(PathBuf::from(val));
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("sorka wrap: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut allowed_root: Option<PathBuf> = None;
    if env_file.is_none() && cwd.join(".env").exists() {
        env_file = Some(cwd.join(".env"));
        allowed_root = Some(cwd.clone());
    }
    if schema_file.is_none() && cwd.join(".env.schema").exists() {
        schema_file = Some(cwd.join(".env.schema"));
        allowed_root = Some(cwd.clone());
    }

    let (file_vars, anns) = match load_env_and_schema(
        env_file.as_deref(),
        schema_file.as_deref(),
        allowed_root.as_deref(),
    ) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("[sorka wrap error] {e}");
            return ExitCode::from(2);
        }
    };

    let base_cfg = match policy_file {
        Some(ref p) => match load_config_file(p, Some(&file_vars)) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("[sorka policy error] {e}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let mut merged_vars = BTreeMap::new();
    if !no_ambient_env {
        for (k, v) in env::vars() {
            merged_vars.insert(k, v);
        }
    }
    for (k, v) in file_vars {
        merged_vars.insert(k, v);
    }

    let auto_res = build_auto_policy(&merged_vars, Some(&anns), profile, base_cfg.as_ref());

    execute_wrapped_command(ExecWrappedOpts {
        command: cmd.to_vec(),
        cfg: auto_res.loaded_config,
        plain_env: auto_res.plain_env,
        port,
        upstream_ca,
        no_https_mitm,
        sandbox,
        sandbox_write_dirs,
        audit,
        receipt,
        audit_ledger,
        include_ambient_env: !no_ambient_env,
    })
}

fn cmd_run(args: &[String]) -> ExitCode {
    let (flags, cmd) = split_on_double_dash(args);
    if cmd.is_empty() {
        eprintln!("sorka run: missing target command after '--'");
        return ExitCode::from(2);
    }

    let mut policy_file: Option<PathBuf> = None;
    let mut port: u16 = 0;
    let mut upstream_ca: Option<PathBuf> = None;
    let mut no_https_mitm = false;
    let mut sandbox = false;
    let mut sandbox_write_dirs: Vec<PathBuf> = Vec::new();
    let mut audit = false;
    let mut receipt: Option<PathBuf> = None;
    let mut audit_ledger: Option<PathBuf> = None;

    let mut i = 0;
    while i < flags.len() {
        match flags[i].as_str() {
            "--policy" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka run: --policy requires a path");
                    return ExitCode::from(2);
                };
                policy_file = Some(PathBuf::from(val));
            }
            "--port" => {
                i += 1;
                let Some(val) = flags.get(i).and_then(|s| s.parse::<u16>().ok()) else {
                    eprintln!("sorka run: --port requires a valid u16 port");
                    return ExitCode::from(2);
                };
                port = val;
            }
            "--upstream-ca" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka run: --upstream-ca requires a path");
                    return ExitCode::from(2);
                };
                upstream_ca = Some(PathBuf::from(val));
            }
            "--no-https-mitm" => no_https_mitm = true,
            "--sandbox" => sandbox = true,
            "--sandbox-write-dir" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka run: --sandbox-write-dir requires a path");
                    return ExitCode::from(2);
                };
                sandbox_write_dirs.push(PathBuf::from(val));
            }
            "--audit" => audit = true,
            "--receipt" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka run: --receipt requires a path");
                    return ExitCode::from(2);
                };
                receipt = Some(PathBuf::from(val));
            }
            "--audit-ledger" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka run: --audit-ledger requires a path");
                    return ExitCode::from(2);
                };
                audit_ledger = Some(PathBuf::from(val));
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("sorka run: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(policy_path) = policy_file else {
        eprintln!("sorka run: missing required --policy <path>");
        return ExitCode::from(2);
    };

    let cfg = match load_config_file(&policy_path, None) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[sorka policy error] {e}");
            return ExitCode::from(2);
        }
    };

    execute_wrapped_command(ExecWrappedOpts {
        command: cmd.to_vec(),
        cfg,
        plain_env: BTreeMap::new(),
        port,
        upstream_ca,
        no_https_mitm,
        sandbox,
        sandbox_write_dirs,
        audit,
        receipt,
        audit_ledger,
        include_ambient_env: true,
    })
}

fn cmd_mcp_proxy(args: &[String]) -> ExitCode {
    let (flags, cmd) = split_on_double_dash(args);
    if cmd.is_empty() {
        eprintln!("sorka mcp-proxy: missing backend MCP server command after '--'");
        return ExitCode::from(2);
    }

    let mut policy_file: Option<PathBuf> = None;
    let mut server_id = "stdio_backend".to_string();
    let mut no_combinators = false;
    let mut audit = false;

    let mut i = 0;
    while i < flags.len() {
        match flags[i].as_str() {
            "--policy" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka mcp-proxy: --policy requires a path");
                    return ExitCode::from(2);
                };
                policy_file = Some(PathBuf::from(val));
            }
            "--server-id" => {
                i += 1;
                let Some(val) = flags.get(i) else {
                    eprintln!("sorka mcp-proxy: --server-id requires a string");
                    return ExitCode::from(2);
                };
                server_id = val.clone();
            }
            "--no-combinators" => no_combinators = true,
            "--audit" => audit = true,
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("sorka mcp-proxy: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(policy_path) = policy_file else {
        eprintln!("sorka mcp-proxy: missing required --policy <path>");
        return ExitCode::from(2);
    };

    let cfg = match load_config_file(&policy_path, None) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[sorka policy error] {e}");
            return ExitCode::from(2);
        }
    };

    let (broker, env_handles) = match VeilCapBroker::from_loaded_config(&cfg, None) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("[sorka broker init error] {e}");
            return ExitCode::from(2);
        }
    };

    let mut sealed_map = BTreeMap::new();
    for spec in &cfg.secrets {
        if let Some(handle) = env_handles.get(&spec.env_name) {
            sealed_map.insert(
                spec.env_name.clone(),
                (handle.clone(), spec.raw_value.as_str().to_string()),
            );
        }
    }
    let base_env: BTreeMap<String, String> = env::vars().collect();
    let child_env = build_sanitized_child_env(&base_env, &sealed_map, None, true);

    let mut proxy = match VeilCapStdioMcpProxy::new(
        broker.clone(),
        cmd,
        &server_id,
        Some(&child_env),
        !no_combinators,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[sorka mcp-proxy error] {e}");
            return ExitCode::from(2);
        }
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let serve_res = proxy.serve(stdin.lock(), stdout.lock());

    if audit {
        let events = broker.audit_log();
        let denies = events.iter().filter(|e| e.decision == "DENY").count();
        let allows = events
            .iter()
            .filter(|e| e.decision.starts_with("ALLOW"))
            .count();
        eprintln!(
            "[sorka mcp-proxy audit] allow={allows} deny={denies} I_ctx={}",
            broker.context_integrity().as_str()
        );
    }

    match serve_res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[sorka mcp-proxy io error] {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_verify_receipt(args: &[String]) -> ExitCode {
    let mut receipt: Option<PathBuf> = None;
    let mut ledger: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut require_clean_lineage = false;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ledger" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("sorka verify-receipt: --ledger requires a path");
                    return ExitCode::from(2);
                }
                ledger = Some(PathBuf::from(&args[i]));
            }
            "--key" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("sorka verify-receipt: --key requires a path");
                    return ExitCode::from(2);
                }
                key = Some(PathBuf::from(&args[i]));
            }
            "--json" => json_mode = true,
            "--require-clean-lineage" => require_clean_lineage = true,
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            flag if flag.starts_with('-') => {
                eprintln!("sorka verify-receipt: unknown flag {flag:?}");
                return ExitCode::from(2);
            }
            pos => {
                if receipt.is_some() {
                    eprintln!("sorka verify-receipt: unexpected extra argument {pos:?}");
                    return ExitCode::from(2);
                }
                receipt = Some(PathBuf::from(pos));
            }
        }
        i += 1;
    }

    let Some(receipt_path) = receipt else {
        eprintln!("sorka verify-receipt: missing <receipt.json> path");
        print_usage();
        return ExitCode::from(2);
    };

    let res = verify_receipt_files_with_options(
        &receipt_path,
        ledger.as_deref(),
        key.as_deref(),
        None,
        require_clean_lineage,
    );

    if json_mode {
        match serde_json::to_string_pretty(&res) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("failed to serialize verification result: {e}");
                return ExitCode::from(1);
            }
        }
    } else if res.ok {
        let s = res.summary.as_object();
        let secrets_sealed = s
            .and_then(|m| m.get("secrets_sealed"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let exposures = s
            .and_then(|m| m.get("plaintext_secret_exposures"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let attacks_blocked = s
            .and_then(|m| m.get("attacks_blocked"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        println!(
            "[VALID] Sorka compliance receipt verified ({} chained events, secrets_sealed={}, plaintext_exposures={}, attacks_blocked={})",
            res.verified_events, secrets_sealed, exposures, attacks_blocked
        );
    } else {
        eprintln!(
            "[TAMPER DETECTED] Receipt verification FAILED ({} error(s)):",
            res.errors.len()
        );
        for err in &res.errors {
            eprintln!("  - {err}");
        }
    }

    if res.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_scrub(args: &[String]) -> ExitCode {
    let (mut input, mut output) = ("-", "-");
    let mut stats = false;
    let mut args = args.iter().map(String::as_str);
    while let Some(flag) = args.next() {
        match flag {
            "--stats" => stats = true,
            "--in" | "--out" => {
                let Some(path) = args.next().filter(|path| !path.starts_with("--")) else {
                    eprintln!("sorka scrub: {flag} requires a path or -");
                    return ExitCode::from(2);
                };
                if flag == "--in" {
                    input = path;
                } else {
                    output = path;
                }
            }
            "--help" | "-h" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("sorka scrub: unexpected argument");
                return ExitCode::from(2);
            }
        }
    }

    match scrub_paths(input, output) {
        Ok(result) => {
            if stats {
                eprintln!("{} bytes, {} redactions", result.bytes, result.redactions);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("sorka scrub: {e}");
            ExitCode::FAILURE
        }
    }
}

fn scrub_paths(input: &str, output: &str) -> io::Result<crate::scrub::ScrubStats> {
    let input: Box<dyn BufRead> = if input == "-" {
        Box::new(io::stdin().lock())
    } else {
        Box::new(BufReader::new(fs::File::open(input)?))
    };
    if output == "-" {
        return crate::scrub::scrub(input, BufWriter::new(io::stdout().lock()));
    }
    let path = Path::new(output);
    let target = match path.canonicalize() {
        Ok(target) => target,
        Err(e) if e.kind() == io::ErrorKind::NotFound => path.to_owned(),
        Err(e) => return Err(e),
    };
    if target.exists() && !target.is_file() {
        return crate::scrub::scrub(
            input,
            BufWriter::new(fs::OpenOptions::new().write(true).open(target)?),
        );
    }
    // Publish a complete file, including when input and output name the same log.
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    let stats = crate::scrub::scrub(input, BufWriter::new(file.as_file_mut()))?;
    file.persist(&target)?;
    Ok(stats)
}

/// CLI entry point invoked by `src/main.rs`.
pub fn run_cli(args: &[String]) -> ExitCode {
    if args.is_empty() {
        print_usage();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "doctor" => crate::diagnostics::doctor(&args[1..]),
        "demo" => crate::diagnostics::demo(&args[1..]),
        "scrub" => cmd_scrub(&args[1..]),
        "wrap" => cmd_wrap(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "proxy" | "mcp-proxy" => cmd_mcp_proxy(&args[1..]),
        "verify-receipt" => cmd_verify_receipt(&args[1..]),
        "-V" | "--version" => {
            println!("sorka v{} (Sorka by Shipmate)", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "-h" | "--help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("sorka: unknown subcommand {other:?}");
            print_usage();
            ExitCode::from(2)
        }
    }
}
