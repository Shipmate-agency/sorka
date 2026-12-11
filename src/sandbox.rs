//! OS-level network & filesystem confinement profile generator and runtime wrapper (`--sandbox`).
//!
//! - **macOS**: Generates a strict Seatbelt (`.sb`, SBPL v1) profile executed via `sandbox-exec -f`:
//!   - Denies ALL outbound/inbound network operations except TCP to `localhost:<proxy_port>`.
//!   - Denies reading sensitive host credential directories (`~/.ssh`, `~/.aws`, `~/.gnupg`,
//!     `~/.kube`, `~/.pi`) plus the VeilCap CA private directory.
//!   - Restricts filesystem writes strictly to the working directory, explicit temp/writable dirs,
//!     and standard streams, with a final SBPL deny-write override protecting credential/CA dirs
//!     against `rename()` escapes.
//! - **Linux**: Generates a structured Landlock ABI v1-v5 + network-namespace confinement spec
//!   (`LinuxLandlockProfile`), probes kernel Landlock availability, and provides deterministic
//!   fallback guidance when full enforcement requires `unshare -n` / `bwrap`.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use thiserror::Error;

static SB_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox error: {0}")]
    Error(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

fn validate_seatbelt_path(path: impl AsRef<Path>) -> Result<String, SandboxError> {
    let p = path.as_ref();
    let resolved = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = resolved.to_string_lossy().into_owned();
    if s.chars()
        .any(|c| matches!(c, '"' | '\\' | '\n' | '\r' | '\0' | '(' | ')'))
    {
        return Err(SandboxError::Error(format!(
            "unsafe path for Seatbelt profile: {s:?}"
        )));
    }
    Ok(s)
}

fn user_home_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/nonexistent"))
}

/// Build a strict macOS Seatbelt (SBPL v1) confinement profile pinned to `proxy_port`.
pub fn build_macos_seatbelt_profile(
    proxy_port: u16,
    writable_dirs: &[PathBuf],
    deny_read_dirs: &[PathBuf],
) -> Result<String, SandboxError> {
    if proxy_port == 0 {
        return Err(SandboxError::Error(
            "invalid proxy port 0 for sandbox profile".into(),
        ));
    }

    let home = validate_seatbelt_path(user_home_dir())?;
    let mut all_deny_reads = vec![
        format!("{home}/.ssh"),
        format!("{home}/.aws"),
        format!("{home}/.gnupg"),
        format!("{home}/.kube"),
        format!("{home}/.pi"),
    ];
    for d in deny_read_dirs {
        let p = validate_seatbelt_path(d)?;
        if !all_deny_reads.contains(&p) {
            all_deny_reads.push(p);
        }
    }

    let cwd = validate_seatbelt_path(env::current_dir()?)?;
    let mut all_writable = vec![cwd];
    for d in writable_dirs {
        let p = validate_seatbelt_path(d)?;
        if !all_writable.contains(&p) {
            all_writable.push(p);
        }
    }

    // Protect both denied paths and CA root parent directories from rename() escapes.
    let mut deny_write_protected = Vec::new();
    for d in &all_deny_reads {
        if !deny_write_protected.contains(d) {
            deny_write_protected.push(d.clone());
        }
        let path_obj = Path::new(d);
        if path_obj.file_name().and_then(|n| n.to_str()) == Some("private") {
            if let Some(parent) = path_obj.parent().and_then(|p| p.to_str()) {
                if !matches!(
                    parent,
                    "" | "/" | "/tmp" | "/private/tmp" | "/var" | "/private/var"
                ) && !deny_write_protected.iter().any(|x| x == parent)
                {
                    deny_write_protected.push(parent.to_string());
                }
            }
        }
    }

    let deny_read_clauses = all_deny_reads
        .iter()
        .map(|p| format!("    (subpath \"{p}\")"))
        .collect::<Vec<_>>()
        .join("\n");
    let allow_write_clauses = all_writable
        .iter()
        .map(|p| format!("    (subpath \"{p}\")"))
        .collect::<Vec<_>>()
        .join("\n");
    let deny_write_clauses = deny_write_protected
        .iter()
        .map(|p| format!("    (subpath \"{p}\")"))
        .collect::<Vec<_>>()
        .join("\n");

    Ok(format!(
        "(version 1)\n\
         (allow default)\n\
         ; Deny ALL network operations by default (IPv4/IPv6 TCP/UDP, Unix sockets incl. mDNSResponder/SSH_AUTH_SOCK, binds)\n\
         (deny network*)\n\
         ; Permit ONLY TCP connections to the local VeilCap proxy port\n\
         (allow network-outbound (remote tcp \"localhost:{proxy_port}\"))\n\
         ; Protect host credentials and VeilCap ephemeral CA private keys from child inspection\n\
         (deny file-read*\n\
         {deny_read_clauses}\n\
         )\n\
         ; Restrict filesystem writes strictly to workspace, explicit temp directories, and std streams\n\
         (deny file-write*)\n\
         (allow file-write*\n\
         {allow_write_clauses}\n\
             (literal \"/dev/null\")\n\
             (literal \"/dev/stdout\")\n\
             (literal \"/dev/stderr\")\n\
             (literal \"/dev/tty\")\n\
         )\n\
         ; Final override (SBPL last-rule-wins): forbid rename/unlink/write on protected credential & CA directories\n\
         (deny file-write*\n\
         {deny_write_clauses}\n\
         )\n"
    ))
}

/// Structured Linux Landlock LSM + network-namespace confinement specification.
#[derive(Debug, Clone, Serialize)]
pub struct LinuxLandlockProfile {
    pub landlock_abi_target: u32,
    pub allowed_tcp_connect_ports: Vec<u16>,
    pub deny_tcp_bind: bool,
    pub writable_paths: Vec<String>,
    pub denied_read_paths: Vec<String>,
    pub netns_command_hint: String,
}

/// Build a Linux Landlock ABI v4+ (TCP connect port allowlist + filesystem scoping) profile spec.
pub fn build_linux_landlock_profile(
    proxy_port: u16,
    writable_dirs: &[PathBuf],
    deny_read_dirs: &[PathBuf],
) -> Result<LinuxLandlockProfile, SandboxError> {
    if proxy_port == 0 {
        return Err(SandboxError::Error(
            "invalid proxy port 0 for Landlock profile".into(),
        ));
    }
    let home = user_home_dir().to_string_lossy().into_owned();
    let mut denied_read_paths = vec![
        format!("{home}/.ssh"),
        format!("{home}/.aws"),
        format!("{home}/.gnupg"),
        format!("{home}/.kube"),
        format!("{home}/.pi"),
    ];
    for d in deny_read_dirs {
        let s = d.to_string_lossy().into_owned();
        if !denied_read_paths.contains(&s) {
            denied_read_paths.push(s);
        }
    }

    let cwd = env::current_dir()?.to_string_lossy().into_owned();
    let mut writable_paths = vec![cwd];
    for d in writable_dirs {
        let s = d.to_string_lossy().into_owned();
        if !writable_paths.contains(&s) {
            writable_paths.push(s);
        }
    }

    let netns_command_hint = format!(
        "unshare --user --map-root-user --net -- sh -c 'ip link set lo up && <bridge_unix_socket_to_127.0.0.1:{proxy_port}> & exec <command>'"
    );

    Ok(LinuxLandlockProfile {
        landlock_abi_target: 4,
        allowed_tcp_connect_ports: vec![proxy_port],
        deny_tcp_bind: true,
        writable_paths,
        denied_read_paths,
        netns_command_hint,
    })
}

/// Probe runtime sandbox availability on the current platform without failing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxCapability {
    MacOsSeatbelt(PathBuf),
    LinuxLandlockAvailable { abi_hint: String },
    Unsupported(String),
}

pub fn detect_runtime_sandbox() -> SandboxCapability {
    #[cfg(target_os = "macos")]
    {
        let p = PathBuf::from("/usr/bin/sandbox-exec");
        if p.is_file() {
            return SandboxCapability::MacOsSeatbelt(p);
        }
        SandboxCapability::Unsupported("macOS sandbox-exec binary not found".into())
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(lsm) = fs::read_to_string("/sys/kernel/security/lsm") {
            if lsm.split(',').any(|entry| entry.trim() == "landlock") {
                return SandboxCapability::LinuxLandlockAvailable {
                    abi_hint: "kernel Landlock LSM active".into(),
                };
            }
        }
        SandboxCapability::Unsupported(
            "Linux Landlock LSM not enabled in /sys/kernel/security/lsm".into(),
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        SandboxCapability::Unsupported(format!(
            "OS sandbox not implemented for {}",
            std::env::consts::OS
        ))
    }
}

/// RAII confinement wrapper creating and cleaning up an ephemeral macOS Seatbelt profile.
pub struct SandboxWrapper {
    sandbox_exec: PathBuf,
    profile_path: PathBuf,
}

impl SandboxWrapper {
    pub fn enter(
        proxy_port: u16,
        writable_dirs: &[PathBuf],
        deny_read_dirs: &[PathBuf],
    ) -> Result<Self, SandboxError> {
        match detect_runtime_sandbox() {
            SandboxCapability::MacOsSeatbelt(sandbox_exec) => {
                let profile =
                    build_macos_seatbelt_profile(proxy_port, writable_dirs, deny_read_dirs)?;
                let uniq = SB_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
                let mut rand_buf = [0u8; 8];
                getrandom::getrandom(&mut rand_buf)
                    .map_err(|e| SandboxError::Error(format!("CSPRNG failure: {e}")))?;
                let profile_path = env::temp_dir().join(format!(
                    "veilcap_sb_{}_{}_{}.sb",
                    std::process::id(),
                    uniq,
                    hex::encode(rand_buf)
                ));
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut file = opts.open(&profile_path)?;
                if let Err(e) = file.write_all(profile.as_bytes()).and_then(|_| file.flush()) {
                    drop(file);
                    let _ = fs::remove_file(&profile_path);
                    return Err(SandboxError::Io(e));
                }
                Ok(Self {
                    sandbox_exec,
                    profile_path,
                })
            }
            SandboxCapability::LinuxLandlockAvailable { .. } => {
                let spec = build_linux_landlock_profile(proxy_port, writable_dirs, deny_read_dirs)?;
                Err(SandboxError::Error(format!(
                    "Linux Landlock profile generated (ABI v{}, TCP connect port {}), but direct child exec confinement requires unshare/bwrap:\n  {}",
                    spec.landlock_abi_target, proxy_port, spec.netns_command_hint
                )))
            }
            SandboxCapability::Unsupported(reason) => {
                let spec = build_linux_landlock_profile(proxy_port, writable_dirs, deny_read_dirs)?;
                Err(SandboxError::Error(format!(
                    "--sandbox unavailable: {reason}\nLinux equivalent: {}",
                    spec.netns_command_hint
                )))
            }
        }
    }

    pub fn wrap_command(&self, command: &[String]) -> Vec<String> {
        let mut out = Vec::with_capacity(command.len() + 3);
        out.push(self.sandbox_exec.to_string_lossy().into_owned());
        out.push("-f".into());
        out.push(self.profile_path.to_string_lossy().into_owned());
        out.extend(command.iter().cloned());
        out
    }

    pub fn profile_path(&self) -> &Path {
        &self.profile_path
    }
}

impl Drop for SandboxWrapper {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.profile_path);
    }
}
