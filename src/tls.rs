//! Pure-Rust Ephemeral Per-Session CA & TLS Configs for HTTPS CONNECT MITM and Upstream Verification.
//!
//! - Generates a per-session ECDSA P-256 Root CA in memory using `rcgen` (zero `openssl` subprocesses).
//! - Keeps CA & leaf private keys strictly in process memory — never exposed on disk to child processes.
//! - Writes public `ca.crt` and `ca-bundle.pem` (system roots + ephemeral CA) into a temp directory
//!   that is automatically cleaned up on `Drop`.
//! - Enforces strict **SNI-vs-CONNECT host verification** inside the TLS handshake via a custom
//!   `rustls::server::ResolvesServerCert` implementation.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::canonical::canonicalize_hostname;

static CA_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("certificate generation failed: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("TLS configuration failed: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("canonical hostname error: {0}")]
    Hostname(String),
    #[error("invalid PEM certificate file: {0}")]
    InvalidPem(String),
}

/// Callback invoked when TLS SNI verification rejects a mismatched or invalid SNI hostname.
pub type SniRejectCallback = Arc<dyn Fn(&str, &str) + Send + Sync>;

struct StrictSniCertResolver {
    expected_host: String,
    certified_key: Arc<CertifiedKey>,
    on_reject: Option<SniRejectCallback>,
}

impl fmt::Debug for StrictSniCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StrictSniCertResolver")
            .field("expected_host", &self.expected_host)
            .finish()
    }
}

impl ResolvesServerCert for StrictSniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            match canonicalize_hostname(sni) {
                Ok(canon_sni) if canon_sni == self.expected_host => {}
                Ok(canon_sni) => {
                    if let Some(cb) = &self.on_reject {
                        cb(
                            &canon_sni,
                            &format!(
                                "TLS SNI {:?} does not match CONNECT host {:?}",
                                canon_sni, self.expected_host
                            ),
                        );
                    }
                    return None;
                }
                Err(_) => {
                    if let Some(cb) = &self.on_reject {
                        cb(sni, &format!("invalid TLS SNI {:?}", sni));
                    }
                    return None;
                }
            }
        } else if self.expected_host.parse::<IpAddr>().is_err() {
            if let Some(cb) = &self.on_reject { cb("", "DNS CONNECT target requires TLS SNI"); }
            return None;
        }
        Some(Arc::clone(&self.certified_key))
    }
}

/// Ephemeral per-session ECDSA P-256 Certificate Authority for VeilCap HTTPS MITM.
pub struct EphemeralCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    root_dir: PathBuf,
    public_dir: PathBuf,
    private_dir: PathBuf,
    ca_cert_path: PathBuf,
    ca_bundle_path: PathBuf,
    leaf_cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl EphemeralCa {
    pub fn new() -> Result<Self, TlsError> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Sorka Ephemeral Session CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Shipmate");
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_pem = ca_cert.pem();
        let ca_der = ca_cert.der().clone();

        let uniq = CA_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut rand_buf = [0u8; 6];
        getrandom::getrandom(&mut rand_buf).map_err(|e| std::io::Error::other(e.to_string()))?;
        let root_dir = std::env::temp_dir().join(format!(
            "veilcap_ca_{}_{}_{}",
            std::process::id(),
            uniq,
            hex::encode(rand_buf)
        ));
        let public_dir = root_dir.join("public");
        let private_dir = root_dir.join("private");
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        { use std::os::unix::fs::DirBuilderExt; dir.mode(0o700); }
        dir.create(&root_dir)?;
        fs::create_dir(&public_dir)?;
        dir.create(&private_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o700));
        }

        let ca_cert_path = public_dir.join("ca.crt");
        let ca_bundle_path = public_dir.join("ca-bundle.pem");
        fs::write(&ca_cert_path, &ca_pem)?;

        // Combine standard system CA bundle (if present) + ephemeral CA cert for curl/python/node.
        let mut bundle = String::new();
        for sys_path in [
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ] {
            if let Ok(text) = fs::read_to_string(sys_path) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    bundle.push_str(trimmed);
                    bundle.push_str("\n\n");
                    break;
                }
            }
        }
        bundle.push_str(ca_pem.trim());
        bundle.push('\n');
        fs::write(&ca_bundle_path, bundle)?;

        Ok(Self {
            ca_cert,
            ca_key,
            ca_der,
            ca_pem,
            root_dir,
            public_dir,
            private_dir,
            ca_cert_path,
            ca_bundle_path,
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_cert_path(&self) -> &Path {
        &self.ca_cert_path
    }

    pub fn ca_bundle_path(&self) -> &Path {
        &self.ca_bundle_path
    }

    pub fn private_dir(&self) -> &Path {
        &self.private_dir
    }

    pub fn public_dir(&self) -> &Path {
        &self.public_dir
    }

    /// Issue (or return cached) signed leaf certificate & private key for `host`.
    pub fn issue_leaf_certified_key(&self, host: &str) -> Result<Arc<CertifiedKey>, TlsError> {
        let canon_host =
            canonicalize_hostname(host).map_err(|e| TlsError::Hostname(e.to_string()))?;

        let mut cache = self.leaf_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = cache.get(&canon_host) {
            return Ok(Arc::clone(existing));
        }

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        let cn = if canon_host.len() <= 64 {
            canon_host.clone()
        } else {
            let h = Sha256::digest(canon_host.as_bytes());
            format!("veilcap-{}", &hex::encode(h)[..16])
        };
        params.distinguished_name.push(DnType::CommonName, cn);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        if let Ok(ip) = canon_host.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            let dns = rcgen::Ia5String::try_from(canon_host.clone())
                .map_err(|e| TlsError::Hostname(format!("invalid DNS SAN: {e}")))?;
            params.subject_alt_names = vec![SanType::DnsName(dns)];
        }

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;
        let leaf_der = leaf_cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
            .map_err(|e| TlsError::Rustls(rustls::Error::General(e.to_string())))?;
        let certified = Arc::new(CertifiedKey::new(
            vec![leaf_der, self.ca_der.clone()],
            signing_key,
        ));
        cache.insert(canon_host, Arc::clone(&certified));
        Ok(certified)
    }

    /// Build a TLS 1.2+ `rustls::ServerConfig` bound strictly to `connect_host` with SNI verification.
    pub fn build_server_config(
        &self,
        connect_host: &str,
        on_sni_reject: Option<SniRejectCallback>,
    ) -> Result<Arc<ServerConfig>, TlsError> {
        let canon_host =
            canonicalize_hostname(connect_host).map_err(|e| TlsError::Hostname(e.to_string()))?;
        let certified_key = self.issue_leaf_certified_key(&canon_host)?;
        let resolver = StrictSniCertResolver {
            expected_host: canon_host,
            certified_key,
            on_reject: on_sni_reject,
        };
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        Ok(Arc::new(cfg))
    }
}

impl Drop for EphemeralCa {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root_dir);
    }
}

/// Build an upstream `rustls::ClientConfig` trusting Mozilla roots plus an optional custom CA PEM file.
pub fn build_upstream_client_config(
    upstream_ca_pem: Option<&Path>,
) -> Result<Arc<ClientConfig>, TlsError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(ca_path) = upstream_ca_pem {
        let file = fs::File::open(ca_path)?;
        let mut reader = BufReader::new(file);
        let mut added = 0usize;
        for cert in rustls_pemfile::certs(&mut reader) {
            let der = cert.map_err(|e| TlsError::InvalidPem(e.to_string()))?;
            roots
                .add(der)
                .map_err(|e| TlsError::InvalidPem(format!("root store reject: {e}")))?;
            added += 1;
        }
        if added == 0 {
            return Err(TlsError::InvalidPem(format!(
                "no PEM certificates found in {}",
                ca_path.display()
            )));
        }
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Generate a self-signed test server cert + key for local HTTPS mock server integration tests.
pub fn generate_test_leaf_and_ca(
    host: &str,
) -> Result<(String, Arc<ServerConfig>), TlsError> {
    let ca = EphemeralCa::new()?;
    let server_cfg = ca.build_server_config(host, None)?;
    Ok((ca.ca_cert_pem().to_string(), server_cfg))
}
