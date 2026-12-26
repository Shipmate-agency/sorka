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

/// Maximum number of MITM leaf certificates cached in memory per [`EphemeralCa`] session.
pub const MAX_LEAF_CACHE: usize = 1024;

#[derive(Default)]
struct LeafCache {
    index: HashMap<String, usize>,
    slots: Vec<(String, Arc<CertifiedKey>, bool)>,
    hand: usize,
}

impl LeafCache {
    fn len(&self) -> usize {
        self.slots.len()
    }

    fn get(&mut self, host: &str) -> Option<Arc<CertifiedKey>> {
        let &idx = self.index.get(host)?;
        self.slots[idx].2 = true;
        Some(Arc::clone(&self.slots[idx].1))
    }

    fn insert_or_get(&mut self, host: String, cert: Arc<CertifiedKey>) -> Arc<CertifiedKey> {
        if let Some(existing) = self.get(&host) {
            return existing;
        }
        if self.slots.len() < MAX_LEAF_CACHE {
            let idx = self.slots.len();
            self.slots.push((host.clone(), Arc::clone(&cert), false));
            self.index.insert(host, idx);
            return cert;
        }
        loop {
            let idx = self.hand;
            self.hand = (self.hand + 1) % MAX_LEAF_CACHE;
            if self.slots[idx].2 {
                self.slots[idx].2 = false;
            } else {
                let evicted_host = std::mem::replace(&mut self.slots[idx].0, host.clone());
                self.index.remove(&evicted_host);
                self.slots[idx].1 = Arc::clone(&cert);
                self.slots[idx].2 = false;
                self.index.insert(host, idx);
                return cert;
            }
        }
    }
}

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
    _root_dir: tempfile::TempDir,
    public_dir: PathBuf,
    private_dir: PathBuf,
    ca_cert_path: PathBuf,
    ca_bundle_path: PathBuf,
    leaf_cache: Mutex<LeafCache>,
    #[cfg(test)]
    keygen_hook: Option<Arc<dyn Fn() + Send + Sync>>,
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

        let mut tmp_builder = tempfile::Builder::new();
        tmp_builder.prefix("veilcap_ca_");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp_builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let root_dir = tmp_builder.tempdir()?;
        let public_dir = root_dir.path().join("public");
        let private_dir = root_dir.path().join("private");
        fs::create_dir(&public_dir)?;
        let mut priv_dir = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            priv_dir.mode(0o700);
        }
        priv_dir.create(&private_dir)?;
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
            _root_dir: root_dir,
            public_dir,
            private_dir,
            ca_cert_path,
            ca_bundle_path,
            leaf_cache: Mutex::new(LeafCache::default()),
            #[cfg(test)]
            keygen_hook: None,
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

    /// Number of leaf certificates currently cached in memory.
    pub fn cached_leaf_count(&self) -> usize {
        self.leaf_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Issue (or return cached) signed leaf certificate & private key for `host`.
    pub fn issue_leaf_certified_key(&self, host: &str) -> Result<Arc<CertifiedKey>, TlsError> {
        let canon_host =
            canonicalize_hostname(host).map_err(|e| TlsError::Hostname(e.to_string()))?;

        {
            let mut cache = self.leaf_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = cache.get(&canon_host) {
                return Ok(existing);
            }
        }

        #[cfg(test)]
        if let Some(hook) = &self.keygen_hook {
            hook();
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

        let mut cache = self.leaf_cache.lock().unwrap_or_else(|e| e.into_inner());
        Ok(cache.insert_or_get(canon_host, certified))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn ephemeral_ca_tempdir_has_0o700_and_cleans_up_on_drop() {
        let root_path;
        let cert_path;
        {
            let ca = EphemeralCa::new().unwrap();
            root_path = ca._root_dir.path().to_path_buf();
            cert_path = ca.ca_cert_path().to_path_buf();
            assert!(root_path.is_dir());
            assert!(cert_path.is_file());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&root_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700, "CA tempdir must have 0o700 permissions");
                let priv_mode =
                    fs::metadata(ca.private_dir()).unwrap().permissions().mode() & 0o777;
                assert_eq!(priv_mode, 0o700, "CA private_dir must have 0o700 permissions");
            }
        }
        assert!(!root_path.exists(), "CA tempdir must be deleted on drop");
        assert!(!cert_path.exists());
    }

    #[test]
    fn concurrent_keygen_releases_leaf_cache_mutex_across_signing() {
        let mut ca = EphemeralCa::new().unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let hook_barrier = Arc::clone(&barrier);
        ca.keygen_hook = Some(Arc::new(move || {
            // Both threads must reach this barrier concurrently; if `leaf_cache` were held across
            // ECDSA keygen & X.509 signing, the second thread could never enter this window.
            hook_barrier.wait();
        }));
        let ca = Arc::new(ca);

        let ca_a = Arc::clone(&ca);
        let t_a = thread::spawn(move || ca_a.issue_leaf_certified_key("race.example.test").unwrap());
        let ca_b = Arc::clone(&ca);
        let t_b = thread::spawn(move || ca_b.issue_leaf_certified_key("race.example.test").unwrap());

        let k_a = t_a.join().unwrap();
        let k_b = t_b.join().unwrap();
        assert!(
            Arc::ptr_eq(&k_a, &k_b),
            "concurrent keygen for identical host must converge on cached CertifiedKey"
        );
        assert_eq!(ca.cached_leaf_count(), 1);
    }
}
