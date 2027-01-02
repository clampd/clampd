//! The job's certificate authority (doc 16 §11.1): made in the root proxy's
//! memory when it starts, its key never written anywhere, valid for
//! [`VALID_FOR_S`], name-constrained to GitHub's hosts (and the job's OIDC
//! token host, doc 16 N5), and able to sign leaves for those hosts only. The
//! certificate (public) is what `ci init` installs in the system store.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::github;

/// How long the CA and its leaves are valid: longer than any job
/// (GitHub's limit is 6 hours on hosted runners), never a day.
pub const VALID_FOR_S: i64 = 7 * 3600;

/// Clock skew allowed backwards.
const SKEW_S: i64 = 300;

/// The CA, and a server configuration per host signed so far.
pub struct JobCa {
    pem: String,
    der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    /// The names it signs for, lowercase.
    hosts: Vec<String>,
    from: i64,
    leaves: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl std::fmt::Debug for JobCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobCa")
            .field("from", &self.from)
            .finish_non_exhaustive()
    }
}

fn at(unix: i64) -> Result<time::OffsetDateTime, String> {
    time::OffsetDateTime::from_unix_timestamp(unix).map_err(|e| e.to_string())
}

fn dn(name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn
}

/// The TLS stack's crypto: ring. rustls marks it deprecated because it has
/// no post-quantum key exchange; aws-lc-rs has, but needs a build spike for
/// the musl release targets first (OI-126). The leg to GitHub is the one
/// that matters, and its token expires with the job.
#[must_use]
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl JobCa {
    /// A new CA for GitHub's hosts, valid from `now` (Unix seconds) for
    /// [`VALID_FOR_S`].
    ///
    /// # Errors
    /// Key generation or signing failed.
    pub fn new(now: i64, run: &str) -> Result<Self, String> {
        Self::with_hosts(now, run, &[])
    }

    /// As [`JobCa::new`], also for `extra` (the job's OIDC token host).
    ///
    /// # Errors
    /// Key generation or signing failed.
    pub fn with_hosts(now: i64, run: &str, extra: &[String]) -> Result<Self, String> {
        let hosts: Vec<String> = github::HOSTS
            .iter()
            .map(|h| (*h).to_owned())
            .chain(extra.iter().map(|h| h.to_ascii_lowercase()))
            .collect();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
        let mut p = CertificateParams::default();
        p.distinguished_name = dn(&format!("Clampd job CA ({run}, this job only)"));
        p.not_before = at(now - SKEW_S)?;
        p.not_after = at(now + VALID_FOR_S)?;
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.name_constraints = Some(NameConstraints {
            permitted_subtrees: hosts
                .iter()
                .map(|h| GeneralSubtree::DnsName(h.clone()))
                .collect(),
            excluded_subtrees: Vec::new(),
        });
        let cert = p.self_signed(&key).map_err(|e| e.to_string())?;
        Ok(Self {
            pem: cert.pem(),
            der: cert.der().clone(),
            issuer: Issuer::new(p, key),
            hosts,
            from: now,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// The CA certificate, PEM.
    #[must_use]
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// The CA certificate, DER.
    #[must_use]
    pub fn der(&self) -> &CertificateDer<'static> {
        &self.der
    }

    /// The TLS server configuration for one of its hosts (HTTP/1.1 only),
    /// made once per host. `None` for any other name: the CA never signs
    /// one.
    #[must_use]
    pub fn server_config(&self, host: &str) -> Option<Arc<ServerConfig>> {
        let host = host.to_ascii_lowercase();
        if !self.hosts.contains(&host) {
            return None;
        }
        let mut leaves = self.leaves.lock().ok()?;
        if let Some(c) = leaves.get(&host) {
            return Some(Arc::clone(c));
        }
        let config = Arc::new(self.leaf(&host).ok()?);
        leaves.insert(host, Arc::clone(&config));
        Some(config)
    }

    fn leaf(&self, host: &str) -> Result<ServerConfig, String> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
        let mut p = CertificateParams::new(vec![host.to_owned()]).map_err(|e| e.to_string())?;
        p.distinguished_name = dn(host);
        p.not_before = at(self.from - SKEW_S)?;
        p.not_after = at(self.from + VALID_FOR_S)?;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // Python's ssl refuses a leaf without these (spike S8b).
        p.use_authority_key_identifier_extension = true;
        let cert = p.signed_by(&key, &self.issuer).map_err(|e| e.to_string())?;
        let chain = vec![cert.der().clone(), self.der.clone()];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| e.to_string())?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }

    #[cfg(test)]
    fn leaf_for_any(&self, host: &str) -> ServerConfig {
        self.leaf(host).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 2026-12-23: in the past for these tests.
    const NOW: i64 = 1_798_000_000;

    fn client(ca: &JobCa) -> tokio_rustls::TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let mut c = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        tokio_rustls::TlsConnector::from(Arc::new(c))
    }

    /// A handshake for `name` against `server`; the bytes the client read.
    async fn handshake(
        ca: &JobCa,
        server: Arc<ServerConfig>,
        name: &str,
    ) -> Result<Vec<u8>, String> {
        let (a, b) = tokio::io::duplex(1 << 16);
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let srv = tokio::spawn(async move {
            if let Ok(mut s) = acceptor.accept(b).await {
                let _ = s.write_all(b"hello").await;
                let _ = s.shutdown().await;
            }
        });
        let name = ServerName::try_from(name.to_owned()).map_err(|e| e.to_string())?;
        let mut s = client(ca)
            .connect(name, a)
            .await
            .map_err(|e| e.to_string())?;
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got).await;
        let _ = srv.await;
        Ok(got)
    }

    #[tokio::test]
    async fn a_client_trusting_the_job_ca_reaches_githubs_hosts() {
        let ca = JobCa::new(time::OffsetDateTime::now_utc().unix_timestamp(), "o/r#1.1").unwrap();
        assert!(ca.pem().starts_with("-----BEGIN CERTIFICATE-----"));
        for host in github::HOSTS {
            let cfg = ca.server_config(host).unwrap();
            assert_eq!(handshake(&ca, cfg, host).await.unwrap(), b"hello", "{host}");
        }
        // Cached per host.
        let a = ca.server_config("api.github.com").unwrap();
        assert!(Arc::ptr_eq(
            &a,
            &ca.server_config("API.GitHub.com").unwrap()
        ));
    }

    #[tokio::test]
    async fn the_ca_signs_nothing_else_and_its_constraints_hold() {
        let ca = JobCa::new(time::OffsetDateTime::now_utc().unix_timestamp(), "o/r#1.1").unwrap();
        for host in ["example.com", "gist.github.com", "github.com.evil.example"] {
            assert!(ca.server_config(host).is_none(), "{host}");
        }
        // Even a leaf it was made to sign for another name fails at the
        // client: the CA is name-constrained to GitHub's hosts.
        let forged = Arc::new(ca.leaf_for_any("example.com"));
        let err = handshake(&ca, forged, "example.com").await.unwrap_err();
        assert!(
            err.to_lowercase().contains("name") || err.contains("Constraint"),
            "{err}"
        );
        // A GitHub leaf does not pass for another name.
        let gh = ca.server_config("github.com").unwrap();
        assert!(handshake(&ca, gh, "api.github.com").await.is_err());
    }

    #[tokio::test]
    async fn the_ca_signs_the_token_host_only_when_made_for_it() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let host = "run-actions-2-azure-eastus.actions.githubusercontent.com";
        assert!(
            JobCa::new(now, "o/r#1.1")
                .unwrap()
                .server_config(host)
                .is_none()
        );
        let ca = JobCa::with_hosts(now, "o/r#1.1", &[host.to_owned()]).unwrap();
        let cfg = ca.server_config(host).unwrap();
        assert_eq!(handshake(&ca, cfg, host).await.unwrap(), b"hello");
        // Its siblings are not covered.
        assert!(
            ca.server_config("results-receiver.actions.githubusercontent.com")
                .is_none()
        );
        let forged = Arc::new(ca.leaf_for_any("results-receiver.actions.githubusercontent.com"));
        assert!(
            handshake(
                &ca,
                forged,
                "results-receiver.actions.githubusercontent.com"
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn the_ca_expires() {
        let ca = JobCa::new(NOW, "o/r#1.1").unwrap();
        let cfg = ca.server_config("api.github.com").unwrap();
        // Made days ago, valid for 7 hours: expired.
        let err = handshake(&ca, cfg, "api.github.com").await.unwrap_err();
        assert!(err.to_lowercase().contains("expired"), "{err}");
    }

    #[test]
    fn the_key_never_prints() {
        let ca = JobCa::new(NOW, "o/r#1.1").unwrap();
        let shown = format!("{ca:?}");
        assert!(
            !shown.contains("PRIVATE") && shown.starts_with("JobCa"),
            "{shown}"
        );
    }
}
