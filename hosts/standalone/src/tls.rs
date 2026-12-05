//! TLS material (host-standalone.md §2, §4): PEM files, or a development
//! certificate pinned through WebTransport `serverCertificateHashes`.
//!
//! One certificate serves both listeners: QUIC for WebTransport, and TLS over
//! TCP for HTTPS + WebSocket.

use std::path::PathBuf;
use std::sync::Arc;

use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use wtransport::Identity;

/// Largest validity period of a development certificate: the WebTransport
/// `serverCertificateHashes` limit (host-standalone.md §2).
pub const DEV_CERT_MAX_DAYS: u32 = 14;

/// Subject alternative names every development certificate carries.
pub const DEV_CERT_SANS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// Where the relay's certificate comes from.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub enum TlsSource {
    /// No certificate: WebTransport is unavailable, and the WebSocket
    /// listener must run as plain HTTP behind a TLS-terminating proxy
    /// (host-standalone.md §4).
    #[default]
    None,
    /// A PEM certificate chain and private key.
    Pem {
        /// Certificate chain, leaf first.
        cert: PathBuf,
        /// PKCS#8, PKCS#1 or SEC1 private key.
        key: PathBuf,
    },
    /// A fresh self-signed ECDSA P-256 certificate, valid for 14 days, for
    /// [`DEV_CERT_SANS`] plus these extra names.
    DevCert {
        /// Extra DNS names or IP addresses.
        extra_sans: Vec<String>,
    },
}

/// Why TLS material could not be loaded.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TlsError {
    /// A PEM file could not be read or parsed.
    #[error("loading PEM files: {0}")]
    Pem(String),
    /// The self-signed certificate could not be generated.
    #[error("generating the development certificate: {0}")]
    DevCert(String),
    /// The certificate chain is empty.
    #[error("the certificate chain is empty")]
    EmptyChain,
    /// rustls rejected the certificate or key.
    #[error("TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
}

/// A loaded certificate and key.
#[derive(Debug)]
pub struct TlsMaterial {
    /// The WebTransport identity.
    pub identity: Identity,
    /// DER of the leaf certificate.
    pub cert_der: Vec<u8>,
    /// SHA-256 of the leaf certificate's DER: the value for WebTransport
    /// `serverCertificateHashes`.
    pub cert_hash: [u8; 32],
    /// Whether this is a self-signed development certificate.
    pub dev: bool,
}

impl TlsMaterial {
    /// Loads the material `source` names; `Ok(None)` for [`TlsSource::None`].
    pub async fn load(source: &TlsSource) -> Result<Option<TlsMaterial>, TlsError> {
        let (identity, dev) = match source {
            TlsSource::None => return Ok(None),
            TlsSource::Pem { cert, key } => (Identity::load_pemfiles(cert, key).await.map_err(|e| TlsError::Pem(e.to_string()))?, false),
            TlsSource::DevCert { extra_sans } => (dev_identity(extra_sans)?, true),
        };
        let leaf = identity.certificate_chain().as_slice().first().ok_or(TlsError::EmptyChain)?;
        let cert_der = leaf.der().to_vec();
        let cert_hash = *leaf.hash().as_ref();
        Ok(Some(TlsMaterial { identity, cert_der, cert_hash, dev }))
    }

    /// A rustls server configuration for the HTTPS + WebSocket listener:
    /// HTTP/1.1 only, since WebSocket upgrades need it.
    pub fn rustls_config(&self) -> Result<Arc<rustls::ServerConfig>, TlsError> {
        let chain: Vec<CertificateDer<'static>> =
            self.identity.certificate_chain().as_slice().iter().map(|c| CertificateDer::from(c.der().to_vec())).collect();
        let key = PrivateKeyDer::try_from(self.identity.private_key().secret_der().to_vec()).map_err(|e| TlsError::Pem(e.to_string()))?;
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

/// A self-signed ECDSA P-256 identity valid for 14 days (W3C WebTransport
/// `serverCertificateHashes` rules; host-standalone.md §2).
fn dev_identity(extra_sans: &[String]) -> Result<Identity, TlsError> {
    let sans: Vec<&str> = DEV_CERT_SANS.iter().copied().chain(extra_sans.iter().map(String::as_str)).collect();
    Identity::self_signed_builder()
        .subject_alt_names(sans)
        .from_now_utc()
        .validity_days(DEV_CERT_MAX_DAYS)
        .build()
        .map_err(|e| TlsError::DevCert(e.to_string()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use siggy_proto::hash::sha256;

    #[tokio::test]
    async fn dev_cert() {
        let m = TlsMaterial::load(&TlsSource::DevCert { extra_sans: vec!["relay.test".into()] }).await.unwrap().unwrap();
        assert!(m.dev);
        assert_eq!(m.cert_hash, sha256(&m.cert_der));
        m.rustls_config().unwrap();
    }

    #[tokio::test]
    async fn none_and_missing_files() {
        assert!(TlsMaterial::load(&TlsSource::None).await.unwrap().is_none());
        let err = TlsMaterial::load(&TlsSource::Pem { cert: "/nonexistent/c.pem".into(), key: "/nonexistent/k.pem".into() }).await;
        assert!(matches!(err, Err(TlsError::Pem(_))));
    }

    #[tokio::test]
    async fn pem_round_trip() {
        let m = TlsMaterial::load(&TlsSource::DevCert { extra_sans: vec![] }).await.unwrap().unwrap();
        let dir = std::env::temp_dir().join(format!("siggy-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (c, k) = (dir.join("cert.pem"), dir.join("key.pem"));
        m.identity.certificate_chain().store_pemfile(&c).await.unwrap();
        m.identity.private_key().store_secret_pemfile(&k).await.unwrap();
        let loaded = TlsMaterial::load(&TlsSource::Pem { cert: c, key: k }).await.unwrap().unwrap();
        assert!(!loaded.dev);
        assert_eq!(loaded.cert_hash, m.cert_hash);
        loaded.rustls_config().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bad_sans_rejected() {
        assert!(matches!(dev_identity(&["❤".into()]), Err(TlsError::DevCert(_))));
    }
}
