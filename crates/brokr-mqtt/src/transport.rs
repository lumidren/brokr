//! TCP and TLS transports with a recording certificate verifier.
//!
//! The verifier runs the normal WebPKI checks but does not abort the handshake when they fail:
//! it records the server chain and the verification error so the auditor can report on an
//! expired or mismatched certificate instead of only saying "handshake failed". Callers decide
//! whether credentials may be sent over such a connection.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::Error;

pub async fn tcp(host: &str, port: u16, wait: Duration) -> Result<TcpStream, Error> {
    let s = timeout(wait, TcpStream::connect((host, port)))
        .await
        .map_err(|_| Error::Timeout(format!("TCP connect to {host}:{port}")))?
        .map_err(Error::Io)?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

/// Why WebPKI rejected the server certificate, in the categories the auditor reports on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertProblem {
    Expired,
    NotYetValid,
    NameMismatch,
    UnknownIssuer,
    Other(String),
}

impl std::fmt::Display for CertProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CertProblem::Expired => write!(f, "certificate expired"),
            CertProblem::NotYetValid => write!(f, "certificate not yet valid"),
            CertProblem::NameMismatch => write!(f, "certificate not valid for the requested host name"),
            CertProblem::UnknownIssuer => write!(f, "certificate not issued by a trusted CA"),
            CertProblem::Other(s) => write!(f, "{s}"),
        }
    }
}

fn classify(e: &rustls::Error) -> CertProblem {
    match e {
        rustls::Error::InvalidCertificate(c) => match c {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => CertProblem::Expired,
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => CertProblem::NotYetValid,
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                CertProblem::NameMismatch
            }
            CertificateError::UnknownIssuer => CertProblem::UnknownIssuer,
            other => CertProblem::Other(format!("{other:?}")),
        },
        other => CertProblem::Other(other.to_string()),
    }
}

/// What one TLS handshake revealed.
#[derive(Debug, Clone, Default)]
pub struct HandshakeInfo {
    /// Server chain as sent, leaf first (DER).
    pub chain: Vec<Vec<u8>>,
    /// All problems WebPKI found; empty means the chain verified for the requested name.
    pub problems: Vec<CertProblem>,
    pub protocol: Option<String>,
    pub cipher: Option<String>,
    pub alpn: Option<Vec<u8>>,
    /// The server sent a CertificateRequest.
    pub client_cert_requested: bool,
    /// A client certificate was available and offered.
    pub client_cert_sent: bool,
}

impl HandshakeInfo {
    pub fn verified(&self) -> bool {
        self.problems.is_empty() && !self.chain.is_empty()
    }
}

#[derive(Debug, Default)]
struct Record {
    chain: Vec<Vec<u8>>,
    problems: Vec<CertProblem>,
    requested: bool,
    sent: bool,
}

#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    record: Arc<Mutex<Record>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // WebPKI stops at the first error; brokr-core re-checks validity dates and names on the
        // parsed leaf so that, for example, an expired certificate for the wrong host reports both.
        let mut problems = Vec::new();
        if let Err(e) = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
            problems.push(classify(&e));
        }
        let mut rec = self.record.lock().unwrap_or_else(|p| p.into_inner());
        rec.chain = std::iter::once(end_entity).chain(intermediates.iter()).map(|c| c.as_ref().to_vec()).collect();
        rec.problems = problems;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct RecordingClientCert {
    key: Option<Arc<CertifiedKey>>,
    record: Arc<Mutex<Record>>,
}

impl ResolvesClientCert for RecordingClientCert {
    fn resolve(&self, _hints: &[&[u8]], _schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let mut rec = self.record.lock().unwrap_or_else(|p| p.into_inner());
        rec.requested = true;
        rec.sent = self.key.is_some();
        self.key.clone()
    }

    fn has_certs(&self) -> bool {
        // Always true so rustls asks the resolver, which is how a CertificateRequest is observed.
        true
    }
}

/// TLS settings for one connection.
#[derive(Clone, Default)]
pub struct TlsSettings {
    /// Extra trust anchors (PEM `--ca`). When empty, the Mozilla roots are used.
    pub ca: Vec<CertificateDer<'static>>,
    pub client_chain: Vec<CertificateDer<'static>>,
    pub client_key: Option<Arc<PrivateKeyDer<'static>>>,
    pub server_name: String,
    pub alpn: Vec<Vec<u8>>,
}

impl std::fmt::Debug for TlsSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsSettings")
            .field("ca", &self.ca.len())
            .field("client_cert", &!self.client_chain.is_empty())
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl TlsSettings {
    /// Same settings without the client certificate (for the "is mTLS enforced" probe).
    pub fn without_client_cert(&self) -> Self {
        Self { client_chain: Vec::new(), client_key: None, ..self.clone() }
    }
}

pub fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;

/// Run a TLS handshake over `tcp`. The handshake succeeds even when the server certificate does
/// not verify; inspect [`HandshakeInfo::problems`]. The returned info is filled as far as the
/// handshake got, also when it failed (for example a chain seen before a client-certificate
/// alert).
pub async fn tls(tcp: TcpStream, settings: &TlsSettings, wait: Duration) -> (Result<TlsStream, Error>, HandshakeInfo) {
    let record = Arc::new(Mutex::new(Record::default()));
    let res = tls_inner(tcp, settings, wait, record.clone()).await;
    let rec = record.lock().unwrap_or_else(|p| p.into_inner());
    let mut info = HandshakeInfo {
        chain: rec.chain.clone(),
        problems: rec.problems.clone(),
        client_cert_requested: rec.requested,
        client_cert_sent: rec.sent,
        ..HandshakeInfo::default()
    };
    drop(rec);
    if let Ok(stream) = &res {
        let (_, conn) = stream.get_ref();
        info.protocol = conn.protocol_version().map(|v| format!("{v:?}"));
        info.cipher = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite()));
        info.alpn = conn.alpn_protocol().map(|a| a.to_vec());
    }
    (res, info)
}

async fn tls_inner(
    tcp: TcpStream,
    settings: &TlsSettings,
    wait: Duration,
    record: Arc<Mutex<Record>>,
) -> Result<TlsStream, Error> {
    let provider = ring_provider();
    let mut roots = RootCertStore::empty();
    if settings.ca.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    } else {
        for c in &settings.ca {
            roots.add(c.clone()).map_err(|e| Error::Config(format!("CA certificate rejected: {e}")))?;
        }
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| Error::Config(format!("verifier: {e}")))?;
    let verifier = Arc::new(RecordingVerifier { inner, record: record.clone() });

    let key = match (&settings.client_key, settings.client_chain.is_empty()) {
        (Some(k), false) => {
            let signer = provider
                .key_provider
                .load_private_key(k.as_ref().clone_key())
                .map_err(|e| Error::Config(format!("client key: {e}")))?;
            Some(Arc::new(CertifiedKey::new(settings.client_chain.clone(), signer)))
        }
        _ => None,
    };
    let resolver = Arc::new(RecordingClientCert { key, record: record.clone() });

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| Error::Config(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(resolver);
    cfg.alpn_protocols = settings.alpn.clone();
    let connector = TlsConnector::from(Arc::new(cfg));
    let name = ServerName::try_from(settings.server_name.clone())
        .map_err(|_| Error::Config(format!("invalid server name {:?}", settings.server_name)))?;
    timeout(wait, connector.connect(name, tcp))
        .await
        .map_err(|_| Error::Timeout("TLS handshake".into()))?
        .map_err(|e| Error::Tls(e.to_string()))
}
