use crate::error::ProxyError;
use aegis_config::{ClientAuthMode, DownstreamTlsConfig, UpstreamTlsConfig};
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, InconsistentKeys, RootCertStore,
    ServerConfig, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use x509_parser::prelude::*;

#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[allow(deprecated)]
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[derive(Debug, Clone)]
pub struct ClientCertIdentity {
    pub subject: String,
    pub common_name: Option<String>,
    pub sha256_fingerprint: String,
}

pub fn extract_client_identity(certs: &[CertificateDer<'_>]) -> Option<ClientCertIdentity> {
    let leaf = certs.first()?;
    let mut hasher = Sha256::new();
    hasher.update(leaf.as_ref());
    let digest = hasher.finalize();
    let fingerprint = hex_lower(&digest);

    let (_, parsed) = X509Certificate::from_der(leaf.as_ref()).ok()?;
    let subject = parsed.subject().to_string();
    let common_name = parsed
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(ToOwned::to_owned);

    Some(ClientCertIdentity {
        subject,
        common_name,
        sha256_fingerprint: fingerprint,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[derive(Debug)]
pub struct DynamicCertResolver {
    current: ArcSwap<CertifiedKey>,
}

impl DynamicCertResolver {
    pub fn new(key: CertifiedKey) -> Self {
        Self {
            current: ArcSwap::from_pointee(key),
        }
    }

    pub fn update(&self, key: CertifiedKey) {
        self.current.store(Arc::new(key));
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.load_full())
    }
}

enum ClientVerifierState {
    Disabled,
    Active(Arc<dyn ClientCertVerifier>),
}

impl fmt::Debug for ClientVerifierState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => write!(f, "Disabled"),
            Self::Active(_) => write!(f, "Active"),
        }
    }
}

#[derive(Debug)]
pub struct DynamicClientCertVerifier {
    state: ArcSwap<ClientVerifierState>,
}

impl DynamicClientCertVerifier {
    fn new(state: ClientVerifierState) -> Self {
        Self {
            state: ArcSwap::from_pointee(state),
        }
    }

    fn update(&self, state: ClientVerifierState) {
        self.state.store(Arc::new(state));
    }
}

impl ClientCertVerifier for DynamicClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // Returning empty avoids holding a borrow across ArcSwap. Clients configured
        // with a client certificate still send it on TLS 1.2/1.3 CertificateRequest.
        &[]
    }

    fn offer_client_auth(&self) -> bool {
        matches!(&**self.state.load(), ClientVerifierState::Active(_))
    }

    fn client_auth_mandatory(&self) -> bool {
        match &**self.state.load() {
            ClientVerifierState::Disabled => false,
            ClientVerifierState::Active(v) => v.client_auth_mandatory(),
        }
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let state = self.state.load_full();
        match &*state {
            ClientVerifierState::Disabled => Ok(ClientCertVerified::assertion()),
            ClientVerifierState::Active(v) => v.verify_client_cert(end_entity, intermediates, now),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let state = self.state.load_full();
        match &*state {
            ClientVerifierState::Disabled => Ok(HandshakeSignatureValid::assertion()),
            ClientVerifierState::Active(v) => v.verify_tls12_signature(message, cert, dss),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let state = self.state.load_full();
        match &*state {
            ClientVerifierState::Disabled => Ok(HandshakeSignatureValid::assertion()),
            ClientVerifierState::Active(v) => v.verify_tls13_signature(message, cert, dss),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let state = self.state.load_full();
        match &*state {
            ClientVerifierState::Disabled => ring_provider()
                .signature_verification_algorithms
                .supported_schemes(),
            ClientVerifierState::Active(v) => v.supported_verify_schemes(),
        }
    }
}

/// What decides whether a client certificate is accepted.
#[derive(PartialEq, Eq)]
struct ClientAuthRules {
    mode: ClientAuthMode,
    /// Sorted, because their order has no meaning.
    ca_certs: Vec<CertificateDer<'static>>,
}

/// Manages lock-free hot-reloadable TLS & mTLS credentials shared by both TCP (H1/H2)
/// and QUIC (HTTP/3) listeners.
pub struct DynamicTlsManager {
    cert_resolver: Arc<DynamicCertResolver>,
    client_verifier: Arc<DynamicClientCertVerifier>,
    client_auth_rules: Mutex<ClientAuthRules>,
    tcp_config: Arc<ArcSwap<ServerConfig>>,
    forward_client_cert_headers: ArcSwap<bool>,
}

/// Fully validated credentials that have not been made active yet.
pub struct PreparedTls {
    certified_key: CertifiedKey,
    forward_client_cert_headers: bool,
    /// Only if the rules differ from the active ones.
    client_auth: Option<PreparedClientAuth>,
}

/// New rules for client certificates. A resumed session skips the certificate check, so
/// they come with new server configs, which do not know the sessions of the old ones.
struct PreparedClientAuth {
    rules: ClientAuthRules,
    verifier_state: ClientVerifierState,
    tcp_config: Arc<ServerConfig>,
    quic_config: quinn::ServerConfig,
}

impl DynamicTlsManager {
    pub fn from_config(cfg: &DownstreamTlsConfig) -> Result<Self, ProxyError> {
        install_crypto_provider();
        let certified_key = load_certified_key(&cfg.cert_path, &cfg.key_path)?;
        let (rules, verifier_state) = build_client_verifier_state(cfg)?;
        let cert_resolver = Arc::new(DynamicCertResolver::new(certified_key));
        let client_verifier = Arc::new(DynamicClientCertVerifier::new(verifier_state));
        let tcp_config = build_tcp_server_config(&client_verifier, &cert_resolver)?;
        Ok(Self {
            cert_resolver,
            client_verifier,
            client_auth_rules: Mutex::new(rules),
            tcp_config: Arc::new(ArcSwap::new(tcp_config)),
            forward_client_cert_headers: ArcSwap::from_pointee(cfg.forward_client_cert_headers),
        })
    }

    pub fn forward_client_cert_headers(&self) -> bool {
        **self.forward_client_cert_headers.load()
    }

    /// Loads and validates all new cert/key/CA files without touching active state.
    pub fn prepare(&self, cfg: &DownstreamTlsConfig) -> Result<PreparedTls, ProxyError> {
        let certified_key = load_certified_key(&cfg.cert_path, &cfg.key_path)?;
        let (rules, verifier_state) = build_client_verifier_state(cfg)?;
        let client_auth = if rules == *self.client_auth_rules.lock() {
            None
        } else {
            Some(PreparedClientAuth {
                rules,
                verifier_state,
                tcp_config: build_tcp_server_config(&self.client_verifier, &self.cert_resolver)?,
                quic_config: self.build_quic_server_config()?,
            })
        };
        Ok(PreparedTls {
            certified_key,
            forward_client_cert_headers: cfg.forward_client_cert_headers,
            client_auth,
        })
    }

    /// Makes prepared credentials active. Cannot fail. Returns the config for the QUIC
    /// listener if it needs a new one.
    pub fn commit(&self, prepared: PreparedTls) -> Option<quinn::ServerConfig> {
        self.cert_resolver.update(prepared.certified_key);
        self.forward_client_cert_headers
            .store(Arc::new(prepared.forward_client_cert_headers));
        let new = prepared.client_auth?;
        // First, so that no session of the new config was accepted under the old rules.
        self.client_verifier.update(new.verifier_state);
        self.tcp_config.store(new.tcp_config);
        *self.client_auth_rules.lock() = new.rules;
        Some(new.quic_config)
    }

    /// The config for the TCP listener, to be read anew for each connection.
    pub fn tcp_server_config(&self) -> Arc<ArcSwap<ServerConfig>> {
        Arc::clone(&self.tcp_config)
    }

    pub fn build_quic_server_config(&self) -> Result<quinn::ServerConfig, ProxyError> {
        let mut tls_cfg = ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| ProxyError::Tls(format!("TLS protocol version error: {e}")))?
            .with_client_cert_verifier(
                Arc::clone(&self.client_verifier) as Arc<dyn ClientCertVerifier>
            )
            .with_cert_resolver(Arc::clone(&self.cert_resolver) as Arc<dyn ResolvesServerCert>);
        tls_cfg.max_early_data_size = 0;
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

        let quic_crypto = QuicServerConfig::try_from(tls_cfg)
            .map_err(|e| ProxyError::Tls(format!("QUIC TLS config error: {e}")))?;
        Ok(quinn::ServerConfig::with_crypto(Arc::new(quic_crypto)))
    }
}

fn build_tcp_server_config(
    client_verifier: &Arc<DynamicClientCertVerifier>,
    cert_resolver: &Arc<DynamicCertResolver>,
) -> Result<Arc<ServerConfig>, ProxyError> {
    let mut cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(format!("TLS protocol version error: {e}")))?
        .with_client_cert_verifier(Arc::clone(client_verifier) as Arc<dyn ClientCertVerifier>)
        .with_cert_resolver(Arc::clone(cert_resolver) as Arc<dyn ResolvesServerCert>);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn build_client_verifier_state(
    cfg: &DownstreamTlsConfig,
) -> Result<(ClientAuthRules, ClientVerifierState), ProxyError> {
    let mut rules = ClientAuthRules {
        mode: cfg.client_auth,
        ca_certs: Vec::new(),
    };
    if cfg.client_auth == ClientAuthMode::Off {
        return Ok((rules, ClientVerifierState::Disabled));
    }
    let ca_path = cfg.client_ca_path.as_ref().ok_or_else(|| {
        ProxyError::Tls("client_ca_path required for mTLS client verification".to_string())
    })?;
    rules.ca_certs = load_certs(ca_path)?;
    let roots = root_store(rules.ca_certs.clone(), ca_path)?;
    rules.ca_certs.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
    let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), ring_provider());
    let builder = if cfg.client_auth == ClientAuthMode::Optional {
        builder.allow_unauthenticated()
    } else {
        builder
    };
    let verifier = builder
        .build()
        .map_err(|e| ProxyError::Tls(format!("failed to build client cert verifier: {e}")))?;
    Ok((rules, ClientVerifierState::Active(verifier)))
}

pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, ProxyError> {
    let raw = std::fs::read(path)
        .map_err(|e| ProxyError::Tls(format!("failed to open cert {}: {e}", path.display())))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&raw)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ProxyError::Tls(format!("failed to parse cert {}: {e}", path.display())))?;
    if certs.is_empty() {
        return Err(ProxyError::Tls(format!(
            "no certificates found in {}",
            path.display()
        )));
    }
    Ok(certs)
}

pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, ProxyError> {
    let raw = std::fs::read(path)
        .map_err(|e| ProxyError::Tls(format!("failed to open key {}: {e}", path.display())))?;
    PrivateKeyDer::from_pem_slice(&raw).map_err(|e| {
        ProxyError::Tls(match e {
            pem::Error::NoItemsFound => format!("no private key found in {}", path.display()),
            e => format!("failed to parse key {}: {e}", path.display()),
        })
    })
}

pub fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<CertifiedKey, ProxyError> {
    let certs = load_certs(cert_path)?;
    let key_der = load_private_key(key_path)?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der).map_err(|e| {
        ProxyError::Tls(format!(
            "unsupported private key {}: {e}",
            key_path.display()
        ))
    })?;
    let certified_key = CertifiedKey::new(certs, signing_key);
    match certified_key.keys_match() {
        // `Unknown` means that this kind of key cannot be checked.
        Ok(()) | Err(rustls::Error::InconsistentKeys(InconsistentKeys::Unknown)) => {
            Ok(certified_key)
        }
        Err(rustls::Error::InconsistentKeys(_)) => Err(ProxyError::Tls(format!(
            "certificate {} does not belong to private key {}",
            cert_path.display(),
            key_path.display()
        ))),
        Err(e) => Err(ProxyError::Tls(format!(
            "invalid cert {}: {e}",
            cert_path.display()
        ))),
    }
}

pub fn load_root_store(ca_path: &Path) -> Result<RootCertStore, ProxyError> {
    root_store(load_certs(ca_path)?, ca_path)
}

fn root_store(
    certs: Vec<CertificateDer<'static>>,
    ca_path: &Path,
) -> Result<RootCertStore, ProxyError> {
    let mut store = RootCertStore::empty();
    for cert in certs {
        store
            .add(cert)
            .map_err(|e| ProxyError::Tls(format!("invalid CA cert {}: {e}", ca_path.display())))?;
    }
    Ok(store)
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_upstream_client_config(
    cfg: Option<&UpstreamTlsConfig>,
) -> Result<ClientConfig, ProxyError> {
    install_crypto_provider();
    let builder = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| ProxyError::Tls(format!("TLS protocol version error: {e}")))?;

    let Some(tls) = cfg else {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let client_cfg = builder.with_root_certificates(roots).with_no_client_auth();
        return Ok(client_cfg);
    };

    let want_auth = match (&tls.client_cert_path, &tls.client_key_path) {
        (Some(c), Some(k)) => Some((load_certs(c)?, load_private_key(k)?)),
        _ => None,
    };

    let client_cfg = if tls.insecure_skip_verify {
        let danger = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification));
        if let Some((certs, key)) = want_auth {
            danger
                .with_client_auth_cert(certs, key)
                .map_err(|e| ProxyError::Tls(format!("invalid upstream client cert: {e}")))?
        } else {
            danger.with_no_client_auth()
        }
    } else {
        let roots = match &tls.ca_path {
            Some(ca_path) => load_root_store(ca_path)?,
            None => RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        };
        let with_roots = builder.with_root_certificates(roots);
        if let Some((certs, key)) = want_auth {
            with_roots
                .with_client_auth_cert(certs, key)
                .map_err(|e| ProxyError::Tls(format!("invalid upstream client cert: {e}")))?
        } else {
            with_roots.with_no_client_auth()
        }
    };

    Ok(client_cfg)
}
