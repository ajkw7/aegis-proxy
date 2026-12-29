use crate::error::GatewayError;
use crate::model::Secret;
use aegis_config::{ClusterConfig, ProxyConfig, RouteConfig};
use rustls::InconsistentKeys;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

/// What the Gateway API resources of a Kubernetes cluster add to the config of the proxy.
#[derive(Debug, Clone, Default)]
pub struct GatewayOverlay {
    pub clusters: Vec<ClusterConfig>,
    pub routes: Vec<RouteConfig>,
    /// Kept apart from the config, which can be displayed.
    pub certificates: Vec<GatewayCertificate>,
}

impl GatewayOverlay {
    /// Puts the overlay in front of a config, whose routes come second.
    pub fn merged_into(&self, base: &ProxyConfig) -> ProxyConfig {
        let mut merged = base.clone();

        let mut names: BTreeSet<&str> = BTreeSet::new();
        merged.clusters = self
            .clusters
            .iter()
            .chain(&base.clusters)
            .filter(|cluster| names.insert(&cluster.name))
            .cloned()
            .collect();

        let mut names: BTreeSet<&str> = BTreeSet::new();
        merged.routes = self
            .routes
            .iter()
            .chain(&base.routes)
            .filter(|route| names.insert(&route.name))
            .cloned()
            .collect();
        merged
    }
}

/// Certificate of an HTTPS listener.
#[derive(Clone)]
pub struct GatewayCertificate {
    /// The listener's host name, which can start with `*.`. `None` stands for all names.
    pub hostname: Option<String>,
    pub key: Arc<CertifiedKey>,
}

impl fmt::Debug for GatewayCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayCertificate")
            .field("hostname", &self.hostname)
            .finish_non_exhaustive()
    }
}

impl PartialEq for GatewayCertificate {
    /// The key belongs to the certificate, so it need not be compared.
    fn eq(&self, other: &Self) -> bool {
        self.hostname == other.hostname && self.key.cert == other.key.cert
    }
}

/// Reads `tls.crt` and `tls.key`. The errors never quote the data.
pub fn load_certified_key(secret: &Secret) -> Result<Arc<CertifiedKey>, GatewayError> {
    let fail = |problem: &str| GatewayError::Tls(problem.to_string());
    let (cert_pem, key_pem) = secret.decoded_tls_pair()?;
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| fail("tls.crt is not valid PEM"))?;
    if certs.is_empty() {
        return Err(fail("tls.crt has no certificate"));
    }
    let key =
        PrivateKeyDer::from_pem_slice(&key_pem).map_err(|_| fail("tls.key has no valid key"))?;
    let key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| fail("tls.key is of an unsupported type"))?;
    let certified_key = CertifiedKey::new(certs, key);
    match certified_key.keys_match() {
        // `Unknown` means that this kind of key cannot be checked.
        Ok(()) | Err(rustls::Error::InconsistentKeys(InconsistentKeys::Unknown)) => {
            Ok(Arc::new(certified_key))
        }
        Err(rustls::Error::InconsistentKeys(_)) => Err(fail("tls.crt does not belong to tls.key")),
        Err(_) => Err(fail("tls.crt is not a valid certificate")),
    }
}
