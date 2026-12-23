pub mod workload_api;

use crate::error::ProxyError;
use aegis_config::validate_spiffe_id;
use rustls::InconsistentKeys;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use x509_parser::prelude::*;

pub use workload_api::{
    RawFederatedBundle, RawX509Svid, RawX509SvidResponse, SpiffeSource, WorkloadApiEndpoint,
    decode_x509_svid_response, encode_x509_svid_response,
};

/// A validated SPIFFE ID (`spiffe://<trust-domain>[/<path>]`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpiffeId {
    raw: String,
    trust_domain_end: usize,
}

impl SpiffeId {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (trust_domain, _) = validate_spiffe_id(raw)?;
        let trust_domain_end = "spiffe://".len() + trust_domain.len();
        Ok(Self {
            raw: raw.to_string(),
            trust_domain_end,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn into_string(self) -> String {
        self.raw
    }

    pub fn trust_domain(&self) -> &str {
        &self.raw["spiffe://".len()..self.trust_domain_end]
    }

    pub fn path(&self) -> &str {
        &self.raw[self.trust_domain_end..]
    }
}

/// Authorization policy matching exact SPIFFE IDs and/or trust domains.
/// An empty policy allows any SPIFFE ID whose trust bundle verifies the chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpiffePolicy {
    allowed_spiffe_ids: HashSet<String>,
    allowed_trust_domains: HashSet<String>,
}

impl SpiffePolicy {
    pub fn from_lists(ids: &[String], trust_domains: &[String]) -> Self {
        Self {
            allowed_spiffe_ids: ids.iter().cloned().collect(),
            allowed_trust_domains: trust_domains.iter().cloned().collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.allowed_spiffe_ids.is_empty() && self.allowed_trust_domains.is_empty()
    }

    pub fn allows(&self, id: &SpiffeId) -> bool {
        if self.is_empty() {
            return true;
        }
        self.allowed_spiffe_ids.contains(id.as_str())
            || self.allowed_trust_domains.contains(id.trust_domain())
    }
}

/// Extracts and validates the single SPIFFE URI SAN from an X.509-SVID leaf certificate.
/// Rejects CA certificates, missing URI SANs, or certificates with more than one URI SAN.
pub fn extract_spiffe_id_from_der(der: &[u8]) -> Result<SpiffeId, String> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| format!("failed to parse X.509 certificate: {e}"))?;

    if let Ok(Some(bc)) = cert.basic_constraints()
        && bc.value.ca
    {
        return Err("X.509-SVID leaf certificate must not have CA:TRUE".to_string());
    }

    let san = cert
        .subject_alternative_name()
        .map_err(|e| format!("failed to parse Subject Alternative Name extension: {e}"))?
        .ok_or_else(|| "certificate has no Subject Alternative Name extension".to_string())?;

    let mut uri_count: usize = 0;
    let mut found_uri: Option<&str> = None;
    for name in &san.value.general_names {
        if let GeneralName::URI(uri) = name {
            uri_count += 1;
            if uri_count > 1 {
                return Err(
                    "X.509-SVID must contain exactly one URI SAN; found multiple".to_string(),
                );
            }
            found_uri = Some(uri);
        }
    }

    let uri = found_uri.ok_or_else(|| "X.509-SVID has no URI SAN".to_string())?;
    SpiffeId::parse(uri)
}

/// Atomic snapshot of the node's active X.509-SVID and trust bundles keyed by trust domain.
#[derive(Clone)]
pub struct SpiffeSnapshot {
    pub spiffe_id: SpiffeId,
    pub certified_key: Arc<CertifiedKey>,
    /// Trust domain -> DER-encoded root CA certificates, sorted for deterministic comparison.
    pub bundles: HashMap<String, Vec<CertificateDer<'static>>>,
}

impl SpiffeSnapshot {
    pub fn sorted_bundles(&self) -> Vec<(String, Vec<CertificateDer<'static>>)> {
        let mut entries: Vec<(String, Vec<CertificateDer<'static>>)> = self
            .bundles
            .iter()
            .map(|(td, certs)| (td.clone(), certs.clone()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }
}

/// Splits concatenated ASN.1 DER certificates iteratively without recursion.
pub fn split_der_certs(raw: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    if raw.is_empty() {
        return Err("DER certificate bundle is empty".to_string());
    }
    let mut certs = Vec::new();
    let mut offset = 0usize;
    while offset < raw.len() {
        let tag = raw[offset];
        if tag != 0x30 {
            return Err(format!(
                "expected DER SEQUENCE tag (0x30) at offset {offset}, got 0x{tag:02x}"
            ));
        }
        let len_start = offset + 1;
        if len_start >= raw.len() {
            return Err("truncated DER length byte".to_string());
        }
        let first_len = raw[len_start];
        let (header_len, content_len) = if first_len < 0x80 {
            (2usize, first_len as usize)
        } else if first_len == 0x80 {
            return Err("indefinite DER length is not allowed".to_string());
        } else {
            let num_bytes = (first_len & 0x7f) as usize;
            if num_bytes > 4 {
                return Err("DER certificate length exceeds supported size".to_string());
            }
            let len_end = len_start
                .checked_add(1)
                .and_then(|v| v.checked_add(num_bytes))
                .ok_or_else(|| "DER length overflow".to_string())?;
            if len_end > raw.len() {
                return Err("truncated DER long-form length".to_string());
            }
            let mut value = 0usize;
            for &b in &raw[len_start + 1..len_end] {
                value = value
                    .checked_shl(8)
                    .and_then(|v| v.checked_add(b as usize))
                    .ok_or_else(|| "DER length overflow".to_string())?;
            }
            (2 + num_bytes, value)
        };
        let end = offset
            .checked_add(header_len)
            .and_then(|v| v.checked_add(content_len))
            .ok_or_else(|| "DER certificate end offset overflow".to_string())?;
        if end > raw.len() {
            return Err("truncated DER certificate payload".to_string());
        }
        certs.push(CertificateDer::from(raw[offset..end].to_vec()));
        offset = end;
    }
    Ok(certs)
}

pub fn build_certified_key_from_der(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<CertifiedKey, ProxyError> {
    if cert_chain.is_empty() {
        return Err(ProxyError::Tls(
            "SVID certificate chain is empty".to_string(),
        ));
    }
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .map_err(|e| ProxyError::Tls(format!("unsupported SVID private key: {e}")))?;
    let certified_key = CertifiedKey::new(cert_chain, signing_key);
    match certified_key.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(InconsistentKeys::Unknown)) => {
            Ok(certified_key)
        }
        Err(rustls::Error::InconsistentKeys(_)) => Err(ProxyError::Tls(
            "SVID certificate does not match private key".to_string(),
        )),
        Err(e) => Err(ProxyError::Tls(format!("invalid SVID certificate: {e}"))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn spiffe_id_and_policy_matching() {
        let id = SpiffeId::parse("spiffe://example.org/ns/prod/sa/api").unwrap();
        assert_eq!(id.trust_domain(), "example.org");
        assert_eq!(id.path(), "/ns/prod/sa/api");
        assert_eq!(id.as_str(), "spiffe://example.org/ns/prod/sa/api");

        let empty = SpiffePolicy::default();
        assert!(empty.is_empty());
        assert!(empty.allows(&id));

        let by_id = SpiffePolicy::from_lists(&[id.as_str().to_string()], &[]);
        assert!(by_id.allows(&id));
        let other = SpiffeId::parse("spiffe://example.org/ns/prod/sa/other").unwrap();
        assert!(!by_id.allows(&other));

        let by_td = SpiffePolicy::from_lists(&[], &["example.org".to_string()]);
        assert!(by_td.allows(&other));
        let foreign = SpiffeId::parse("spiffe://other.org/ns/prod/sa/api").unwrap();
        assert!(!by_td.allows(&foreign));
    }

    #[test]
    fn split_der_certs_handles_short_and_long_forms() {
        // One short-form SEQUENCE (len 2) + one long-form SEQUENCE (len 130).
        let mut buf = vec![0x30, 0x02, 0xaa, 0xbb];
        buf.push(0x30);
        buf.push(0x81);
        buf.push(130);
        buf.extend(std::iter::repeat_n(0x42, 130));
        let certs = split_der_certs(&buf).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].as_ref().len(), 4);
        assert_eq!(certs[1].as_ref().len(), 133);

        assert!(split_der_certs(&[]).is_err());
        assert!(split_der_certs(&[0x31, 0x01, 0x00]).is_err());
        assert!(split_der_certs(&[0x30, 0x80, 0x00, 0x00]).is_err());
        assert!(split_der_certs(&[0x30, 0x05, 0x01, 0x02]).is_err());
    }
}
