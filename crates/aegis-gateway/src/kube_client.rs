use crate::error::GatewayError;
use crate::model::KubernetesList;
use aegis_config::GatewayControllerConfig;
use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// Maximum buffered watch line size (16 MiB).
pub const MAX_WATCH_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Maximum response body size for LIST/GET calls (32 MiB).
const MAX_API_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Maximum watch frames processed on a single watch stream before clean reconnect.
const MAX_WATCH_FRAMES_PER_STREAM: usize = 100_000;
/// Maximum NDJSON lines extracted from a single HTTP chunk.
const MAX_LINES_PER_CHUNK: usize = 16_384;
/// Watch timeout requested from the Kubernetes API server.
const WATCH_TIMEOUT_SECS: u64 = 290;

const DEFAULT_SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const DEFAULT_SA_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

#[derive(Debug, Clone, Deserialize)]
pub struct RawWatchEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    pub object: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchOutcome {
    Closed { last_rv: Option<String> },
    Expired,
    NotFound,
    Cancelled,
}

type KubeHttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

pub struct KubeClient {
    base_url: String,
    bearer_token: Option<String>,
    bearer_token_path: Option<PathBuf>,
    request_timeout: Duration,
    client: KubeHttpClient,
}

impl KubeClient {
    pub fn new(cfg: &GatewayControllerConfig) -> Result<Self, GatewayError> {
        install_crypto_provider();
        let base_url = resolve_api_server_url(cfg)?;
        let tls_cfg = build_tls_config(cfg, base_url.starts_with("https://"))?;

        let mut http_connector = HttpConnector::new();
        http_connector.enforce_http(false);
        http_connector.set_connect_timeout(Some(Duration::from_millis(cfg.connect_timeout_ms)));
        http_connector.set_nodelay(true);

        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http_connector);

        let client = Client::builder(TokioExecutor::new()).build(connector);
        let request_timeout =
            Duration::from_millis(cfg.connect_timeout_ms.saturating_mul(3).max(5_000));

        Ok(Self {
            base_url,
            bearer_token: cfg.bearer_token.clone(),
            bearer_token_path: cfg.bearer_token_path.clone(),
            request_timeout,
            client,
        })
    }

    pub async fn list<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<KubernetesList<T>, GatewayError> {
        let (status, body) = self.request_buffered(Method::GET, path, None, None).await?;
        if !status.is_success() {
            return Err(GatewayError::ApiStatus {
                status: status.as_u16(),
                path: path.to_string(),
                body: truncate_error_body(&body),
            });
        }
        // One object that cannot be read does not take the others with it.
        let list: KubernetesList<serde_json::Value> = serde_json::from_slice(&body)?;
        let mut items = Vec::with_capacity(list.items.len());
        for item in list.items {
            let meta = item.get("metadata").cloned().unwrap_or_default();
            match serde_json::from_value(item) {
                Ok(item) => items.push(item),
                Err(err) => warn!(
                    path,
                    namespace = meta["namespace"].as_str(),
                    name = meta["name"].as_str(),
                    error = %err,
                    "ignoring an object that cannot be read"
                ),
            }
        }
        Ok(KubernetesList {
            api_version: list.api_version,
            kind: list.kind,
            metadata: list.metadata,
            items,
        })
    }

    pub async fn get_optional<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<Option<T>, GatewayError> {
        match self.get(path).await {
            Ok(object) => Ok(Some(object)),
            Err(GatewayError::ApiStatus {
                status: 403 | 404, ..
            }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, GatewayError> {
        let (status, body) = self.request_buffered(Method::GET, path, None, None).await?;
        if !status.is_success() {
            return Err(GatewayError::ApiStatus {
                status: status.as_u16(),
                path: path.to_string(),
                body: truncate_error_body(&body),
            });
        }
        Ok(serde_json::from_slice(&body)?)
    }

    pub async fn patch_status(&self, path: &str, body_json: &[u8]) -> Result<(), GatewayError> {
        let (status, body) = self
            .request_buffered(
                Method::PATCH,
                path,
                Some("application/merge-patch+json"),
                Some(Bytes::copy_from_slice(body_json)),
            )
            .await?;
        if !status.is_success() {
            return Err(GatewayError::ApiStatus {
                status: status.as_u16(),
                path: path.to_string(),
                body: truncate_error_body(&body),
            });
        }
        Ok(())
    }

    pub async fn watch_stream<F>(
        &self,
        path: &str,
        resource_version: Option<&str>,
        cancel: &CancellationToken,
        mut on_event: F,
    ) -> Result<WatchOutcome, GatewayError>
    where
        F: FnMut(RawWatchEvent),
    {
        let watch_path = build_watch_path(path, resource_version);
        let req = self.build_request(Method::GET, &watch_path, None, Bytes::new())?;

        let resp = tokio::select! {
            () = cancel.cancelled() => return Ok(WatchOutcome::Cancelled),
            res = tokio::time::timeout(self.request_timeout, self.client.request(req)) => {
                match res {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => return Err(GatewayError::Http(e.to_string())),
                    Err(_) => return Err(GatewayError::Http(format!("watch request timed out for {path}"))),
                }
            }
        };

        let status = resp.status();
        if status == StatusCode::GONE {
            return Ok(WatchOutcome::Expired);
        }
        if status == StatusCode::NOT_FOUND {
            return Ok(WatchOutcome::NotFound);
        }
        if !status.is_success() {
            let err_body = read_limited_body(resp.into_body(), 64 * 1024).await?;
            return Err(GatewayError::ApiStatus {
                status: status.as_u16(),
                path: watch_path,
                body: truncate_error_body(&err_body),
            });
        }

        read_watch_ndjson(resp.into_body(), resource_version, cancel, &mut on_event).await
    }

    async fn request_buffered(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        body: Option<Bytes>,
    ) -> Result<(StatusCode, Vec<u8>), GatewayError> {
        let req = self.build_request(method, path, content_type, body.unwrap_or_default())?;
        let resp = tokio::time::timeout(self.request_timeout, self.client.request(req))
            .await
            .map_err(|_| GatewayError::Http(format!("request timed out for {path}")))?
            .map_err(|e| GatewayError::Http(e.to_string()))?;
        let status = resp.status();
        let bytes = tokio::time::timeout(
            self.request_timeout,
            read_limited_body(resp.into_body(), MAX_API_BODY_BYTES),
        )
        .await
        .map_err(|_| GatewayError::Http(format!("response body timed out for {path}")))??;
        Ok((status, bytes))
    }

    fn build_request(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        body: Bytes,
    ) -> Result<Request<Full<Bytes>>, GatewayError> {
        let uri = format!("{}{}", self.base_url, path);
        let mut builder = Request::builder()
            .method(method)
            .uri(&uri)
            .header(header::ACCEPT, "application/json");
        if let Some(ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        if let Some(token) = self.load_bearer_token()? {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        builder
            .body(Full::new(body))
            .map_err(|e| GatewayError::Http(e.to_string()))
    }

    fn load_bearer_token(&self) -> Result<Option<String>, GatewayError> {
        if let Some(tok) = &self.bearer_token {
            return Ok(Some(tok.clone()));
        }
        if let Some(path) = &self.bearer_token_path {
            return read_token_file(path).map(Some);
        }
        let default_path = Path::new(DEFAULT_SA_TOKEN_PATH);
        if default_path.exists() {
            return read_token_file(default_path).map(Some);
        }
        Ok(None)
    }
}

async fn read_watch_ndjson<F>(
    mut body: hyper::body::Incoming,
    initial_rv: Option<&str>,
    cancel: &CancellationToken,
    on_event: &mut F,
) -> Result<WatchOutcome, GatewayError>
where
    F: FnMut(RawWatchEvent),
{
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut last_rv: Option<String> = initial_rv.map(ToOwned::to_owned);
    let mut frames_seen: usize = 0;

    while frames_seen < MAX_WATCH_FRAMES_PER_STREAM {
        let next_frame = tokio::select! {
            () = cancel.cancelled() => return Ok(WatchOutcome::Cancelled),
            frame = body.frame() => frame,
        };
        let Some(frame_res) = next_frame else {
            break;
        };
        let frame = frame_res.map_err(|e| GatewayError::Http(e.to_string()))?;
        let Some(data) = frame.data_ref() else {
            continue;
        };
        if buf.len().saturating_add(data.len()) > MAX_WATCH_FRAME_BYTES {
            return Err(GatewayError::WatchFrameTooLarge(MAX_WATCH_FRAME_BYTES));
        }
        buf.extend_from_slice(data);

        for _ in 0..MAX_LINES_PER_CHUNK {
            let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') else {
                break;
            };
            let line: Vec<u8> = buf.drain(..=nl_pos).collect();
            let trimmed = trim_ndjson_line(&line);
            if trimmed.is_empty() {
                continue;
            }
            frames_seen += 1;
            let event: RawWatchEvent = serde_json::from_slice(trimmed)?;
            if is_watch_expired_event(&event) {
                return Ok(WatchOutcome::Expired);
            }
            if let Some(rv) = extract_resource_version(&event.object) {
                last_rv = Some(rv);
            }
            on_event(event);
        }
    }

    Ok(WatchOutcome::Closed { last_rv })
}

fn trim_ndjson_line(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 && matches!(line[end - 1], b'\n' | b'\r' | b' ' | b'\t') {
        end -= 1;
    }
    let mut start = 0usize;
    while start < end && matches!(line[start], b' ' | b'\t') {
        start += 1;
    }
    &line[start..end]
}

fn is_watch_expired_event(event: &RawWatchEvent) -> bool {
    if event.event_type != "ERROR" {
        return false;
    }
    let code_410 = event.object.get("code").and_then(|v| v.as_u64()) == Some(410);
    let reason_expired = event
        .object
        .get("reason")
        .and_then(|v| v.as_str())
        .is_some_and(|r| r.eq_ignore_ascii_case("Expired"));
    code_410 || reason_expired
}

pub(crate) fn extract_resource_version(obj: &serde_json::Value) -> Option<String> {
    obj.get("metadata")
        .and_then(|m| m.get("resourceVersion"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

async fn read_limited_body(
    mut body: hyper::body::Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, GatewayError> {
    let mut out = Vec::new();
    let max_chunks = (max_bytes / 1024).max(1024);
    for _ in 0..max_chunks {
        let Some(frame_res) = body.frame().await else {
            return Ok(out);
        };
        let frame = frame_res.map_err(|e| GatewayError::Http(e.to_string()))?;
        if let Some(data) = frame.data_ref() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(GatewayError::WatchFrameTooLarge(max_bytes));
            }
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

fn build_watch_path(path: &str, resource_version: Option<&str>) -> String {
    let sep = if path.contains('?') { '&' } else { '?' };
    match resource_version.filter(|s| !s.is_empty()) {
        Some(rv) => format!(
            "{path}{sep}watch=true&resourceVersion={rv}&timeoutSeconds={WATCH_TIMEOUT_SECS}&allowWatchBookmarks=true"
        ),
        None => format!(
            "{path}{sep}watch=true&timeoutSeconds={WATCH_TIMEOUT_SECS}&allowWatchBookmarks=true"
        ),
    }
}

fn resolve_api_server_url(cfg: &GatewayControllerConfig) -> Result<String, GatewayError> {
    if let Some(raw) = &cfg.api_server_url {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(GatewayError::Config(
                "gateway.api_server_url must not be empty".to_string(),
            ));
        }
        return Ok(trimmed.to_string());
    }
    let host = std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_| {
        GatewayError::Config(
            "gateway.api_server_url is unset and KUBERNETES_SERVICE_HOST is not defined"
                .to_string(),
        )
    })?;
    let port = std::env::var("KUBERNETES_SERVICE_PORT").map_err(|_| {
        GatewayError::Config(
            "gateway.api_server_url is unset and KUBERNETES_SERVICE_PORT is not defined"
                .to_string(),
        )
    })?;
    if host.contains(':') && !host.starts_with('[') {
        Ok(format!("https://[{host}]:{port}"))
    } else {
        Ok(format!("https://{host}:{port}"))
    }
}

fn read_token_file(path: &Path) -> Result<String, GatewayError> {
    let raw = std::fs::read_to_string(path)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GatewayError::Config(format!(
            "bearer token file '{}' is empty",
            path.display()
        )));
    }
    Ok(trimmed.to_string())
}

fn truncate_error_body(body: &[u8]) -> String {
    let slice = &body[..body.len().min(512)];
    String::from_utf8_lossy(slice).into_owned()
}

#[allow(deprecated)]
fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[allow(deprecated)]
fn build_tls_config(
    cfg: &GatewayControllerConfig,
    is_https: bool,
) -> Result<ClientConfig, GatewayError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| GatewayError::Tls(e.to_string()))?;

    if cfg.insecure_skip_tls_verify {
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyServerCert { provider }))
            .with_no_client_auth());
    }

    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = &cfg.ca_cert_path {
        load_ca_file(&mut roots, ca_path)?;
    } else if is_https && Path::new(DEFAULT_SA_CA_PATH).exists() {
        load_ca_file(&mut roots, Path::new(DEFAULT_SA_CA_PATH))?;
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

fn load_ca_file(roots: &mut RootCertStore, path: &Path) -> Result<(), GatewayError> {
    let iter = CertificateDer::pem_file_iter(path)
        .map_err(|e| GatewayError::Tls(format!("failed to read CA '{}': {e}", path.display())))?;
    let mut loaded = 0usize;
    for cert_res in iter {
        let cert = cert_res
            .map_err(|e| GatewayError::Tls(format!("invalid PEM in '{}': {e}", path.display())))?;
        roots
            .add(cert)
            .map_err(|e| GatewayError::Tls(format!("failed to add CA cert: {e}")))?;
        loaded += 1;
    }
    if loaded == 0 {
        return Err(GatewayError::Tls(format!(
            "no certificates found in '{}'",
            path.display()
        )));
    }
    Ok(())
}

#[derive(Debug)]
struct NoVerifyServerCert {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for NoVerifyServerCert {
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
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
