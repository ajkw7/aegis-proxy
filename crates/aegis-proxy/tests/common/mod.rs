#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_proxy::tls::{load_certs, load_private_key, load_root_store};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::{Json, Router};
use bytes::Buf;
use http::{Method, Request, Response, Uri};
use http_body_util::{BodyExt, Full};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::ClientConfig;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock};

pub struct TestCerts {
    pub _dir: TempDir,
    pub ca_cert: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub rotated_server_cert: PathBuf,
    pub rotated_server_key: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    pub untrusted_client_cert: PathBuf,
    pub untrusted_client_key: PathBuf,
}

fn run_openssl(args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .expect("failed to execute openssl");
    if !output.status.success() {
        panic!(
            "openssl {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn generate_ca(dir: &Path, name: &str, cn: &str) -> (PathBuf, PathBuf) {
    let key = dir.join(format!("{name}.key"));
    let cert = dir.join(format!("{name}.pem"));
    let ext = dir.join(format!("{name}.ext"));
    std::fs::write(
        &ext,
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
    )
    .unwrap();
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-days",
        "30",
        "-subj",
        &format!("/CN={cn}"),
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        cert.to_str().unwrap(),
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    (cert, key)
}

fn generate_leaf(
    dir: &Path,
    name: &str,
    cn: &str,
    ca_cert: &Path,
    ca_key: &Path,
    san: Option<&str>,
    eku: &str,
) -> (PathBuf, PathBuf) {
    let key = dir.join(format!("{name}.key"));
    let csr = dir.join(format!("{name}.csr"));
    let cert = dir.join(format!("{name}.pem"));
    let ext = dir.join(format!("{name}.ext"));

    run_openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-subj",
        &format!("/CN={cn}"),
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        csr.to_str().unwrap(),
    ]);

    let mut ext_content = format!(
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage={eku}\n"
    );
    if let Some(s) = san {
        ext_content.push_str(&format!("subjectAltName={s}\n"));
    }
    std::fs::write(&ext, ext_content).unwrap();

    run_openssl(&[
        "x509",
        "-req",
        "-days",
        "30",
        "-in",
        csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        cert.to_str().unwrap(),
        "-extfile",
        ext.to_str().unwrap(),
    ]);

    (cert, key)
}

impl TestCerts {
    pub fn generate() -> Self {
        let dir = TempDir::new().unwrap();
        let p = dir.path();

        let (ca_cert, ca_key) = generate_ca(p, "ca", "aegis-test-ca");
        let (bad_ca_cert, bad_ca_key) = generate_ca(p, "bad-ca", "untrusted-ca");

        let (server_cert, server_key) = generate_leaf(
            p,
            "server",
            "localhost",
            &ca_cert,
            &ca_key,
            Some("DNS:localhost,IP:127.0.0.1"),
            "serverAuth",
        );
        let (rotated_server_cert, rotated_server_key) = generate_leaf(
            p,
            "server-rotated",
            "rotated-server",
            &ca_cert,
            &ca_key,
            Some("DNS:localhost,IP:127.0.0.1"),
            "serverAuth",
        );
        let (client_cert, client_key) = generate_leaf(
            p,
            "client",
            "service-alpha",
            &ca_cert,
            &ca_key,
            None,
            "clientAuth",
        );
        let (untrusted_client_cert, untrusted_client_key) = generate_leaf(
            p,
            "client-untrusted",
            "evil-client",
            &bad_ca_cert,
            &bad_ca_key,
            None,
            "clientAuth",
        );

        Self {
            _dir: dir,
            ca_cert,
            server_cert,
            server_key,
            rotated_server_cert,
            rotated_server_key,
            client_cert,
            client_key,
            untrusted_client_cert,
            untrusted_client_key,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CapturedRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Clone)]
pub struct MockBackend {
    pub name: String,
    pub delay_ms: Arc<AtomicU64>,
    pub fail_500: Arc<AtomicBool>,
    /// Requests get no answer while this is write-locked.
    pub hold: Arc<RwLock<()>>,
    pub hits: Arc<AtomicU64>,
    pub captured: Arc<Mutex<Vec<CapturedRequest>>>,
}

impl MockBackend {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            delay_ms: Arc::new(AtomicU64::new(0)),
            fail_500: Arc::new(AtomicBool::new(false)),
            hold: Arc::new(RwLock::new(())),
            hits: Arc::new(AtomicU64::new(0)),
            captured: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub async fn start_http(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = self.clone();
        let app = Router::new()
            .route("/{*path}", any(mock_handler))
            .route("/", any(mock_handler))
            .with_state(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    pub async fn start_mtls_https(&self, certs: &TestCerts) -> String {
        aegis_proxy::tls::install_crypto_provider();
        let server_certs = load_certs(&certs.server_cert).unwrap();
        let server_key = load_private_key(&certs.server_key).unwrap();
        let roots = load_root_store(&certs.ca_cert).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(server_certs, server_key)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let backend = self.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let backend = backend.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                    let svc = hyper::service::service_fn(
                        move |req: Request<hyper::body::Incoming>| {
                            let backend = backend.clone();
                            async move {
                                let uri = req.uri().clone();
                                let headers = req.headers().clone();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let payload = serde_json::json!({
                                    "backend": backend.name,
                                    "path": uri.path(),
                                    "echo": String::from_utf8_lossy(&body),
                                    "client_cn": headers.get("x-client-cert-cn").and_then(|v| v.to_str().ok()),
                                });
                                Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(payload.to_string())))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        format!("https://127.0.0.1:{}", addr.port())
    }
}

async fn mock_handler(
    State(state): State<MockBackend>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    state.hits.fetch_add(1, Ordering::Relaxed);
    let delay = state.delay_ms.load(Ordering::Relaxed);
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    drop(state.hold.read().await);
    let body_str = String::from_utf8_lossy(&body).to_string();
    let hdrs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    state.captured.lock().await.push(CapturedRequest {
        method: method.to_string(),
        path: uri.path().to_string(),
        headers: hdrs,
        body: body_str.clone(),
    });

    if state.fail_500.load(Ordering::Relaxed) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "backend": state.name, "error": "boom" })),
        );
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "backend": state.name,
            "method": method.to_string(),
            "path": uri.path(),
            "query": uri.query(),
            "echo": body_str,
            "client_cert_subject": headers.get("x-client-cert-subject").and_then(|v| v.to_str().ok()),
            "client_cert_cn": headers.get("x-client-cert-cn").and_then(|v| v.to_str().ok()),
            "client_cert_fp": headers.get("x-client-cert-fingerprint").and_then(|v| v.to_str().ok()),
        })),
    )
}

pub fn make_http_client() -> Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>
{
    Client::builder(TokioExecutor::new()).build_http()
}

pub fn make_tls_client_config(
    ca_cert: &Path,
    client_identity: Option<(&Path, &Path)>,
    alpn: Vec<Vec<u8>>,
) -> ClientConfig {
    aegis_proxy::tls::install_crypto_provider();
    let roots = load_root_store(ca_cert).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut cfg = match client_identity {
        Some((cert_path, key_path)) => {
            let certs = load_certs(cert_path).unwrap();
            let key = load_private_key(key_path).unwrap();
            builder.with_client_auth_cert(certs, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn;
    cfg
}

pub fn make_https_h2_client(
    ca_cert: &Path,
    client_identity: Option<(&Path, &Path)>,
) -> Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
> {
    let tls_cfg = make_tls_client_config(ca_cert, client_identity, vec![]);
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls_cfg)
        .https_or_http()
        .enable_http2()
        .build();
    Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build(connector)
}

pub async fn h3_request(
    port: u16,
    ca_cert: &Path,
    client_identity: Option<(&Path, &Path)>,
    method: Method,
    path: &str,
    headers: Vec<(&str, &str)>,
    body: Bytes,
) -> Result<(StatusCode, HeaderMap, Bytes), String> {
    let tls_cfg = make_tls_client_config(ca_cert, client_identity, vec![b"h3".to_vec()]);
    let quic_crypto = QuicClientConfig::try_from(tls_cfg).map_err(|e| e.to_string())?;
    let mut client_endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).map_err(|e| e.to_string())?;
    client_endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));

    let server_addr = format!("127.0.0.1:{port}").parse().unwrap();
    let conn = client_endpoint
        .connect(server_addr, "localhost")
        .map_err(|e| e.to_string())?
        .await
        .map_err(|e| e.to_string())?;

    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| e.to_string())?;
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let uri: Uri = format!("https://localhost:{port}{path}").parse().unwrap();
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let req = builder.body(()).unwrap();

    let mut stream = send_request
        .send_request(req)
        .await
        .map_err(|e| e.to_string())?;
    if !body.is_empty() {
        stream.send_data(body).await.map_err(|e| e.to_string())?;
    }
    stream.finish().await.map_err(|e| e.to_string())?;

    let resp = stream.recv_response().await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let resp_headers = resp.headers().clone();

    let mut resp_body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.map_err(|e| e.to_string())? {
        let data = chunk.copy_to_bytes(chunk.remaining());
        resp_body.extend_from_slice(&data);
    }

    drop(send_request);
    client_endpoint.wait_idle().await;
    driver_task.abort();

    Ok((status, resp_headers, Bytes::from(resp_body)))
}

pub async fn wait_until(what: &str, mut check: impl AsyncFnMut() -> bool) {
    for _ in 0..100 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting until {what}");
}

pub async fn get_json(url: &str) -> serde_json::Value {
    let client = make_http_client();
    let resp = client.get(url.parse::<Uri>().unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

pub async fn fetch_peer_server_cn(addr: std::net::SocketAddr, ca_cert: &Path) -> String {
    let tls_cfg = make_tls_client_config(ca_cert, None, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls_stream = connector.connect(server_name, stream).await.unwrap();
    let (_, conn) = tls_stream.get_ref();
    let certs = conn.peer_certificates().unwrap();
    let id = aegis_proxy::tls::extract_client_identity(certs).unwrap();
    id.common_name.unwrap_or(id.subject)
}
