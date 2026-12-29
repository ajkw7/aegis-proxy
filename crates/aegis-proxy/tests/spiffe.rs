#![allow(
    dead_code,
    deprecated,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use aegis_config::parse_config_str;
use aegis_proxy::ProxyRuntime;
use aegis_proxy::spiffe::{
    RawFederatedBundle, RawX509Svid, RawX509SvidResponse, encode_x509_svid_response,
    extract_spiffe_id_from_der,
};
use aegis_proxy::tls::{install_crypto_provider, load_certs, load_private_key, load_root_store};
use axum::body::Bytes;
use axum::http::HeaderMap;
use axum::routing::any;
use axum::{Json, Router};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::server::conn::http2 as h2_server;
use hyper::service::service_fn;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::watch;

struct SpiffeCerts {
    _dir: TempDir,
    ca1_cert: PathBuf,
    ca1_key: PathBuf,
    ca2_cert: PathBuf,
    ca2_key: PathBuf,
    foreign_ca_cert: PathBuf,
    foreign_ca_key: PathBuf,
    proxy_svid_1: (PathBuf, PathBuf),
    proxy_svid_2: (PathBuf, PathBuf),
    client_allowed: (PathBuf, PathBuf),
    client_other_same_td: (PathBuf, PathBuf),
    client_foreign: (PathBuf, PathBuf),
    client_ca2: (PathBuf, PathBuf),
    upstream_allowed: (PathBuf, PathBuf),
    upstream_disallowed: (PathBuf, PathBuf),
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

fn generate_svid(
    dir: &Path,
    name: &str,
    spiffe_id: &str,
    ca_cert: &Path,
    ca_key: &Path,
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
        "/O=SPIFFE",
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        csr.to_str().unwrap(),
    ]);

    // Intentionally NO DNS or IP SANs — pure SPIFFE X.509-SVID URI SAN only.
    let ext_content = format!(
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage={eku}\nsubjectAltName=URI:{spiffe_id}\n"
    );
    std::fs::write(&ext, ext_content).unwrap();

    run_openssl(&[
        "x509",
        "-req",
        "-in",
        csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        cert.to_str().unwrap(),
        "-days",
        "7",
        "-extfile",
        ext.to_str().unwrap(),
    ]);
    (cert, key)
}

fn build_spiffe_certs() -> SpiffeCerts {
    let dir = TempDir::new().unwrap();
    let d = dir.path();
    let (ca1_cert, ca1_key) = generate_ca(d, "ca1", "example.org CA 1");
    let (ca2_cert, ca2_key) = generate_ca(d, "ca2", "example.org CA 2");
    let (foreign_ca_cert, foreign_ca_key) = generate_ca(d, "foreign_ca", "untrusted.org CA");

    let eku = "serverAuth,clientAuth";
    SpiffeCerts {
        proxy_svid_1: generate_svid(
            d,
            "proxy1",
            "spiffe://example.org/ns/edge/sa/aegis",
            &ca1_cert,
            &ca1_key,
            eku,
        ),
        proxy_svid_2: generate_svid(
            d,
            "proxy2",
            "spiffe://example.org/ns/edge/sa/aegis-rotated",
            &ca2_cert,
            &ca2_key,
            eku,
        ),
        client_allowed: generate_svid(
            d,
            "client_allowed",
            "spiffe://example.org/ns/default/sa/allowed",
            &ca1_cert,
            &ca1_key,
            "clientAuth",
        ),
        client_other_same_td: generate_svid(
            d,
            "client_other",
            "spiffe://example.org/ns/default/sa/other",
            &ca1_cert,
            &ca1_key,
            "clientAuth",
        ),
        client_foreign: generate_svid(
            d,
            "client_foreign",
            "spiffe://untrusted.org/ns/default/sa/allowed",
            &foreign_ca_cert,
            &foreign_ca_key,
            "clientAuth",
        ),
        client_ca2: generate_svid(
            d,
            "client_ca2",
            "spiffe://example.org/ns/default/sa/allowed",
            &ca2_cert,
            &ca2_key,
            "clientAuth",
        ),
        upstream_allowed: generate_svid(
            d,
            "upstream_allowed",
            "spiffe://example.org/ns/default/sa/backend",
            &ca1_cert,
            &ca1_key,
            "serverAuth",
        ),
        upstream_disallowed: generate_svid(
            d,
            "upstream_disallowed",
            "spiffe://example.org/ns/default/sa/rogue-backend",
            &ca1_cert,
            &ca1_key,
            "serverAuth",
        ),
        ca1_cert,
        ca1_key,
        ca2_cert,
        ca2_key,
        foreign_ca_cert,
        foreign_ca_key,
        _dir: dir,
    }
}

fn concat_der(certs: &[rustls::pki_types::CertificateDer<'static>]) -> Vec<u8> {
    let mut out = Vec::new();
    for c in certs {
        out.extend_from_slice(c.as_ref());
    }
    out
}

fn build_workload_response(
    spiffe_id: &str,
    svid: &(PathBuf, PathBuf),
    bundle_paths: &[&Path],
    federated: Vec<(&str, &Path)>,
) -> RawX509SvidResponse {
    let certs = load_certs(&svid.0).unwrap();
    let key = load_private_key(&svid.1).unwrap();
    let mut bundle_der = Vec::new();
    for p in bundle_paths {
        bundle_der.extend_from_slice(&concat_der(&load_certs(p).unwrap()));
    }
    let federated_bundles = federated
        .into_iter()
        .map(|(td, p)| RawFederatedBundle {
            trust_domain: td.to_string(),
            bundle: concat_der(&load_certs(p).unwrap()),
        })
        .collect();
    RawX509SvidResponse {
        svids: vec![RawX509Svid {
            spiffe_id: spiffe_id.to_string(),
            x509_svid: concat_der(&certs),
            x509_svid_key: key.secret_der().to_vec(),
            bundle: bundle_der,
            hint: String::new(),
        }],
        federated_bundles,
    }
}

fn grpc_frame(payload: &[u8]) -> Bytes {
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(0);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    Bytes::from(buf)
}

async fn spawn_mock_workload_api(
    initial: RawX509SvidResponse,
) -> (String, watch::Sender<RawX509SvidResponse>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(initial);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let rx_conn = rx.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let mut rx_req = rx_conn.clone();
                    async move {
                        assert_eq!(req.uri().path(), "/SpiffeWorkloadAPI/FetchX509SVID");
                        assert_eq!(
                            req.headers()
                                .get("workload.spiffe.io")
                                .and_then(|v| v.to_str().ok()),
                            Some("true")
                        );
                        let stream = async_stream_from_watch(&mut rx_req);
                        let body = StreamBody::new(stream);
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/grpc")
                                .body(body)
                                .unwrap(),
                        )
                    }
                });
                let _ = h2_server::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    (format!("tcp://{addr}"), tx)
}

fn async_stream_from_watch(
    rx: &mut watch::Receiver<RawX509SvidResponse>,
) -> futures_util::stream::BoxStream<'static, Result<Frame<Bytes>, std::convert::Infallible>> {
    let mut rx = rx.clone();
    let initial = encode_x509_svid_response(&rx.borrow_and_update());
    let stream =
        futures_util::stream::unfold((Some(initial), rx), |(pending, mut rx)| async move {
            if let Some(first) = pending {
                return Some((Ok(Frame::data(grpc_frame(&first))), (None, rx)));
            }
            if rx.changed().await.is_err() {
                return None;
            }
            let next = encode_x509_svid_response(&rx.borrow_and_update());
            Some((Ok(Frame::data(grpc_frame(&next))), (None, rx)))
        });
    Box::pin(stream)
}

async fn spawn_echo_http_backend() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/{*path}",
        any(|headers: HeaderMap| async move {
            let spiffe = headers
                .get("x-client-cert-spiffe-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            Json(serde_json::json!({ "spiffe_id": spiffe }))
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

async fn spawn_spiffe_mtls_upstream(server_svid: &(PathBuf, PathBuf), client_ca: &Path) -> String {
    install_crypto_provider();
    let certs = load_certs(&server_svid.0).unwrap();
    let key = load_private_key(&server_svid.1).unwrap();
    let roots = load_root_store(client_ca).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();
    let mut tls_cfg = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let client_spiffe = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .and_then(|leaf| extract_spiffe_id_from_der(leaf.as_ref()).ok())
                    .map(|id| id.into_string())
                    .unwrap_or_default();
                let svc = service_fn(move |_req| {
                    let id = client_spiffe.clone();
                    async move {
                        let body = serde_json::json!({ "upstream_saw_client_spiffe": id });
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body.to_string())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    format!("https://{addr}")
}

fn mtls_client(
    ca_cert: &Path,
    client_svid: &(PathBuf, PathBuf),
) -> Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
> {
    install_crypto_provider();
    let verifier = Arc::new(TestSpiffeServerVerifier {
        ca_cert: ca_cert.to_path_buf(),
    });
    let tls = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(
            load_certs(&client_svid.0).unwrap(),
            load_private_key(&client_svid.1).unwrap(),
        )
        .unwrap();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .build();
    Client::builder(TokioExecutor::new()).build(connector)
}

#[derive(Debug)]
struct TestSpiffeServerVerifier {
    ca_cert: PathBuf,
}

impl rustls::client::danger::ServerCertVerifier for TestSpiffeServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let ca = load_certs(&self.ca_cert).map_err(|e| rustls::Error::General(e.to_string()))?;
        let anchor = webpki::anchor_from_trusted_cert(&ca[0])
            .map_err(|e| rustls::Error::General(e.to_string()))?
            .to_owned();
        let ee = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let algs = rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .all;
        ee.verify_for_usage(
            algs,
            &[anchor],
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| rustls::Error::General(e.to_string()))?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn https_get(
    client: &Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        Full<Bytes>,
    >,
    url: &str,
    spoof_spiffe: Option<&str>,
) -> Result<(StatusCode, serde_json::Value), String> {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(url.parse::<Uri>().unwrap());
    if let Some(s) = spoof_spiffe {
        builder = builder.header("x-client-cert-spiffe-id", s);
    }
    let req = builder.body(Full::new(Bytes::new())).unwrap();
    let resp = client.request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    Ok((status, json))
}

#[tokio::test]
async fn test_spiffe_downstream_mtls_authz_and_header_forwarding() {
    let certs = build_spiffe_certs();
    let backend_url = spawn_echo_http_backend().await;
    let initial = build_workload_response(
        "spiffe://example.org/ns/edge/sa/aegis",
        &certs.proxy_svid_1,
        &[&certs.ca1_cert],
        vec![("untrusted.org", &certs.foreign_ca_cert)],
    );
    let (socket_uri, _tx) = spawn_mock_workload_api(initial).await;

    let toml = format!(
        r#"
[spiffe]
workload_api_socket = "{socket_uri}"

[listeners]
https_addr = "127.0.0.1:0"

[tls]
spiffe = true
client_auth = "required"
forward_client_cert_headers = true
allowed_spiffe_ids = ["spiffe://example.org/ns/default/sa/allowed"]

[[clusters]]
name = "echo"
endpoints = [{{ url = "{backend_url}" }}]

[[routes]]
name = "all"
backends = [{{ cluster = "echo" }}]
"#
    );
    let cfg = parse_config_str(&toml, false).unwrap();
    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let https_addr = rt.bound_addrs.https.unwrap();
    let url = format!("https://{https_addr}/test");

    // Allowed SPIFFE ID succeeds and spoofed header is overwritten.
    let ok_client = mtls_client(&certs.ca1_cert, &certs.client_allowed);
    let (status, body) = https_get(&ok_client, &url, Some("spiffe://evil.org/admin"))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["spiffe_id"],
        "spiffe://example.org/ns/default/sa/allowed"
    );

    // Same trust domain, disallowed SPIFFE ID is rejected at TLS handshake.
    let other_client = mtls_client(&certs.ca1_cert, &certs.client_other_same_td);
    assert!(https_get(&other_client, &url, None).await.is_err());

    // Foreign trust domain is rejected even though its bundle is federated.
    let foreign_client = mtls_client(&certs.ca1_cert, &certs.client_foreign);
    assert!(https_get(&foreign_client, &url, None).await.is_err());

    rt.trigger_shutdown();
    rt.wait_stopped().await;
}

#[tokio::test]
async fn test_spiffe_upstream_mtls_verification() {
    let certs = build_spiffe_certs();
    let good_upstream = spawn_spiffe_mtls_upstream(&certs.upstream_allowed, &certs.ca1_cert).await;
    let bad_upstream =
        spawn_spiffe_mtls_upstream(&certs.upstream_disallowed, &certs.ca1_cert).await;
    let initial = build_workload_response(
        "spiffe://example.org/ns/edge/sa/aegis",
        &certs.proxy_svid_1,
        &[&certs.ca1_cert],
        vec![],
    );
    let (socket_uri, _tx) = spawn_mock_workload_api(initial).await;

    let toml = format!(
        r#"
[spiffe]
workload_api_socket = "{socket_uri}"

[listeners]
http_addr = "127.0.0.1:0"

[[clusters]]
name = "good"
endpoints = [{{ url = "{good_upstream}" }}]
[clusters.tls]
spiffe = true
allowed_spiffe_ids = ["spiffe://example.org/ns/default/sa/backend"]

[[clusters]]
name = "bad"
endpoints = [{{ url = "{bad_upstream}" }}]
[clusters.tls]
spiffe = true
allowed_spiffe_ids = ["spiffe://example.org/ns/default/sa/backend"]

[[routes]]
name = "good-route"
path_match = {{ type = "prefix", value = "/good" }}
backends = [{{ cluster = "good" }}]

[[routes]]
name = "bad-route"
path_match = {{ type = "prefix", value = "/bad" }}
backends = [{{ cluster = "bad" }}]
"#
    );
    let cfg = parse_config_str(&toml, false).unwrap();
    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();

    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let resp = client
        .request(
            Request::get(format!("http://{http_addr}/good"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json["upstream_saw_client_spiffe"],
        "spiffe://example.org/ns/edge/sa/aegis"
    );

    let bad_resp = client
        .request(
            Request::get(format!("http://{http_addr}/bad"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_GATEWAY);

    rt.trigger_shutdown();
    rt.wait_stopped().await;
}

#[tokio::test]
async fn test_spiffe_live_svid_and_bundle_rotation() {
    let certs = build_spiffe_certs();
    let backend_url = spawn_echo_http_backend().await;
    let initial = build_workload_response(
        "spiffe://example.org/ns/edge/sa/aegis",
        &certs.proxy_svid_1,
        &[&certs.ca1_cert],
        vec![],
    );
    let (socket_uri, tx) = spawn_mock_workload_api(initial).await;

    let toml = format!(
        r#"
[spiffe]
workload_api_socket = "{socket_uri}"

[listeners]
https_addr = "127.0.0.1:0"

[tls]
spiffe = true
client_auth = "required"
allowed_trust_domains = ["example.org"]

[[clusters]]
name = "echo"
endpoints = [{{ url = "{backend_url}" }}]

[[routes]]
name = "all"
backends = [{{ cluster = "echo" }}]
"#
    );
    let cfg = parse_config_str(&toml, false).unwrap();
    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let https_addr = rt.bound_addrs.https.unwrap();
    let url = format!("https://{https_addr}/rotate");

    // Before rotation: CA1 client works, CA2 client fails.
    let ca1_client = mtls_client(&certs.ca1_cert, &certs.client_allowed);
    let ca2_client = mtls_client(&certs.ca2_cert, &certs.client_ca2);
    assert_eq!(
        https_get(&ca1_client, &url, None).await.unwrap().0,
        StatusCode::OK
    );
    assert!(https_get(&ca2_client, &url, None).await.is_err());

    // Push rotated SVID + CA2-only trust bundle.
    let rotated = build_workload_response(
        "spiffe://example.org/ns/edge/sa/aegis-rotated",
        &certs.proxy_svid_2,
        &[&certs.ca2_cert],
        vec![],
    );
    tx.send(rotated).unwrap();

    // Wait briefly for the rotation to commit.
    let mut rotated_ok = false;
    for _ in 0..40 {
        if let Ok((StatusCode::OK, _)) = https_get(&ca2_client, &url, None).await {
            rotated_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(rotated_ok, "rotated CA2 client was not accepted");

    // Old CA1 client is now rejected (no session resumption bypass either).
    let fresh_ca1_client = mtls_client(&certs.ca1_cert, &certs.client_allowed);
    assert!(https_get(&fresh_ca1_client, &url, None).await.is_err());
    assert!(
        rt.metrics
            .spiffe_rotations_total
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );

    rt.trigger_shutdown();
    rt.wait_stopped().await;
}

#[tokio::test]
async fn test_spiffe_rate_limit_key_by_spiffe_id() {
    let certs = build_spiffe_certs();
    let backend_url = spawn_echo_http_backend().await;
    let initial = build_workload_response(
        "spiffe://example.org/ns/edge/sa/aegis",
        &certs.proxy_svid_1,
        &[&certs.ca1_cert],
        vec![],
    );
    let (socket_uri, _tx) = spawn_mock_workload_api(initial).await;

    let toml = format!(
        r#"
[spiffe]
workload_api_socket = "{socket_uri}"

[listeners]
https_addr = "127.0.0.1:0"

[tls]
spiffe = true
client_auth = "required"
allowed_trust_domains = ["example.org"]

[[clusters]]
name = "echo"
endpoints = [{{ url = "{backend_url}" }}]

[[routes]]
name = "limited"
backends = [{{ cluster = "echo" }}]
[routes.rate_limit]
requests_per_second = 0.5
burst = 1
key_by = {{ type = "spiffe_id" }}
"#
    );
    let cfg = parse_config_str(&toml, false).unwrap();
    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let https_addr = rt.bound_addrs.https.unwrap();
    let url = format!("https://{https_addr}/rl");

    let client_a = mtls_client(&certs.ca1_cert, &certs.client_allowed);
    let client_b = mtls_client(&certs.ca1_cert, &certs.client_other_same_td);

    assert_eq!(
        https_get(&client_a, &url, None).await.unwrap().0,
        StatusCode::OK
    );
    assert_eq!(
        https_get(&client_a, &url, None).await.unwrap().0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Distinct SPIFFE ID has its own independent bucket.
    assert_eq!(
        https_get(&client_b, &url, None).await.unwrap().0,
        StatusCode::OK
    );

    rt.trigger_shutdown();
    rt.wait_stopped().await;
}

#[tokio::test]
async fn test_spiffe_peer_sync_https() {
    let certs = build_spiffe_certs();
    let peer_url = spawn_spiffe_mtls_upstream(&certs.upstream_allowed, &certs.ca1_cert).await;
    let initial = build_workload_response(
        "spiffe://example.org/ns/edge/sa/aegis",
        &certs.proxy_svid_1,
        &[&certs.ca1_cert],
        vec![],
    );
    let (socket_uri, _tx) = spawn_mock_workload_api(initial).await;

    let backend_url = spawn_echo_http_backend().await;
    let (saw_sync_tx, mut saw_sync_rx) = watch::channel(String::new());
    // Dedicated peer listener capturing the client SPIFFE ID on /internal/ratelimit/sync.
    let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();
    let _ = peer_url;
    {
        install_crypto_provider();
        let svid_certs = load_certs(&certs.upstream_allowed.0).unwrap();
        let svid_key = load_private_key(&certs.upstream_allowed.1).unwrap();
        let roots = load_root_store(&certs.ca1_cert).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        let mut tls_cfg = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(svid_certs, svid_key)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = peer_listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let saw_sync_tx = saw_sync_tx.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let client_spiffe = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .and_then(|leaf| extract_spiffe_id_from_der(leaf.as_ref()).ok())
                        .map(|id| id.into_string())
                        .unwrap_or_default();
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let id = client_spiffe.clone();
                        let saw_sync_tx = saw_sync_tx.clone();
                        async move {
                            if req.uri().path() == "/internal/ratelimit/sync" {
                                let _ = saw_sync_tx.send(id);
                            }
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
    }

    let toml = format!(
        r#"
[spiffe]
workload_api_socket = "{socket_uri}"

[listeners]
http_addr = "127.0.0.1:0"

[rate_limit.backend]
type = "peer_sync"
peers = ["https://{peer_addr}"]
sync_interval_ms = 25
spiffe = true
allowed_spiffe_ids = ["spiffe://example.org/ns/default/sa/backend"]

[[clusters]]
name = "echo"
endpoints = [{{ url = "{backend_url}" }}]

[[routes]]
name = "limited"
backends = [{{ cluster = "echo" }}]
[routes.rate_limit]
requests_per_second = 50.0
burst = 10
"#
    );
    let cfg = parse_config_str(&toml, false).unwrap();
    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();

    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let resp = client
        .request(
            Request::get(format!("http://{http_addr}/ping"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    tokio::time::timeout(Duration::from_secs(5), async {
        while saw_sync_rx.borrow().is_empty() {
            saw_sync_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("peer_sync did not reach SPIFFE HTTPS peer");
    assert_eq!(
        *saw_sync_rx.borrow(),
        "spiffe://example.org/ns/edge/sa/aegis"
    );

    rt.trigger_shutdown();
    rt.wait_stopped().await;
}

/// The key is the SPIFFE ID of the trust domain, as specified, or only its name.
#[tokio::test]
async fn test_federated_bundles_verify_peers_of_their_trust_domain() {
    let certs = build_spiffe_certs();
    let backend_url = spawn_echo_http_backend().await;
    for key in ["spiffe://untrusted.org", "untrusted.org"] {
        let initial = build_workload_response(
            "spiffe://example.org/ns/edge/sa/aegis",
            &certs.proxy_svid_1,
            &[&certs.ca1_cert],
            vec![
                (key, &certs.foreign_ca_cert),
                // Neither may replace the bundle of the node's own trust domain.
                ("spiffe://example.org", &certs.foreign_ca_cert),
                ("not a trust domain", &certs.foreign_ca_cert),
            ],
        );
        let (socket_uri, _tx) = spawn_mock_workload_api(initial).await;
        let toml = format!(
            r#"
[spiffe]
workload_api_socket = "{socket_uri}"

[listeners]
https_addr = "127.0.0.1:0"

[tls]
spiffe = true
client_auth = "required"
allowed_trust_domains = ["example.org", "untrusted.org"]

[[clusters]]
name = "echo"
endpoints = [{{ url = "{backend_url}" }}]

[[routes]]
name = "all"
backends = [{{ cluster = "echo" }}]
"#
        );
        let cfg = parse_config_str(&toml, false).unwrap();
        let rt = ProxyRuntime::start(cfg, None).await.unwrap();
        let url = format!("https://{}/test", rt.bound_addrs.https.unwrap());
        for svid in [&certs.client_allowed, &certs.client_foreign] {
            let client = mtls_client(&certs.ca1_cert, svid);
            let (status, _) = https_get(&client, &url, None)
                .await
                .unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_eq!(status, StatusCode::OK, "{key}");
        }
        rt.trigger_shutdown();
        rt.wait_stopped().await;
    }
}
