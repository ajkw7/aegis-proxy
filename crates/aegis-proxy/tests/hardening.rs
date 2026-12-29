#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aegis_config::{ProxyConfig, parse_config_str};
use aegis_proxy::ProxyRuntime;
use bytes::Bytes;
use common::{
    MockBackend, TestCerts, fetch_peer_server_cn, get_json, h3_request, make_http_client,
    make_tls_client_config, wait_until,
};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use rustls::HandshakeKind;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

fn config(toml: &str) -> ProxyConfig {
    parse_config_str(toml, false).unwrap()
}

async fn send(
    method: &str,
    url: String,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, HeaderMap, String) {
    let mut req = Request::builder().method(method).uri(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = req.body(Full::new(Bytes::from(body.to_string()))).unwrap();
    let resp = make_http_client().request(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (
        parts.status,
        parts.headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

const STALLED: &str = "HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial";
const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const FAIL: &str = "HTTP/1.1 500 Oops\r\ncontent-length: 0\r\n\r\n";

/// Backend that writes the given bytes for each request head and then keeps the
/// connection open, so a response shorter than its content-length stalls forever.
async fn raw_backend(respond: impl Fn(&str) -> String + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let respond = std::sync::Arc::new(respond);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let respond = std::sync::Arc::clone(&respond);
            tokio::spawn(async move {
                let mut head = Vec::new();
                while let Ok(b) = stream.read_u8().await {
                    head.push(b);
                    if head.ends_with(b"\r\n\r\n") {
                        let out = respond(&String::from_utf8_lossy(&head));
                        head.clear();
                        if stream.write_all(out.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn upstream_body_is_bounded_in_time_and_size() {
    let backend = raw_backend(|head| {
        if head.starts_with("GET /big") {
            format!(
                "HTTP/1.1 200 OK\r\ncontent-length: 2000\r\n\r\n{}",
                "x".repeat(2000)
            )
        } else if head.starts_with("GET /fits") {
            format!(
                "HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n{}",
                "x".repeat(1000)
            )
        } else {
            STALLED.to_string()
        }
    })
    .await;
    let rt = ProxyRuntime::start(
        config(&format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend}" }}]
request_timeout_ms = 300
max_response_bytes = 1000
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
"#
        )),
        None,
    )
    .await
    .unwrap();
    let base = format!("http://{}", rt.bound_addrs.http.unwrap());

    let stalled = timeout(
        Duration::from_secs(5),
        send("GET", format!("{base}/stall"), &[], ""),
    )
    .await
    .expect("a stalled upstream body must not hang the request");
    assert_eq!(stalled.0, StatusCode::GATEWAY_TIMEOUT);

    let fits = send("GET", format!("{base}/fits"), &[], "").await;
    assert_eq!((fits.0, fits.2.len()), (StatusCode::OK, 1000));
    let big = send("GET", format!("{base}/big"), &[], "").await;
    assert_eq!(big.0, StatusCode::BAD_GATEWAY);
    assert!(big.2.contains("max_response_bytes"), "{}", big.2);

    rt.trigger_shutdown();
}

#[tokio::test]
async fn stalled_health_check_does_not_block_other_endpoints() {
    let stalled = raw_backend(|_| STALLED.to_string()).await;
    let failing = raw_backend(|_| FAIL.to_string()).await;
    let healthy = raw_backend(|_| OK.to_string()).await;
    let rt = ProxyRuntime::start(
        config(&format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
[[clusters]]
name = "c"
endpoints = [{{ url = "{stalled}" }}, {{ url = "{failing}" }}, {{ url = "{healthy}" }}]
[clusters.health_check]
path = "/healthz"
interval_ms = 200
timeout_ms = 200
unhealthy_threshold = 1
"#
        )),
        None,
    )
    .await
    .unwrap();
    let stats = format!("http://{}/admin/stats", rt.bound_addrs.admin.unwrap());
    wait_until("both bad endpoints are unhealthy", async || {
        let eps = get_json(&stats).await["clusters"]["c"]["endpoints"].take();
        eps[0]["healthy"] == false && eps[1]["healthy"] == false && eps[2]["healthy"] == true
    })
    .await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn removing_health_checks_restores_unhealthy_endpoints() {
    let backend = raw_backend(|head| {
        if head.starts_with("GET /healthz") {
            FAIL
        } else {
            OK
        }
        .to_string()
    })
    .await;
    let toml = |health: &str| {
        config(&format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend}" }}]
{health}
"#
        ))
    };
    let with_checks = "[clusters.health_check]\npath = \"/healthz\"\nunhealthy_threshold = 1\n";
    let rt = ProxyRuntime::start(toml(with_checks), None).await.unwrap();
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
    wait_until("the endpoint is ejected", async || {
        send("GET", url.clone(), &[], "").await.0 == StatusCode::SERVICE_UNAVAILABLE
    })
    .await;

    // Health survives a reload that keeps the checks, but nothing could restore it without them.
    rt.reload_config(toml(with_checks)).await.unwrap();
    assert_eq!(
        send("GET", url.clone(), &[], "").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    rt.reload_config(toml("")).await.unwrap();
    assert_eq!(send("GET", url.clone(), &[], "").await.0, StatusCode::OK);
    rt.trigger_shutdown();
}

#[tokio::test]
async fn local_rate_limit_state_survives_reload() {
    let backend = raw_backend(|_| OK.to_string()).await;
    let cfg = |rps: f64| {
        config(&format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend}" }}]
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
rate_limit = {{ requests_per_second = {rps:?}, burst = 1 }}
"#
        ))
    };
    let rt = ProxyRuntime::start(cfg(0.01), None).await.unwrap();
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
    assert_eq!(send("GET", url.clone(), &[], "").await.0, StatusCode::OK);
    rt.reload_config(cfg(0.01)).await.unwrap();
    assert_eq!(
        send("GET", url.clone(), &[], "").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Raising the limit takes effect instead of waiting out the old 100 s interval.
    rt.reload_config(cfg(100.0)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    wait_until("the raised limit applies", async || {
        send("GET", url.clone(), &[], "").await.0 == StatusCode::OK
    })
    .await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn peer_sync_window_and_node_id_apply_on_reload() {
    let backend = raw_backend(|_| OK.to_string()).await;
    let cfg = |node: &str, window_ms: u64| {
        config(&format!(
            r#"
node_id = "{node}"
[listeners]
http_addr = "127.0.0.1:0"
[rate_limit.backend]
type = "peer_sync"
window_ms = {window_ms}
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend}" }}]
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
rate_limit = {{ requests_per_second = 0.0000001, burst = 1 }}
"#
        ))
    };
    const HOUR: u64 = 3_600_000;
    let rt = ProxyRuntime::start(cfg("a", 1_000 * HOUR), None)
        .await
        .unwrap();
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
    let status = async || send("GET", url.clone(), &[], "").await.0;
    let node_id = || {
        rt.state
            .load()
            .rate_limiter
            .as_peer_sync()
            .unwrap()
            .node_id()
    };
    assert_eq!(status().await, StatusCode::OK);

    // A new ID does not give clients a new quota.
    rt.reload_config(cfg("b", 1_000 * HOUR)).await.unwrap();
    assert_eq!(node_id(), "b");
    assert_eq!(status().await, StatusCode::TOO_MANY_REQUESTS);

    // Counting starts anew with a new window, but not with the end of a window: at this
    // rate the next request is only due in months.
    for window_ms in [200, 300] {
        rt.reload_config(cfg("b", window_ms)).await.unwrap();
        assert_eq!(status().await, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(2 * window_ms)).await;
        assert_eq!(status().await, StatusCode::TOO_MANY_REQUESTS);
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn stalled_shadow_body_releases_its_slot() {
    let primary = raw_backend(|_| OK.to_string()).await;
    let shadow = raw_backend(|_| STALLED.to_string()).await;
    let rt = ProxyRuntime::start(
        config(&format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
[[clusters]]
name = "c"
endpoints = [{{ url = "{primary}" }}]
[[clusters]]
name = "s"
endpoints = [{{ url = "{shadow}" }}]
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
[routes.shadow]
cluster = "s"
percentage = 100.0
timeout_ms = 100
max_in_flight = 1
"#
        )),
        None,
    )
    .await
    .unwrap();
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
    let stats = format!("http://{}/admin/stats", rt.bound_addrs.admin.unwrap());
    for n in 1..=2 {
        assert_eq!(send("GET", url.clone(), &[], "").await.0, StatusCode::OK);
        wait_until("the shadow request times out", async || {
            get_json(&stats).await["shadows"]["r"]["errors_total"] == n
        })
        .await;
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn forwarded_headers_describe_the_client_connection() {
    let certs = TestCerts::generate();
    let backend = MockBackend::new("b");
    let backend_url = backend.start_http().await;
    let rt = ProxyRuntime::start(
        config(&format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
https_addr = "127.0.0.1:0"
[tls]
cert_path = '{}'
key_path = '{}'
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend_url}" }}]
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
"#,
            certs.server_cert.display(),
            certs.server_key.display()
        )),
        None,
    )
    .await
    .unwrap();
    let plain = format!("127.0.0.1:{}", rt.bound_addrs.http.unwrap().port());
    let tls = format!("localhost:{}", rt.bound_addrs.https.unwrap().port());
    let request = |url: String| {
        Request::builder()
            .uri(url)
            .header("x-forwarded-proto", "spoofed")
            .header("x-forwarded-host", "spoofed.example")
            .body(Full::new(Bytes::new()))
            .unwrap()
    };

    let h2c: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build_http();
    let h1_tls: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build(
        hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(make_tls_client_config(&certs.ca_cert, None, vec![]))
            .https_only()
            .enable_http1()
            .build(),
    );
    let resp = h2c
        .request(request(format!("http://{plain}/")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = h1_tls
        .request(request(format!("https://{tls}/")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let captured = backend.captured.lock().await;
    for (req, proto, host) in [
        (&captured[0], "http", &plain),
        (&captured[1], "https", &tls),
    ] {
        let values = |name: &str| -> Vec<&str> {
            req.headers
                .iter()
                .filter(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
                .collect()
        };
        assert_eq!(values("x-forwarded-proto"), [proto]);
        assert_eq!(values("x-forwarded-host"), [host.as_str()]);
    }
    rt.trigger_shutdown();
}

async fn start_slow_proxy(
    certs: &TestCerts,
    delay_ms: u64,
    drain_ms: u64,
) -> std::sync::Arc<ProxyRuntime> {
    let backend = MockBackend::new("slow");
    backend
        .delay_ms
        .store(delay_ms, std::sync::atomic::Ordering::Relaxed);
    let url = backend.start_http().await;
    ProxyRuntime::start(
        config(&format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
http3_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
drain_timeout_ms = {drain_ms}
[tls]
cert_path = '{}'
key_path = '{}'
[[clusters]]
name = "c"
endpoints = [{{ url = "{url}" }}]
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
"#,
            certs.server_cert.display(),
            certs.server_key.display()
        )),
        None,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn shutdown_drains_requests_and_fails_readyz() {
    let certs = TestCerts::generate();
    let rt = start_slow_proxy(&certs, 1_000, 10_000).await;
    let http = format!("http://{}/", rt.bound_addrs.http.unwrap());
    let readyz = format!("http://{}/readyz", rt.bound_addrs.admin.unwrap());
    let h3_port = rt.bound_addrs.http3.unwrap().port();
    let ca = certs.ca_cert.clone();

    assert_eq!(send("GET", readyz.clone(), &[], "").await.0, StatusCode::OK);
    let h1 = tokio::spawn(async move { send("GET", http, &[], "").await.0 });
    let h3 = tokio::spawn(async move {
        h3_request(h3_port, &ca, None, Method::GET, "/", vec![], Bytes::new()).await
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    rt.trigger_shutdown();

    assert_eq!(
        send("GET", readyz.clone(), &[], "").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(h1.await.unwrap(), StatusCode::OK);
    let (status, _, body) = h3.await.unwrap().expect("the HTTP/3 request must finish");
    assert_eq!(status, StatusCode::OK);
    assert!(!body.is_empty());

    timeout(Duration::from_secs(5), rt.wait_stopped())
        .await
        .expect("drained well before the drain timeout");
    wait_until("the admin listener is closed", async || {
        make_http_client()
            .get(readyz.parse().unwrap())
            .await
            .is_err()
    })
    .await;
}

#[tokio::test]
async fn shutdown_stops_waiting_at_the_drain_timeout() {
    let certs = TestCerts::generate();
    let rt = start_slow_proxy(&certs, 10_000, 700).await;
    let http = format!("http://{}/", rt.bound_addrs.http.unwrap());
    let stuck = tokio::spawn(async move { make_http_client().get(http.parse().unwrap()).await });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let start = std::time::Instant::now();
    rt.trigger_shutdown();
    timeout(Duration::from_secs(5), rt.wait_stopped())
        .await
        .unwrap();
    assert!(
        start.elapsed() >= Duration::from_millis(700),
        "{:?}",
        start.elapsed()
    );
    assert!(
        stuck.await.unwrap().is_err(),
        "the remaining connection is closed"
    );
}

#[tokio::test]
async fn failed_reload_leaves_tls_unchanged() {
    let certs = TestCerts::generate();
    let toml = |cert: &std::path::Path, key: &std::path::Path, extra: &str| {
        format!(
            r#"
[listeners]
https_addr = "127.0.0.1:0"
[tls]
cert_path = '{}'
key_path = '{}'
{extra}
"#,
            cert.display(),
            key.display()
        )
    };
    let rt = ProxyRuntime::start(
        config(&toml(&certs.server_cert, &certs.server_key, "")),
        None,
    )
    .await
    .unwrap();
    let addr = rt.bound_addrs.https.unwrap();

    // New certificate and mandatory mTLS, but a cluster that cannot be built.
    let broken = toml(
        &certs.rotated_server_cert,
        &certs.rotated_server_key,
        &format!(
            r#"
client_auth = "required"
client_ca_path = '{}'
[[clusters]]
name = "c"
endpoints = [{{ url = "https://127.0.0.1:1" }}]
tls = {{ ca_path = '{}' }}
"#,
            certs.ca_cert.display(),
            certs.ca_cert.with_file_name("missing.pem").display()
        ),
    );
    rt.reload_config(config(&broken)).await.unwrap_err();

    assert_eq!(
        fetch_peer_server_cn(addr, &certs.ca_cert).await,
        "localhost"
    );
    assert_eq!(rt.state.load().generation, 1);
    rt.trigger_shutdown();
}

#[tokio::test]
async fn admin_api_requires_its_token_and_redacts_secrets() {
    let rt = ProxyRuntime::start(
        config(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
admin_token = "admin-s3cret"
[rate_limit.backend]
type = "peer_sync"
auth_token = "peer-s3cret"
"#,
        ),
        None,
    )
    .await
    .unwrap();
    let base = format!("http://{}", rt.bound_addrs.admin.unwrap());
    let admin = [("authorization", "Bearer admin-s3cret")];
    let peer = [
        ("authorization", "Bearer peer-s3cret"),
        ("content-type", "application/json"),
    ];

    for (method, path) in [
        ("GET", "/metrics"),
        ("GET", "/admin/config"),
        ("GET", "/admin/stats"),
        ("POST", "/admin/reload"),
    ] {
        let url = format!("{base}{path}");
        assert_eq!(
            send(method, url.clone(), &[], "").await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(method, url.clone(), &peer, "").await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_ne!(
            send(method, url, &admin, "").await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        send("GET", format!("{base}/healthz"), &[], "").await.0,
        StatusCode::OK
    );
    assert_eq!(
        send("GET", format!("{base}/readyz"), &[], "").await.0,
        StatusCode::OK
    );

    let (_, _, body) = send("GET", format!("{base}/admin/config"), &admin, "").await;
    assert!(
        body.contains("\"generation\"") && !body.contains("s3cret"),
        "{body}"
    );

    let sync = format!("{base}/internal/ratelimit/sync");
    let payload = r#"{"node_id":"b","entries":[]}"#;
    assert_eq!(
        send("POST", sync.clone(), &admin, payload).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(send("POST", sync, &peer, payload).await.0, StatusCode::OK);

    rt.trigger_shutdown();
}

async fn start_limited_proxy(
    certs: &TestCerts,
    backend: &str,
    limits: &str,
) -> std::sync::Arc<ProxyRuntime> {
    ProxyRuntime::start(
        config(&format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
https_addr = "127.0.0.1:0"
[listeners.limits]
{limits}
[tls]
cert_path = '{}'
key_path = '{}'
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend}" }}]
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
"#,
            certs.server_cert.display(),
            certs.server_key.display()
        )),
        None,
    )
    .await
    .unwrap()
}

/// Reads until the proxy closes the connection, failing if it stays open.
async fn read_to_close(stream: &mut TcpStream, what: &str) -> String {
    let mut out = Vec::new();
    // A reset counts as closed as well.
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .unwrap_or_else(|_| panic!("{what}: connection was left open"));
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn slow_clients_are_disconnected() {
    let certs = TestCerts::generate();
    let backend = MockBackend::new("b");
    let url = backend.start_http().await;
    let rt = start_limited_proxy(
        &certs,
        &url,
        "header_read_timeout_ms = 400\nbody_read_timeout_ms = 400\ntls_handshake_timeout_ms = 400",
    )
    .await;
    let http = rt.bound_addrs.http.unwrap();
    let https = rt.bound_addrs.https.unwrap();

    for (what, addr, first) in [
        ("silent", http, ""),
        ("partial header", http, "GET / HTTP/1.1\r\nhost: x\r\nx-a"),
        ("partial h2 preface", http, "PRI * HTTP/2.0\r\n"),
        (
            "idle h2",
            http,
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0",
        ),
        ("silent TLS", https, ""),
    ] {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(first.as_bytes()).await.unwrap();
        read_to_close(&mut stream, what).await;
    }

    // One header byte at a time must not extend the deadline.
    let (mut read, mut write) = TcpStream::connect(http).await.unwrap().into_split();
    let trickle = tokio::spawn(async move {
        write.write_all(b"GET / HTTP/1.1\r\nx-a: ").await.unwrap();
        while write.write_all(b"a").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let mut sink = Vec::new();
    let closed = timeout(Duration::from_secs(5), read.read_to_end(&mut sink)).await;
    trickle.abort();
    assert!(closed.is_ok(), "trickled header: connection was left open");

    let mut stream = TcpStream::connect(http).await.unwrap();
    stream
        .write_all(b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 10\r\n\r\nabc")
        .await
        .unwrap();
    let resp = read_to_close(&mut stream, "partial body").await;
    assert!(resp.starts_with("HTTP/1.1 408"), "{resp}");

    // A slow backend is not the client's fault.
    backend
        .delay_ms
        .store(1_200, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        send("GET", format!("http://{http}/"), &[], "").await.0,
        StatusCode::OK
    );
    rt.trigger_shutdown();
}

#[tokio::test]
async fn slow_download_that_makes_progress_is_not_cut() {
    const LEN: usize = 24 * 1024 * 1024;
    let certs = TestCerts::generate();
    let body = "x".repeat(LEN);
    let backend =
        raw_backend(move |_| format!("HTTP/1.1 200 OK\r\ncontent-length: {LEN}\r\n\r\n{body}"))
            .await;
    let rt = start_limited_proxy(&certs, &backend, "header_read_timeout_ms = 400").await;
    // Over TLS, because Windows accepts one large plain write whole, however slow the reader.
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(make_tls_client_config(
        &certs.ca_cert,
        None,
        vec![],
    )));
    let tcp = TcpStream::connect(rt.bound_addrs.https.unwrap())
        .await
        .unwrap();
    let mut stream = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let start = std::time::Instant::now();
    let (mut total, mut buf) = (0, vec![0u8; 256 * 1024]);
    while let Ok(n) = stream.read(&mut buf).await {
        if n == 0 {
            break;
        }
        total += n;
        if start.elapsed() < Duration::from_secs(3) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    assert!(total > LEN, "download was cut after {total} bytes");
    rt.trigger_shutdown();
}

#[tokio::test]
async fn connections_over_the_limit_are_refused() {
    let certs = TestCerts::generate();
    let backend = raw_backend(|_| OK.to_string()).await;
    let rt = start_limited_proxy(&certs, &backend, "max_connections = 2").await;
    let http = rt.bound_addrs.http.unwrap();
    let https = rt.bound_addrs.https.unwrap();

    let first = TcpStream::connect(http).await.unwrap();
    let _second = TcpStream::connect(https).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for addr in [http, https] {
        let mut extra = TcpStream::connect(addr).await.unwrap();
        read_to_close(&mut extra, "over the limit").await;
    }

    drop(first);
    wait_until("a freed slot is reused", async || {
        make_http_client()
            .get(format!("http://{http}/").parse().unwrap())
            .await
            .is_ok()
    })
    .await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn mismatched_certificate_and_key_are_not_loaded() {
    let certs = TestCerts::generate();
    let dir = tempfile::TempDir::new().unwrap();
    let (cert, key) = (dir.path().join("tls.pem"), dir.path().join("tls.key"));
    std::fs::copy(&certs.server_cert, &cert).unwrap();
    std::fs::copy(&certs.server_key, &key).unwrap();
    let cfg = config(&format!(
        "[listeners]\nhttps_addr = \"127.0.0.1:0\"\n[tls]\ncert_path = '{}'\nkey_path = '{}'\n",
        cert.display(),
        key.display()
    ));
    let rt = ProxyRuntime::start(cfg.clone(), None).await.unwrap();
    let addr = rt.bound_addrs.https.unwrap();

    std::fs::copy(&certs.rotated_server_cert, &cert).unwrap();
    for err in [
        rt.reload_config(cfg.clone()).await.unwrap_err(),
        rt.reload_tls_only().await.unwrap_err(),
    ] {
        assert!(
            err.to_string().contains("does not belong to private key"),
            "{err}"
        );
    }
    assert_eq!(rt.state.load().generation, 1);
    assert_eq!(
        fetch_peer_server_cn(addr, &certs.ca_cert).await,
        "localhost"
    );
    assert!(ProxyRuntime::start(cfg.clone(), None).await.is_err());

    // The second half of the rotation makes the pair valid again.
    std::fs::copy(&certs.rotated_server_key, &key).unwrap();
    rt.reload_tls_only().await.unwrap();
    assert_eq!(
        fetch_peer_server_cn(addr, &certs.ca_cert).await,
        "rotated-server"
    );
    rt.trigger_shutdown();
}

#[tokio::test]
async fn web_pages_cannot_use_a_tokenless_admin_api() {
    let rt = ProxyRuntime::start(
        config("[listeners]\nhttp_addr = \"127.0.0.1:0\"\nadmin_addr = \"127.0.0.1:0\"\n"),
        None,
    )
    .await
    .unwrap();
    let url = format!("http://{}/admin/reload", rt.bound_addrs.admin.unwrap());
    let body = "[listeners]\nhttp_addr = \"127.0.0.1:0\"\n";
    let from_page = [
        ("origin", "https://evil.example"),
        ("content-type", "text/plain"),
    ];
    let (status, _, _) = send("POST", url.clone(), &from_page, body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(rt.state.load().generation, 1);

    // DNS rebinding: the page's own host name points at this machine.
    let config_url = url.replace("/admin/reload", "/admin/config");
    let (status, _, _) = send("GET", config_url, &[("host", "evil.example:9090")], "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = send("POST", url, &[], body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rt.state.load().generation, 2);
    rt.trigger_shutdown();
}

#[test]
fn validation_errors_do_not_show_endpoint_credentials() {
    for url in [
        "ftp://user:s3cret@host",
        "http://user:s3cret@host:99999",
        "http://user:s3cret@host",
    ] {
        let toml = format!(
            "[listeners]\nhttp_addr = \"127.0.0.1:0\"\n[[clusters]]\nname = \"c\"\nendpoints = [{{ url = \"{url}\", weight = 0 }}]\n"
        );
        let error = parse_config_str(&toml, false).unwrap_err().to_string();
        assert!(error.contains("weight must be > 0"), "{error}");
        assert!(
            !error.contains("s3cret") && !error.contains("user"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn endpoint_credentials_are_not_shown() {
    let backend = raw_backend(|_| OK.to_string()).await;
    let with_credentials = backend.replace("http://", "http://user:s3cret@");
    let rt = ProxyRuntime::start(
        config(&format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
[[clusters]]
name = "c"
endpoints = [{{ url = "{with_credentials}" }}]
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
"#
        )),
        None,
    )
    .await
    .unwrap();
    let host = backend.trim_start_matches("http://");

    let proxy = format!("http://{}/", rt.bound_addrs.http.unwrap());
    let (status, headers, _) = send("GET", proxy, &[], "").await;
    assert_eq!(status, StatusCode::OK);
    let upstream = headers["x-aegis-upstream"].to_str().unwrap();
    let stats = format!("http://{}/admin/stats", rt.bound_addrs.admin.unwrap());
    let (_, _, stats) = send("GET", stats, &[], "").await;
    for shown in [upstream, stats.as_str()] {
        assert!(shown.contains(host), "{shown}");
        assert!(
            !shown.contains("s3cret") && !shown.contains("user"),
            "{shown}"
        );
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn upstream_sni_overrides_the_endpoint_host() {
    let certs = TestCerts::generate();
    let backend = MockBackend::new("b").start_mtls_https(&certs).await;
    let toml = |sni: &str| {
        format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend}" }}]
[clusters.tls]
ca_path = '{}'
client_cert_path = '{}'
client_key_path = '{}'
sni = "{sni}"
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
"#,
            certs.ca_cert.display(),
            certs.client_cert.display(),
            certs.client_key.display()
        )
    };
    // The certificate is valid for `localhost` and for the endpoint's IP address.
    for (sni, expected) in [
        ("localhost", StatusCode::OK),
        ("other.example", StatusCode::BAD_GATEWAY),
    ] {
        let rt = ProxyRuntime::start(config(&toml(sni)), None).await.unwrap();
        let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
        assert_eq!(send("GET", url, &[], "").await.0, expected, "{sni}");
        rt.trigger_shutdown();
    }
    let err = ProxyRuntime::start(config(&toml("not a name")), None)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("tls.sni"), "{err}");
}

#[tokio::test]
async fn forwarded_client_addresses_are_only_believed_from_trusted_proxies() {
    let backend = MockBackend::new("b");
    let backend_url = backend.start_http().await;
    let toml = |trusted: &str| {
        format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
trusted_proxies = [{trusted}]
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend_url}" }}]
[[routes]]
name = "internal"
headers = {{ x-real-ip = "10.0.0.1" }}
backends = [{{ cluster = "c" }}]
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
[routes.rate_limit]
requests_per_second = 0.001
burst = 1
"#
        )
    };
    let seen = async |name: &str| -> Option<String> {
        let captured = backend.captured.lock().await;
        let headers = &captured.last().unwrap().headers;
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    let rt = ProxyRuntime::start(config(&toml("")), None).await.unwrap();
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());

    let spoofed = [
        ("x-forwarded-for", "1.1.1.1"),
        ("forwarded", "for=1.1.1.1"),
        ("x-real-ip", "10.0.0.1"),
    ];
    let (status, headers, _) = send("GET", url.clone(), &spoofed, "").await;
    assert_eq!(
        (status, &headers["x-aegis-route"]),
        (StatusCode::OK, &"r".parse().unwrap())
    );
    assert_eq!(seen("x-forwarded-for").await.as_deref(), Some("127.0.0.1"));
    assert_eq!(seen("forwarded").await, None);
    assert_eq!(seen("x-real-ip").await, None);
    // A different made-up address is still the same client.
    let (status, _, _) = send("GET", url.clone(), &[("x-forwarded-for", "2.2.2.2")], "").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // A reload applies the setting: now the forwarded address identifies the client.
    rt.reload_config(config(&toml("\"127.0.0.0/8\"")))
        .await
        .unwrap();
    for (xff, expected) in [
        ("1.1.1.1", StatusCode::OK),
        ("2.2.2.2", StatusCode::OK),
        ("9.9.9.9, 2.2.2.2", StatusCode::TOO_MANY_REQUESTS),
    ] {
        let (status, _, _) = send("GET", url.clone(), &[("x-forwarded-for", xff)], "").await;
        assert_eq!(status, expected, "{xff}");
    }
    assert_eq!(
        seen("x-forwarded-for").await.as_deref(),
        Some("2.2.2.2, 127.0.0.1")
    );
    rt.trigger_shutdown();
}

#[tokio::test]
async fn clients_cannot_remove_or_forge_the_proxys_identity_headers() {
    let certs = TestCerts::generate();
    let (primary, shadow) = (MockBackend::new("primary"), MockBackend::new("shadow"));
    primary
        .fail_500
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let (primary_url, shadow_url) = (primary.start_http().await, shadow.start_http().await);
    let rt = ProxyRuntime::start(
        config(&format!(
            r#"
[listeners]
https_addr = "127.0.0.1:0"
[tls]
cert_path = '{}'
key_path = '{}'
client_auth = "optional"
client_ca_path = '{}'
[[clusters]]
name = "primary"
endpoints = [{{ url = "{primary_url}" }}]
[[clusters]]
name = "shadow"
endpoints = [{{ url = "{shadow_url}" }}]
[[routes]]
name = "r"
backends = [{{ cluster = "primary" }}]
retries = {{ max_attempts = 2, retry_on_statuses = [500] }}
shadow = {{ cluster = "shadow", percentage = 100.0 }}
"#,
            certs.server_cert.display(),
            certs.server_key.display(),
            certs.ca_cert.display()
        )),
        None,
    )
    .await
    .unwrap();
    let url = format!(
        "https://localhost:{}/",
        rt.bound_addrs.https.unwrap().port()
    );

    let identity = (certs.client_cert.as_path(), certs.client_key.as_path());
    for (identity, expected_cn) in [(Some(identity), Some("service-alpha")), (None, None)] {
        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build(
            hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(make_tls_client_config(&certs.ca_cert, identity, vec![]))
                .https_only()
                .enable_http1()
                .build(),
        );
        let req = Request::builder()
            .uri(&url)
            .header(
                "connection",
                "x-forwarded-for, X-Client-Cert-CN, x-client-cert-subject",
            )
            .header(
                "connection",
                "x-client-cert-fingerprint, x-forwarded-proto, x-forwarded-host, x-hop",
            )
            .header("x-hop", "1")
            .header("x-forwarded-for", "6.6.6.6")
            .header("x-forwarded-proto", "forged")
            .header("x-forwarded-host", "forged")
            .header("x-client-cert-cn", "forged")
            .header("x-client-cert-subject", "forged")
            .header("x-client-cert-fingerprint", "forged")
            .body(Full::new(Bytes::new()))
            .unwrap();
        client.request(req).await.unwrap();
        wait_until("the request is shadowed", async || {
            !shadow.captured.lock().await.is_empty()
        })
        .await;

        let mut seen = std::mem::take(&mut *primary.captured.lock().await);
        assert_eq!(seen.len(), 2, "one attempt and one retry");
        seen.append(&mut *shadow.captured.lock().await);
        for req in &seen {
            let values = |name: &str| -> Vec<&str> {
                let named = req.headers.iter().filter(|(k, _)| k == name);
                named.map(|(_, v)| v.as_str()).collect()
            };
            assert_eq!(
                (values("x-forwarded-for"), values("x-client-cert-cn")),
                (vec!["127.0.0.1"], Vec::from_iter(expected_cn))
            );
            assert_eq!(values("x-forwarded-proto"), ["https"]);
            assert!(values("x-forwarded-host")[0].starts_with("localhost:"));
            for name in ["x-client-cert-subject", "x-client-cert-fingerprint"] {
                assert_eq!(
                    values(name).len(),
                    usize::from(expected_cn.is_some()),
                    "{name}"
                );
            }
            assert!(
                !req.headers
                    .iter()
                    .any(|(_, v)| v.contains("forged") || v == "6.6.6.6")
            );
            assert!(values("connection").is_empty() && values("x-hop").is_empty());
        }
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn forwarded_proto_and_host_are_only_kept_from_trusted_proxies() {
    let backend = MockBackend::new("b");
    let backend_url = backend.start_http().await;
    let toml = |trusted: &str| {
        format!(
            r#"
[listeners]
http_addr = "127.0.0.1:0"
trusted_proxies = [{trusted}]
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend_url}" }}]
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
"#
        )
    };
    let rt = ProxyRuntime::start(config(&toml("\"10.0.0.1\"")), None)
        .await
        .unwrap();
    let own_host = rt.bound_addrs.http.unwrap().to_string();
    let url = format!("http://{own_host}/");
    let forwarded = async |protos: &[&str], hosts: &[&str]| -> (Vec<String>, Vec<String>) {
        let protos = protos.iter().map(|v| ("x-forwarded-proto", *v));
        let sent: Vec<_> = protos
            .chain(hosts.iter().map(|v| ("x-forwarded-host", *v)))
            .collect();
        assert_eq!(send("GET", url.clone(), &sent, "").await.0, StatusCode::OK);
        let req = backend.captured.lock().await.pop().unwrap();
        let values = |name: &str| {
            let named = req.headers.iter().filter(|(k, _)| k == name);
            named.map(|(_, v)| v.clone()).collect()
        };
        (values("x-forwarded-proto"), values("x-forwarded-host"))
    };
    let one = |v: &str| vec![v.to_string()];

    let from_untrusted = forwarded(&["https"], &["shop.example"]).await;
    assert_eq!(from_untrusted, (one("http"), one(&own_host)));

    rt.reload_config(config(&toml("\"127.0.0.1\"")))
        .await
        .unwrap();
    for host in ["shop.example", "shop.example:8443", "[2001:db8::1]:443"] {
        assert_eq!(
            forwarded(&["https"], &[host]).await,
            (one("https"), one(host))
        );
    }
    // Each header falls back on its own.
    assert_eq!(
        forwarded(&["https"], &[]).await,
        (one("https"), one(&own_host))
    );
    assert_eq!(
        forwarded(&[], &["shop.example"]).await,
        (one("http"), one("shop.example"))
    );

    let bad_protos: [&[&str]; 5] = [
        &[""],
        &["HTTPS"],
        &["ftp"],
        &["https, https"],
        &["https", "https"],
    ];
    for protos in bad_protos {
        assert_eq!(forwarded(protos, &[]).await.0, one("http"), "{protos:?}");
    }
    let bad_hosts: [&[&str]; 9] = [
        &[""],
        &["a b"],
        &["https://shop.example"],
        &["shop.example/path"],
        &["user@shop.example"],
        &["shop.example:port"],
        &[":443"],
        &["a.example,b.example"],
        &["a.example", "a.example"],
    ];
    for hosts in bad_hosts {
        assert_eq!(forwarded(&[], hosts).await.1, one(&own_host), "{hosts:?}");
    }
    rt.trigger_shutdown();
}

/// Config with a single route to `backend`; `route` ends the file.
fn simple_config(listeners: &str, backend: &str, cluster: &str, route: &str) -> String {
    format!(
        r#"
[listeners]
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
{listeners}
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend}" }}]
{cluster}
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
{route}
"#
    )
}

fn tls_section(cert: &Path, key: &Path, rest: &str) -> String {
    format!(
        "[tls]\ncert_path = '{}'\nkey_path = '{}'\n{rest}",
        cert.display(),
        key.display()
    )
}

/// Makes a request over a new connection. Returns how its TLS session began, and whether
/// the request was answered.
async fn tls_request(
    client: &Arc<rustls::ClientConfig>,
    addr: SocketAddr,
) -> (HandshakeKind, bool) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(client));
    let Ok(mut stream) = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
    else {
        return (HandshakeKind::Full, false);
    };
    let _ = stream
        .write_all(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
        .await;
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out).await;
    let kind = stream.get_ref().1.handshake_kind().unwrap();
    (kind, out.starts_with(b"HTTP/1.1 200"))
}

#[tokio::test]
async fn tls_sessions_end_with_the_client_certificate_rules_they_began_under() {
    let certs = TestCerts::generate();
    let backend = raw_backend(|_| OK.to_string()).await;
    let other_ca = certs._dir.path().join("bad-ca.pem");
    let cfg = |mode: &str, ca: &Path, rotated: bool| {
        let (cert, key) = if rotated {
            (&certs.rotated_server_cert, &certs.rotated_server_key)
        } else {
            (&certs.server_cert, &certs.server_key)
        };
        let auth = format!(
            "client_auth = \"{mode}\"\nclient_ca_path = '{}'",
            ca.display()
        );
        let tls = tls_section(cert, key, &auth);
        config(&simple_config(
            &format!("https_addr = \"127.0.0.1:0\"\n{tls}"),
            &backend,
            "",
            "",
        ))
    };
    let identity = (certs.client_cert.as_path(), certs.client_key.as_path());
    let client = |version, identity| Arc::new(tls_client(&certs.ca_cert, identity, version));

    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let v = version.version;
        for (mode, identity) in [("required", Some(identity)), ("off", None)] {
            let rt = ProxyRuntime::start(cfg(mode, &certs.ca_cert, false), None)
                .await
                .unwrap();
            let addr = rt.bound_addrs.https.unwrap();
            let old = client(version, identity);
            assert_eq!(tls_request(&old, addr).await, (HandshakeKind::Full, true));
            assert_eq!(
                tls_request(&old, addr).await,
                (HandshakeKind::Resumed, true),
                "{v:?}"
            );

            // Neither a reload nor a new server certificate changes the rules.
            for rotated in [false, true] {
                let same = cfg(mode, &certs.ca_cert, rotated);
                rt.reload_config(same).await.unwrap();
                rt.reload_tls_only().await.unwrap();
                assert_eq!(
                    tls_request(&old, addr).await,
                    (HandshakeKind::Resumed, true),
                    "{v:?} {mode} after an unrelated reload"
                );
            }

            rt.reload_config(cfg("required", &other_ca, true))
                .await
                .unwrap();
            for client in [&client(version, identity), &old] {
                let (kind, answered) = tls_request(client, addr).await;
                assert_eq!(kind, HandshakeKind::Full, "{v:?} {mode}");
                assert!(!answered, "{v:?} {mode}: the certificate is not acceptable");
            }
            rt.trigger_shutdown();
        }
    }
}

fn tls_client(
    ca: &Path,
    identity: Option<(&Path, &Path)>,
    version: &'static rustls::SupportedProtocolVersion,
) -> rustls::ClientConfig {
    use aegis_proxy::tls::{load_certs, load_private_key, load_root_store};
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(load_root_store(ca).unwrap());
    match identity {
        Some((cert, key)) => builder
            .with_client_auth_cert(load_certs(cert).unwrap(), load_private_key(key).unwrap())
            .unwrap(),
        None => builder.with_no_client_auth(),
    }
}

#[tokio::test]
async fn quic_sessions_do_not_outlive_the_client_certificate_rules() {
    let certs = TestCerts::generate();
    let backend = raw_backend(|_| OK.to_string()).await;
    let cfg = |mode: &str| {
        let auth = format!(
            "client_auth = \"{mode}\"\nclient_ca_path = '{}'",
            certs.ca_cert.display()
        );
        let tls = tls_section(&certs.server_cert, &certs.server_key, &auth);
        config(&simple_config(
            &format!("http3_addr = \"127.0.0.1:0\"\n{tls}"),
            &backend,
            "",
            "",
        ))
    };
    let rt = ProxyRuntime::start(cfg("off"), None).await.unwrap();
    let tls = make_tls_client_config(&certs.ca_cert, None, vec![b"h3".to_vec()]);
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let addr = rt.bound_addrs.http3.unwrap();
    // Whether the server is still fine with the connection after a while.
    let accepted = async || match endpoint.connect(addr, "localhost").unwrap().await {
        Ok(conn) => timeout(Duration::from_millis(500), conn.closed())
            .await
            .is_err(),
        Err(_) => false,
    };
    assert!(accepted().await);
    rt.reload_config(cfg("off")).await.unwrap();
    assert!(accepted().await);
    rt.reload_config(cfg("required")).await.unwrap();
    assert!(!accepted().await);
    rt.trigger_shutdown();
}

type TlsClient = tokio_rustls::client::TlsStream<TcpStream>;

/// Reads until the data ends with `end`. Returns whether it came.
async fn receives(stream: &mut TlsClient, end: &str) -> bool {
    let mut out = Vec::new();
    while !out.ends_with(end.as_bytes()) {
        match timeout(Duration::from_secs(5), stream.read_u8()).await {
            Ok(Ok(b)) => out.push(b),
            _ => return false,
        }
    }
    true
}

async fn ask(stream: &mut TlsClient, path: &str, answer: &str) -> bool {
    let request = format!("GET {path} HTTP/1.1\r\nhost: x\r\n\r\n");
    stream.write_all(request.as_bytes()).await.is_ok() && receives(stream, answer).await
}

/// How long the server keeps the connection open, at most five seconds.
async fn time_to_close(stream: &mut TlsClient) -> Duration {
    let start = std::time::Instant::now();
    let mut buf = [0; 1024];
    let closed = async { while matches!(stream.read(&mut buf).await, Ok(1..)) {} };
    let _ = timeout(Duration::from_secs(5), closed).await;
    start.elapsed()
}

#[tokio::test]
async fn open_connections_end_when_their_certificate_is_no_longer_accepted() {
    const DRAIN: Duration = Duration::from_millis(1_000);
    let certs = TestCerts::generate();
    let backend = raw_backend(|head| {
        let events = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                      transfer-encoding: chunked\r\n\r\n7\r\npartial\r\n";
        let unfinished = head.starts_with("GET /events");
        if unfinished { events } else { OK }.to_string()
    })
    .await;
    let other_ca = certs._dir.path().join("bad-ca.pem");
    let cfg = |mode: &str, ca: &Path| {
        let auth = format!(
            "client_auth = \"{mode}\"\nclient_ca_path = '{}'",
            ca.display()
        );
        let tls = tls_section(&certs.server_cert, &certs.server_key, &auth);
        let listeners = format!(
            "https_addr = \"127.0.0.1:0\"\nhttp3_addr = \"127.0.0.1:0\"\n\
             drain_timeout_ms = {}\n{tls}",
            DRAIN.as_millis()
        );
        config(&simple_config(&listeners, &backend, "", ""))
    };
    let rt = ProxyRuntime::start(cfg("optional", &certs.ca_cert), None)
        .await
        .unwrap();
    let https = rt.bound_addrs.https.unwrap();
    let identity = Some((certs.client_cert.as_path(), certs.client_key.as_path()));
    let connect = async |identity| {
        let tls = make_tls_client_config(&certs.ca_cert, identity, vec![]);
        let tcp = TcpStream::connect(https).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap()
    };
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut connect_quic = async |identity| {
        let tls = make_tls_client_config(&certs.ca_cert, identity, vec![b"h3".to_vec()]);
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let addr = rt.bound_addrs.http3.unwrap();
        endpoint.connect(addr, "localhost").unwrap().await.unwrap()
    };
    let quic_closes =
        async |conn: &quinn::Connection, limit| timeout(limit, conn.closed()).await.is_ok();

    let (mut known, mut unknown) = (connect(identity).await, connect(None).await);
    let (known_quic, unknown_quic) = (connect_quic(identity).await, connect_quic(None).await);
    assert!(ask(&mut known, "/", "ok").await && ask(&mut unknown, "/", "ok").await);

    // Only the client without a certificate is affected.
    rt.reload_config(cfg("required", &certs.ca_cert))
        .await
        .unwrap();
    assert!(time_to_close(&mut unknown).await < DRAIN);
    assert!(quic_closes(&unknown_quic, Duration::from_secs(5)).await);
    assert!(!quic_closes(&known_quic, Duration::from_millis(300)).await);
    assert!(ask(&mut known, "/", "ok").await);

    // Now the other one is. Its request in progress has until the drain timeout.
    let mut busy = connect(identity).await;
    assert!(ask(&mut busy, "/events", "partial\r\n").await);
    rt.reload_config(cfg("required", &other_ca)).await.unwrap();
    let (idle, busy) = tokio::join!(time_to_close(&mut known), time_to_close(&mut busy));
    assert!(idle < DRAIN / 2, "{idle:?}");
    assert!(busy > DRAIN / 2 && busy < DRAIN * 3, "{busy:?}");
    assert!(quic_closes(&known_quic, Duration::from_secs(5)).await);

    // Connections without TLS have no certificate to lose.
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
    assert_eq!(send("GET", url, &[], "").await.0, StatusCode::OK);
    rt.trigger_shutdown();
}

#[tokio::test]
async fn files_named_by_a_reloaded_config_are_watched() {
    const PASS: &str = include_str!("../../aegis-wasm/tests/noop.wat");
    let certs = TestCerts::generate();
    let plain = MockBackend::new("plain").start_http().await;
    let mtls = MockBackend::new("mtls").start_mtls_https(&certs).await;
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    for sub in ["old", "new"] {
        std::fs::create_dir(d.join(sub)).unwrap();
        std::fs::copy(&certs.server_cert, d.join(sub).join("cert.pem")).unwrap();
        std::fs::copy(&certs.server_key, d.join(sub).join("key.pem")).unwrap();
    }
    // Not the CA that the upstream's certificate comes from, for now.
    let ca = d.join("new").join("ca.pem");
    std::fs::copy(certs._dir.path().join("bad-ca.pem"), &ca).unwrap();
    std::fs::write(d.join("new").join("f.wat"), PASS).unwrap();

    let cfg = |sub: &str, backend: &str, cluster: &str, route: &str| {
        let sub = d.join(sub);
        let tls = tls_section(&sub.join("cert.pem"), &sub.join("key.pem"), "");
        let listeners = format!("https_addr = \"127.0.0.1:0\"\n{tls}");
        simple_config(&listeners, backend, cluster, route)
    };
    let path = d.join("aegis.toml");
    let first = cfg("old", &plain, "", "");
    std::fs::write(&path, &first).unwrap();
    let rt = ProxyRuntime::start(config(&first), Some(path.clone()))
        .await
        .unwrap();
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
    let status = async || send("GET", url.clone(), &[], "").await.0;
    assert_eq!(status().await, StatusCode::OK);

    let upstream_tls = format!(
        "tls = {{ ca_path = '{}', client_cert_path = '{}', client_key_path = '{}' }}",
        ca.display(),
        certs.client_cert.display(),
        certs.client_key.display()
    );
    let filter = "wasm_filters = [\"f\"]\n[[wasm_filters]]\nname = \"f\"\npath = \"new/f.wat\"";
    std::fs::write(&path, cfg("new", &mtls, &upstream_tls, filter)).unwrap();
    let generation = || rt.state.load().generation;
    wait_until("the new config is active", async || {
        rt.state.load().config.wasm_filters.len() == 1
    })
    .await;
    // Until the events of the config file have settled.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(status().await, StatusCode::BAD_GATEWAY);

    let before = generation();
    std::fs::copy(&certs.ca_cert, &ca).unwrap();
    wait_until("the upstream's CA is loaded", async || {
        status().await == StatusCode::OK
    })
    .await;
    assert_eq!(generation(), before, "only TLS files have changed");

    std::fs::copy(&certs.rotated_server_cert, d.join("new/cert.pem")).unwrap();
    std::fs::copy(&certs.rotated_server_key, d.join("new/key.pem")).unwrap();
    let https = rt.bound_addrs.https.unwrap();
    wait_until("the listener's certificate is loaded", async || {
        fetch_peer_server_cn(https, &certs.ca_cert).await == "rotated-server"
    })
    .await;

    let before = generation();
    std::fs::write(d.join("new/f.wat"), format!("{PASS}\n")).unwrap();
    wait_until("the filter is loaded", async || generation() > before).await;
    assert_eq!(status().await, StatusCode::OK);
    rt.trigger_shutdown();
}

#[tokio::test]
async fn paths_with_dot_segments_are_refused_and_others_left_alone() {
    let backend = MockBackend::new("b");
    let url = backend.start_http().await;
    let route = r#"path_match = { type = "prefix", value = "/api" }"#;
    let rt = ProxyRuntime::start(config(&simple_config("", &url, "", route)), None)
        .await
        .unwrap();
    let base = format!("http://{}", rt.bound_addrs.http.unwrap());
    for path in [
        "/api/../internal/x",
        "/api/%2e%2E/internal/x",
        "/api/x%2f..%2F..%2finternal",
        "/api/./x",
    ] {
        let (status, _, body) = send("GET", format!("{base}{path}"), &[], "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
    }
    assert_eq!(backend.hits.load(Ordering::Relaxed), 0);

    for path in ["/api/a%2Fb/%7Ex/%2ehidden", "/api//x..y/..."] {
        let url = format!("{base}{path}?next=/../%2e%2e");
        assert_eq!(send("GET", url, &[], "").await.0, StatusCode::OK);
        assert_eq!(backend.captured.lock().await.last().unwrap().path, path);
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn only_verified_certificate_headers_select_a_route() {
    let certs = TestCerts::generate();
    let backend = raw_backend(|_| OK.to_string()).await;
    let auth = format!(
        "client_auth = \"optional\"\nclient_ca_path = '{}'",
        certs.ca_cert.display()
    );
    let tls = tls_section(&certs.server_cert, &certs.server_key, &auth);
    let rt = ProxyRuntime::start(
        config(&simple_config(
            &format!("https_addr = \"127.0.0.1:0\"\n{tls}"),
            &backend,
            "",
            r#"headers = { "x-client-cert-cn" = "service-alpha" }"#,
        )),
        None,
    )
    .await
    .unwrap();
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
    let forged = [("x-client-cert-cn", "service-alpha")];
    let (status, ..) = send("GET", url, &forged, "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let https = rt.bound_addrs.https.unwrap();
    let identity = (certs.client_cert.as_path(), certs.client_key.as_path());
    for (identity, expected) in [(None, false), (Some(identity), true)] {
        let client = make_tls_client_config(&certs.ca_cert, identity, vec![]);
        assert_eq!(tls_request(&Arc::new(client), https).await.1, expected);
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn alt_svc_port_follows_the_config() {
    let certs = TestCerts::generate();
    let backend = raw_backend(|_| OK.to_string()).await;
    let tls = tls_section(&certs.server_cert, &certs.server_key, "");
    let cfg = |port: &str| {
        let listeners = format!("http3_addr = \"127.0.0.1:0\"\n{port}\n{tls}");
        config(&simple_config(&listeners, &backend, "", ""))
    };
    let rt = ProxyRuntime::start(cfg(""), None).await.unwrap();
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
    let announced = async || {
        let (_, headers, _) = send("GET", url.clone(), &[], "").await;
        let value = headers["alt-svc"].to_str().unwrap().to_owned();
        value.split('"').nth(1).unwrap()[1..]
            .parse::<u16>()
            .unwrap()
    };
    let bound = rt.bound_addrs.http3.unwrap().port();
    assert_eq!(announced().await, bound);
    for (setting, expected) in [
        ("alt_svc_port = 1111", 1111),
        ("alt_svc_port = 2222", 2222),
        ("", bound),
    ] {
        rt.reload_config(cfg(setting)).await.unwrap();
        assert_eq!(announced().await, expected);
        let active = rt.state.load().config.listeners.alt_svc_port;
        assert_eq!(active, Some(expected));
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn failed_and_refused_requests_do_not_adjust_the_concurrency_limit() {
    let backend = MockBackend::new("b");
    backend.fail_500.store(true, Ordering::Relaxed);
    let url = backend.start_http().await;
    let cluster = "circuit_breaker = { consecutive_failures = 3, open_duration_ms = 200 }\n\
                   concurrency_limit = { window_ms = 10 }";
    let rt = ProxyRuntime::start(config(&simple_config("", &url, cluster, "")), None)
        .await
        .unwrap();
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
    let stats = format!("http://{}/admin/stats", rt.bound_addrs.admin.unwrap());
    let sample = async || {
        let stats = get_json(&stats).await;
        stats["clusters"]["c"]["concurrency"]["sample_rtt_ms"].clone()
    };
    let mut refused = 0;
    for _ in 0..10 {
        let (status, ..) = send("GET", url.clone(), &[], "").await;
        refused += usize::from(status == StatusCode::SERVICE_UNAVAILABLE);
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
    assert!(refused >= 3, "the breaker refused {refused} requests");
    assert!(sample().await.is_null(), "{}", sample().await);

    backend.fail_500.store(false, Ordering::Relaxed);
    backend.delay_ms.store(20, Ordering::Relaxed);
    wait_until("an answer is measured", async || {
        send("GET", url.clone(), &[], "").await;
        sample().await.as_f64().is_some_and(|ms| ms >= 20.0)
    })
    .await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn https_peers_are_contacted_over_tls() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = peer.local_addr().unwrap();
    let backend = raw_backend(|_| OK.to_string()).await;
    let rate_limit = format!(
        "[rate_limit.backend]\ntype = \"peer_sync\"\npeers = [\"https://{addr}\"]\n\
         sync_interval_ms = 20"
    );
    let route = "rate_limit = { requests_per_second = 100.0, burst = 10 }";
    let rt = ProxyRuntime::start(
        config(&simple_config(&rate_limit, &backend, "", route)),
        None,
    )
    .await
    .unwrap();
    let url = format!("http://{}/", rt.bound_addrs.http.unwrap());
    assert_eq!(send("GET", url, &[], "").await.0, StatusCode::OK);
    let contact = async { peer.accept().await.unwrap().0.read_u8().await.unwrap() };
    let first = timeout(Duration::from_secs(5), contact).await.unwrap();
    assert_eq!(first, 0x16, "the first byte of a TLS handshake");
    rt.trigger_shutdown();
}
