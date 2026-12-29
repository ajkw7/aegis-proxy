#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_config::{
    ClusterConfig, EndpointConfig, ListenersConfig, PathMatchConfig, ProxyConfig, RouteConfig,
    WasmFilterConfig,
};
use aegis_proxy::ProxyRuntime;
use axum::Router as AxumRouter;
use axum::http::HeaderMap;
use axum::routing::any;
use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpListener;

const DEFAULT_FUEL: u64 = 5_000_000;
const DEFAULT_MEM: usize = 4 * 1024 * 1024;

fn guest_component_path() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let proxy_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest = proxy_dir
            .parent()
            .unwrap()
            .join("aegis-wasm")
            .join("test-guest")
            .join("Cargo.toml");
        let output = Command::new(env!("CARGO"))
            .args([
                "build",
                "--locked",
                "--manifest-path",
                manifest.to_str().unwrap(),
                "--target",
                "wasm32-wasip2",
                "--release",
            ])
            .output()
            .expect("failed to invoke cargo for test-guest");
        assert!(
            output.status.success(),
            "test-guest build failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        proxy_dir
            .parent()
            .unwrap()
            .join("aegis-wasm")
            .join("test-guest")
            .join("target")
            .join("wasm32-wasip2")
            .join("release")
            .join("aegis_wasm_test_guest.wasm")
    })
}

fn filter_cfg(
    name: &str,
    path: PathBuf,
    mode: &str,
    fail_open: bool,
    max_fuel: u64,
) -> WasmFilterConfig {
    let mut config = HashMap::new();
    config.insert("mode".to_string(), mode.to_string());
    WasmFilterConfig {
        name: name.into(),
        path,
        fail_open,
        max_fuel,
        max_memory_bytes: DEFAULT_MEM,
        config,
    }
}

async fn start_echo_upstream(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = AxumRouter::new().fallback(any(move |uri: axum::http::Uri, headers: HeaderMap| {
        let hits = Arc::clone(&hits);
        async move {
            hits.fetch_add(1, Ordering::Relaxed);
            let tag = headers
                .get("x-from-wasm")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("none");
            format!("path={}|tag={tag}", uri.path())
        }
    }));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn base_config(
    upstream: SocketAddr,
    wasm_filters: Vec<WasmFilterConfig>,
    route_filters: Vec<String>,
) -> ProxyConfig {
    ProxyConfig {
        node_id: "wasm-test".into(),
        listeners: ListenersConfig {
            http_addr: Some("127.0.0.1:0".into()),
            https_addr: None,
            http3_addr: None,
            admin_addr: Some("127.0.0.1:0".into()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 2_000,
            max_body_bytes: 1024 * 1024,
            limits: Default::default(),
            trusted_proxies: vec![],
        },
        tls: None,
        spiffe: None,
        rate_limit: None,
        gateway: None,
        clusters: vec![ClusterConfig {
            name: "echo".into(),
            lb_policy: Default::default(),
            ewma_decay_ms: 10_000,
            endpoints: vec![EndpointConfig {
                url: format!("http://{upstream}"),
                weight: 1,
            }],
            http2_prior_knowledge: false,
            connect_timeout_ms: 2_000,
            request_timeout_ms: 5_000,
            max_response_bytes: 1024 * 1024,
            tls: None,
            health_check: None,
            circuit_breaker: None,
            concurrency_limit: None,
        }],
        routes: vec![RouteConfig {
            name: "r".into(),
            hosts: vec![],
            path_match: PathMatchConfig::Prefix("/".into()),
            methods: vec![],
            headers: HashMap::new(),
            strip_prefix: None,
            rewrite_prefix: None,
            request_headers_add: HashMap::new(),
            response_headers_add: HashMap::new(),
            backends: vec![aegis_config::WeightedBackend {
                cluster: "echo".into(),
                weight: 1,
            }],
            timeout_ms: None,
            retries: None,
            rate_limit: None,
            concurrency_limit: None,
            shadow: None,
            wasm_filters: route_filters,
            ..Default::default()
        }],
        wasm_filters,
    }
}

async fn http_get(addr: SocketAddr, path: &str) -> (http::StatusCode, HeaderMap, String) {
    let client: Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .uri(format!("http://{addr}{path}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn wasm_filter_rewrites_request_and_response() {
    let filter_path = guest_component_path().to_path_buf();
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = start_echo_upstream(Arc::clone(&hits)).await;
    let cfg = base_config(
        upstream,
        vec![filter_cfg(
            "rewrite",
            filter_path,
            "proxy_rewrite",
            false,
            DEFAULT_FUEL,
        )],
        vec!["rewrite".into()],
    );
    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();

    let (status, headers, body) = http_get(http_addr, "/orig").await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(body, "path=/v2/ok|tag=hello");
    assert_eq!(headers.get("x-wasm-resp").unwrap(), "yes");
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    rt.trigger_shutdown();
    rt.wait_stopped().await;
}

#[tokio::test]
async fn wasm_filter_short_circuits_before_upstream() {
    let filter_path = guest_component_path().to_path_buf();
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = start_echo_upstream(Arc::clone(&hits)).await;
    let cfg = base_config(
        upstream,
        vec![filter_cfg(
            "auth",
            filter_path,
            "proxy_auth",
            false,
            DEFAULT_FUEL,
        )],
        vec!["auth".into()],
    );
    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();
    let admin_addr = rt.bound_addrs.admin.unwrap();

    let (status, _, body) = http_get(http_addr, "/private").await;
    assert_eq!(status, http::StatusCode::UNAUTHORIZED);
    assert_eq!(body, "denied");
    assert_eq!(hits.load(Ordering::Relaxed), 0);

    let (_, _, metrics) = http_get(admin_addr, "/metrics").await;
    assert!(metrics.contains("aegis_wasm_filter_short_circuits_total 1"));

    rt.trigger_shutdown();
    rt.wait_stopped().await;
}

#[tokio::test]
async fn wasm_filter_fuel_exhaustion_fail_closed_and_fail_open() {
    let filter_path = guest_component_path().to_path_buf();
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = start_echo_upstream(Arc::clone(&hits)).await;
    let closed_cfg = base_config(
        upstream,
        vec![filter_cfg(
            "spin",
            filter_path.clone(),
            "spin",
            false,
            500_000,
        )],
        vec!["spin".into()],
    );
    let rt = ProxyRuntime::start(closed_cfg, None).await.unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();

    let (status, _, _) = http_get(http_addr, "/").await;
    assert_eq!(status, http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(hits.load(Ordering::Relaxed), 0);

    let open_cfg = base_config(
        upstream,
        vec![filter_cfg("spin", filter_path, "spin", true, 500_000)],
        vec!["spin".into()],
    );
    rt.reload_config(open_cfg).await.unwrap();

    let (status, _, body) = http_get(http_addr, "/ok").await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(body, "path=/ok|tag=none");
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    rt.trigger_shutdown();
    rt.wait_stopped().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wasm_filter_may_print_and_times_out_when_it_waits() {
    let filter_path = guest_component_path().to_path_buf();
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = start_echo_upstream(Arc::clone(&hits)).await;
    let make = |mode: &str, fail_open: bool| {
        let filter = filter_cfg("f", filter_path.clone(), mode, fail_open, DEFAULT_FUEL);
        base_config(upstream, vec![filter], vec!["f".into()])
    };
    let rt = ProxyRuntime::start(make("print", false), None)
        .await
        .unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();

    let (status, _, _) = http_get(http_addr, "/").await;
    assert_eq!(status, http::StatusCode::OK);

    // The guest sleeps for a minute.
    for mode in ["sleep", "sleep_response"] {
        for (fail_open, expected) in [
            (false, http::StatusCode::INTERNAL_SERVER_ERROR),
            (true, http::StatusCode::OK),
        ] {
            rt.reload_config(make(mode, fail_open)).await.unwrap();
            let (status, headers, _) =
                tokio::time::timeout(Duration::from_secs(10), http_get(http_addr, "/"))
                    .await
                    .unwrap_or_else(|_| panic!("{mode} must time out"));
            assert_eq!(status, expected, "{mode}, fail_open {fail_open}");
            assert!(headers.get("x-slept").is_none());
        }
    }
    // All but the one refused before the upstream.
    assert_eq!(hits.load(Ordering::Relaxed), 4);

    rt.trigger_shutdown();
    rt.wait_stopped().await;
}

#[tokio::test]
async fn wasm_filter_hot_reload_keeps_previous_on_broken_module() {
    let dir = tempfile::tempdir().unwrap();
    let good_path = guest_component_path().to_path_buf();
    let bad_path = dir.path().join("bad.wat");
    std::fs::write(&bad_path, "(component (not valid wat))").unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = start_echo_upstream(Arc::clone(&hits)).await;
    let make = |p: PathBuf, mode: &str| {
        base_config(
            upstream,
            vec![filter_cfg("ver", p, mode, false, DEFAULT_FUEL)],
            vec!["ver".into()],
        )
    };
    let rt = ProxyRuntime::start(make(good_path.clone(), "version_v1"), None)
        .await
        .unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();

    let (_, _, body) = http_get(http_addr, "/t").await;
    assert_eq!(body, "path=/t|tag=v1");

    assert!(
        rt.reload_config(make(bad_path, "version_v1"))
            .await
            .is_err()
    );
    let (_, _, body) = http_get(http_addr, "/t").await;
    assert_eq!(body, "path=/t|tag=v1");

    rt.reload_config(make(good_path, "version_v2"))
        .await
        .unwrap();
    let (_, _, body) = http_get(http_addr, "/t").await;
    assert_eq!(body, "path=/t|tag=v2");

    rt.trigger_shutdown();
    rt.wait_stopped().await;
}
