#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aegis_config::*;
use aegis_proxy::ProxyRuntime;
use bytes::Bytes;
use common::{
    MockBackend, TestCerts, fetch_peer_server_cn, get_json, h3_request, make_http_client,
    make_https_h2_client, wait_until,
};
use http::{Method, Request, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Full};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tempfile::TempDir;

#[tokio::test]
async fn test_http1_http2_http3_e2e() {
    let certs = TestCerts::generate();
    let backend = MockBackend::new("alpha");
    let backend_url = backend.start_http().await;

    let cfg = ProxyConfig {
        node_id: "test-proto".into(),
        listeners: ListenersConfig {
            http_addr: Some("127.0.0.1:0".into()),
            https_addr: Some("127.0.0.1:0".into()),
            http3_addr: Some("127.0.0.1:0".into()),
            admin_addr: Some("127.0.0.1:0".into()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 1000,
            max_body_bytes: 1024 * 1024,
            limits: Default::default(),
            trusted_proxies: vec![],
        },
        tls: Some(DownstreamTlsConfig {
            cert_path: Some(certs.server_cert.clone()),
            key_path: Some(certs.server_key.clone()),
            client_auth: ClientAuthMode::Off,
            client_ca_path: None,
            forward_client_cert_headers: false,
            spiffe: false,
            allowed_spiffe_ids: vec![],
            allowed_trust_domains: vec![],
        }),
        spiffe: None,
        gateway: None,
        rate_limit: None,
        clusters: vec![ClusterConfig {
            name: "alpha".into(),
            lb_policy: LoadBalancerPolicy::PeakEwma,
            ewma_decay_ms: 5000,
            endpoints: vec![EndpointConfig {
                url: backend_url,
                weight: 1,
            }],
            http2_prior_knowledge: false,
            connect_timeout_ms: 2000,
            request_timeout_ms: 5000,
            max_response_bytes: 1024 * 1024,
            tls: None,
            health_check: None,
            circuit_breaker: None,
            concurrency_limit: None,
        }],
        routes: vec![RouteConfig {
            name: "api".into(),
            hosts: vec![],
            path_match: PathMatchConfig::Prefix("/api".into()),
            methods: vec![],
            headers: HashMap::new(),
            strip_prefix: None,
            rewrite_prefix: None,
            request_headers_add: HashMap::new(),
            response_headers_add: HashMap::new(),
            backends: vec![WeightedBackend {
                cluster: "alpha".into(),
                weight: 1,
            }],
            timeout_ms: None,
            retries: None,
            rate_limit: None,
            concurrency_limit: None,
            shadow: None,
            wasm_filters: vec![],
            ..Default::default()
        }],
        wasm_filters: vec![],
    };

    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();
    let https_addr = rt.bound_addrs.https.unwrap();
    let h3_addr = rt.bound_addrs.http3.unwrap();

    // 1. HTTP/1.1
    let http_client = make_http_client();
    let resp1 = http_client
        .get(
            format!("http://{http_addr}/api/hello")
                .parse::<Uri>()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let alt_svc = resp1
        .headers()
        .get("alt-svc")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        alt_svc.contains(&format!(":{}\"", h3_addr.port())),
        "unexpected alt-svc: {alt_svc}"
    );
    let body1: serde_json::Value =
        serde_json::from_slice(&resp1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body1["backend"], "alpha");

    // 2. TLS HTTP/2 with POST body
    let h2_client = make_https_h2_client(&certs.ca_cert, None);
    let req2 = Request::builder()
        .method(Method::POST)
        .uri(format!("https://localhost:{}/api/echo", https_addr.port()))
        .body(Full::new(Bytes::from_static(b"hello-h2")))
        .unwrap();
    let resp2 = h2_client.request(req2).await.unwrap();
    assert_eq!(resp2.version(), Version::HTTP_2);
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2: serde_json::Value =
        serde_json::from_slice(&resp2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body2["echo"], "hello-h2");

    // 3. QUIC HTTP/3 GET & POST
    let (s3, _h3, b3) = h3_request(
        h3_addr.port(),
        &certs.ca_cert,
        None,
        Method::POST,
        "/api/h3-echo",
        vec![],
        Bytes::from_static(b"hello-h3"),
    )
    .await
    .unwrap();
    assert_eq!(s3, StatusCode::OK);
    let json3: serde_json::Value = serde_json::from_slice(&b3).unwrap();
    assert_eq!(json3["backend"], "alpha");
    assert_eq!(json3["echo"], "hello-h3");

    rt.trigger_shutdown();
}

#[tokio::test]
async fn test_mtls_downstream_h2_and_h3_and_upstream_mtls() {
    let certs = TestCerts::generate();
    let backend = MockBackend::new("secure");
    let backend_url = backend.start_mtls_https(&certs).await;

    let cfg = ProxyConfig {
        node_id: "test-mtls".into(),
        listeners: ListenersConfig {
            http_addr: None,
            https_addr: Some("127.0.0.1:0".into()),
            http3_addr: Some("127.0.0.1:0".into()),
            admin_addr: Some("127.0.0.1:0".into()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 1000,
            max_body_bytes: 1024 * 1024,
            limits: Default::default(),
            trusted_proxies: vec![],
        },
        tls: Some(DownstreamTlsConfig {
            cert_path: Some(certs.server_cert.clone()),
            key_path: Some(certs.server_key.clone()),
            client_auth: ClientAuthMode::Required,
            client_ca_path: Some(certs.ca_cert.clone()),
            forward_client_cert_headers: true,
            spiffe: false,
            allowed_spiffe_ids: vec![],
            allowed_trust_domains: vec![],
        }),
        spiffe: None,
        gateway: None,
        rate_limit: None,
        clusters: vec![ClusterConfig {
            name: "secure-backend".into(),
            lb_policy: LoadBalancerPolicy::PeakEwma,
            ewma_decay_ms: 5000,
            endpoints: vec![EndpointConfig {
                url: backend_url,
                weight: 1,
            }],
            http2_prior_knowledge: false,
            connect_timeout_ms: 2000,
            request_timeout_ms: 5000,
            max_response_bytes: 1024 * 1024,
            tls: Some(UpstreamTlsConfig {
                ca_path: Some(certs.ca_cert.clone()),
                client_cert_path: Some(certs.client_cert.clone()),
                client_key_path: Some(certs.client_key.clone()),
                sni: Some("localhost".into()),
                insecure_skip_verify: false,
                spiffe: false,
                allowed_spiffe_ids: vec![],
                allowed_trust_domains: vec![],
            }),
            health_check: None,
            circuit_breaker: None,
            concurrency_limit: None,
        }],
        routes: vec![RouteConfig {
            name: "secure".into(),
            hosts: vec![],
            path_match: PathMatchConfig::Prefix("/".into()),
            methods: vec![],
            headers: HashMap::new(),
            strip_prefix: None,
            rewrite_prefix: None,
            request_headers_add: HashMap::new(),
            response_headers_add: HashMap::new(),
            backends: vec![WeightedBackend {
                cluster: "secure-backend".into(),
                weight: 1,
            }],
            timeout_ms: None,
            retries: None,
            rate_limit: None,
            concurrency_limit: None,
            shadow: None,
            wasm_filters: vec![],
            ..Default::default()
        }],
        wasm_filters: vec![],
    };

    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let https_port = rt.bound_addrs.https.unwrap().port();
    let h3_port = rt.bound_addrs.http3.unwrap().port();

    // H2 with valid client cert succeeds, strips spoofed header, injects real CN.
    let valid_h2 = make_https_h2_client(
        &certs.ca_cert,
        Some((&certs.client_cert, &certs.client_key)),
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost:{https_port}/secret"))
        .header("x-client-cert-cn", "spoofed-admin")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = valid_h2.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["backend"], "secure");
    assert_eq!(body["client_cn"], "service-alpha");

    // H2 without client cert fails TLS handshake.
    let no_cert_h2 = make_https_h2_client(&certs.ca_cert, None);
    assert!(
        no_cert_h2
            .get(
                format!("https://localhost:{https_port}/secret")
                    .parse()
                    .unwrap()
            )
            .await
            .is_err()
    );

    // H2 with untrusted CA client cert fails TLS handshake.
    let bad_h2 = make_https_h2_client(
        &certs.ca_cert,
        Some((&certs.untrusted_client_cert, &certs.untrusted_client_key)),
    );
    assert!(
        bad_h2
            .get(
                format!("https://localhost:{https_port}/secret")
                    .parse()
                    .unwrap()
            )
            .await
            .is_err()
    );

    // H3 with valid client cert succeeds and injects verified CN.
    let (h3_status, _, h3_body) = h3_request(
        h3_port,
        &certs.ca_cert,
        Some((&certs.client_cert, &certs.client_key)),
        Method::GET,
        "/secret",
        vec![("x-client-cert-cn", "spoofed-admin")],
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(h3_status, StatusCode::OK);
    let h3_json: serde_json::Value = serde_json::from_slice(&h3_body).unwrap();
    assert_eq!(h3_json["client_cn"], "service-alpha");

    // H3 without client cert fails handshake.
    assert!(
        h3_request(
            h3_port,
            &certs.ca_cert,
            None,
            Method::GET,
            "/secret",
            vec![],
            Bytes::new()
        )
        .await
        .is_err()
    );

    // H3 with untrusted client cert fails handshake.
    assert!(
        h3_request(
            h3_port,
            &certs.ca_cert,
            Some((&certs.untrusted_client_cert, &certs.untrusted_client_key)),
            Method::GET,
            "/secret",
            vec![],
            Bytes::new(),
        )
        .await
        .is_err()
    );

    rt.trigger_shutdown();
}

#[tokio::test]
async fn test_zero_downtime_config_and_tls_reload() {
    let certs = TestCerts::generate();
    let backend_a = MockBackend::new("backend-a");
    let backend_b = MockBackend::new("backend-b");
    let url_a = backend_a.start_http().await;
    let url_b = backend_b.start_http().await;

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("aegis.toml");

    let cfg_v1 = ProxyConfig {
        node_id: "reload-node".into(),
        listeners: ListenersConfig {
            http_addr: Some("127.0.0.1:0".into()),
            https_addr: Some("127.0.0.1:0".into()),
            http3_addr: None,
            admin_addr: Some("127.0.0.1:0".into()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 1000,
            max_body_bytes: 1024 * 1024,
            limits: Default::default(),
            trusted_proxies: vec![],
        },
        tls: Some(DownstreamTlsConfig {
            cert_path: Some(certs.server_cert.clone()),
            key_path: Some(certs.server_key.clone()),
            client_auth: ClientAuthMode::Off,
            client_ca_path: None,
            forward_client_cert_headers: false,
            spiffe: false,
            allowed_spiffe_ids: vec![],
            allowed_trust_domains: vec![],
        }),
        spiffe: None,
        gateway: None,
        rate_limit: None,
        clusters: vec![ClusterConfig {
            name: "main".into(),
            lb_policy: LoadBalancerPolicy::PeakEwma,
            ewma_decay_ms: 5000,
            endpoints: vec![EndpointConfig {
                url: url_a,
                weight: 1,
            }],
            http2_prior_knowledge: false,
            connect_timeout_ms: 2000,
            request_timeout_ms: 5000,
            max_response_bytes: 1024 * 1024,
            tls: None,
            health_check: None,
            circuit_breaker: None,
            concurrency_limit: None,
        }],
        routes: vec![RouteConfig {
            name: "api".into(),
            hosts: vec![],
            path_match: PathMatchConfig::Prefix("/api".into()),
            methods: vec![],
            headers: HashMap::new(),
            strip_prefix: None,
            rewrite_prefix: None,
            request_headers_add: HashMap::new(),
            response_headers_add: HashMap::new(),
            backends: vec![WeightedBackend {
                cluster: "main".into(),
                weight: 1,
            }],
            timeout_ms: None,
            retries: None,
            rate_limit: None,
            concurrency_limit: None,
            shadow: None,
            wasm_filters: vec![],
            ..Default::default()
        }],
        wasm_filters: vec![],
    };
    std::fs::write(&cfg_path, toml::to_string(&cfg_v1).unwrap()).unwrap();

    let rt = ProxyRuntime::start(cfg_v1.clone(), Some(cfg_path.clone()))
        .await
        .unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();
    let https_addr = rt.bound_addrs.https.unwrap();
    let admin_addr = rt.bound_addrs.admin.unwrap();

    assert_eq!(
        fetch_peer_server_cn(https_addr, &certs.ca_cert).await,
        "localhost"
    );

    // Start an in-flight request held inside backend-a until after the reload completes.
    let hold_guard = backend_a.hold.write().await;
    let client = make_http_client();
    let inflight = tokio::spawn(async move {
        let resp = client
            .get(format!("http://{http_addr}/api/slow").parse().unwrap())
            .await
            .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        body
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while backend_a.hits.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("in-flight request never reached backend-a");

    // Reload config to route to backend-b and rotate TLS server certificate.
    let mut cfg_v2 = cfg_v1;
    cfg_v2.clusters[0].endpoints = vec![EndpointConfig {
        url: url_b,
        weight: 1,
    }];
    if let Some(ref mut tls) = cfg_v2.tls {
        tls.cert_path = Some(certs.rotated_server_cert.clone());
        tls.key_path = Some(certs.rotated_server_key.clone());
    }
    let generation = rt.reload_config(cfg_v2).await.unwrap();
    assert_eq!(generation, 2);
    drop(hold_guard);

    // In-flight request completes against backend-a without interruption.
    let inflight_json = inflight.await.unwrap();
    assert_eq!(inflight_json["backend"], "backend-a");

    // New request hits backend-b immediately.
    let after = get_json(&format!("http://{http_addr}/api/new")).await;
    assert_eq!(after["backend"], "backend-b");

    // New TLS handshake presents the rotated certificate.
    assert_eq!(
        fetch_peer_server_cn(https_addr, &certs.ca_cert).await,
        "rotated-server"
    );

    // Invalid reload via admin API is rejected cleanly and leaves backend-b active.
    let http_client = make_http_client();
    let bad_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{admin_addr}/admin/reload"))
        .header("content-type", "application/toml")
        .body(Full::new(Bytes::from_static(b"[listeners]\n")))
        .unwrap();
    let bad_resp = http_client.request(bad_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    let still_b = get_json(&format!("http://{http_addr}/api/still")).await;
    assert_eq!(still_b["backend"], "backend-b");

    rt.trigger_shutdown();
}

#[tokio::test]
async fn test_peak_ewma_load_balancing() {
    let fast = MockBackend::new("fast");
    let slow = MockBackend::new("slow");
    fast.delay_ms.store(1, Ordering::Relaxed);
    slow.delay_ms.store(400, Ordering::Relaxed);
    let fast_url = fast.start_http().await;
    let slow_url = slow.start_http().await;

    let cfg = ProxyConfig {
        node_id: "test-ewma".into(),
        listeners: ListenersConfig {
            http_addr: Some("127.0.0.1:0".into()),
            https_addr: None,
            http3_addr: None,
            admin_addr: Some("127.0.0.1:0".into()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 1000,
            max_body_bytes: 1024 * 1024,
            limits: Default::default(),
            trusted_proxies: vec![],
        },
        tls: None,
        spiffe: None,
        gateway: None,
        rate_limit: None,
        clusters: vec![ClusterConfig {
            name: "pool".into(),
            lb_policy: LoadBalancerPolicy::PeakEwma,
            ewma_decay_ms: 10_000,
            endpoints: vec![
                EndpointConfig {
                    url: fast_url,
                    weight: 1,
                },
                EndpointConfig {
                    url: slow_url,
                    weight: 1,
                },
            ],
            http2_prior_knowledge: false,
            connect_timeout_ms: 2000,
            request_timeout_ms: 5000,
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
            backends: vec![WeightedBackend {
                cluster: "pool".into(),
                weight: 1,
            }],
            timeout_ms: None,
            retries: None,
            rate_limit: None,
            concurrency_limit: None,
            shadow: None,
            wasm_filters: vec![],
            ..Default::default()
        }],
        wasm_filters: vec![],
    };

    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();
    let client = make_http_client();

    for _ in 0..40 {
        let resp = client
            .get(format!("http://{http_addr}/ping").parse().unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await;
    }

    let fast_hits = fast.hits.load(Ordering::Relaxed);
    let slow_hits = slow.hits.load(Ordering::Relaxed);
    assert!(
        fast_hits > slow_hits * 2,
        "expected Peak-EWMA to strongly favor fast backend: fast={fast_hits}, slow={slow_hits}"
    );
    rt.trigger_shutdown();
}

#[tokio::test]
async fn test_adaptive_concurrency_littles_law() {
    let backend = MockBackend::new("ac-backend");
    backend.delay_ms.store(2, Ordering::Relaxed);
    let backend_url = backend.start_http().await;

    let cfg = ProxyConfig {
        node_id: "test-ac".into(),
        listeners: ListenersConfig {
            http_addr: Some("127.0.0.1:0".into()),
            https_addr: None,
            http3_addr: None,
            admin_addr: Some("127.0.0.1:0".into()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 1000,
            max_body_bytes: 1024 * 1024,
            limits: Default::default(),
            trusted_proxies: vec![],
        },
        tls: None,
        spiffe: None,
        gateway: None,
        rate_limit: None,
        clusters: vec![ClusterConfig {
            name: "c".into(),
            lb_policy: LoadBalancerPolicy::PeakEwma,
            ewma_decay_ms: 5000,
            endpoints: vec![EndpointConfig {
                url: backend_url,
                weight: 1,
            }],
            http2_prior_knowledge: false,
            connect_timeout_ms: 2000,
            request_timeout_ms: 5000,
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
            backends: vec![WeightedBackend {
                cluster: "c".into(),
                weight: 1,
            }],
            timeout_ms: None,
            retries: None,
            rate_limit: None,
            concurrency_limit: Some(AdaptiveConcurrencyConfig {
                initial_limit: 8,
                min_limit: 2,
                max_limit: 16,
                window_ms: 60,
                min_rtt_reset_windows: 20,
                smoothing: 0.7,
                tolerance: 1.5,
                backoff_ratio: 0.6,
            }),
            shadow: None,
            wasm_filters: vec![],
            ..Default::default()
        }],
        wasm_filters: vec![],
    };

    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();
    let admin_addr = rt.bound_addrs.admin.unwrap();
    let client = make_http_client();

    // Calibrate baseline min_rtt with fast requests.
    for _ in 0..8 {
        let resp = client
            .get(format!("http://{http_addr}/fast").parse().unwrap())
            .await
            .unwrap();
        let _ = resp.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(12)).await;
    }

    // Induce latency spike and send concurrent burst to trigger Little's Law contraction & shedding.
    backend.delay_ms.store(60, Ordering::Relaxed);
    let mut shed_count = 0usize;
    for _ in 0..4 {
        let mut handles = Vec::new();
        for _ in 0..16 {
            let c = client.clone();
            let uri: Uri = format!("http://{http_addr}/slow").parse().unwrap();
            handles.push(tokio::spawn(async move {
                let resp = c.get(uri).await.unwrap();
                let st = resp.status();
                let shed_hdr = resp
                    .headers()
                    .get("x-aegis-load-shed")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let _ = resp.into_body().collect().await;
                (st, shed_hdr)
            }));
        }
        for h in handles {
            let (st, hdr) = h.await.unwrap();
            if st == StatusCode::SERVICE_UNAVAILABLE && hdr.as_deref() == Some("concurrency-limit")
            {
                shed_count += 1;
            }
        }
    }

    let stats = get_json(&format!("http://{admin_addr}/admin/stats")).await;
    let cur_limit = stats["route_concurrency"]["r"]["current_limit"]
        .as_u64()
        .unwrap();
    assert!(
        shed_count > 0,
        "expected adaptive concurrency shedding under burst"
    );
    assert!(
        cur_limit < 8,
        "expected limit to contract below initial 8 after latency spike, got {cur_limit}"
    );
    rt.trigger_shutdown();
}

#[tokio::test]
async fn test_circuit_breaker_open_half_open_recovery() {
    let backend = MockBackend::new("cb-backend");
    backend.fail_500.store(true, Ordering::Relaxed);
    let backend_url = backend.start_http().await;

    let cfg = ProxyConfig {
        node_id: "test-cb".into(),
        listeners: ListenersConfig {
            http_addr: Some("127.0.0.1:0".into()),
            https_addr: None,
            http3_addr: None,
            admin_addr: Some("127.0.0.1:0".into()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 1000,
            max_body_bytes: 1024 * 1024,
            limits: Default::default(),
            trusted_proxies: vec![],
        },
        tls: None,
        spiffe: None,
        gateway: None,
        rate_limit: None,
        clusters: vec![ClusterConfig {
            name: "c".into(),
            lb_policy: LoadBalancerPolicy::PeakEwma,
            ewma_decay_ms: 5000,
            endpoints: vec![EndpointConfig {
                url: backend_url,
                weight: 1,
            }],
            http2_prior_knowledge: false,
            connect_timeout_ms: 2000,
            request_timeout_ms: 5000,
            max_response_bytes: 1024 * 1024,
            tls: None,
            health_check: None,
            circuit_breaker: Some(CircuitBreakerConfig {
                failure_rate_threshold: 0.5,
                consecutive_failures: 3,
                min_requests: 10,
                window_secs: 10,
                open_duration_ms: 180,
                half_open_max_probes: 2,
                half_open_success_threshold: 2,
                max_ejection_percent: 100,
            }),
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
            backends: vec![WeightedBackend {
                cluster: "c".into(),
                weight: 1,
            }],
            timeout_ms: None,
            retries: None,
            rate_limit: None,
            concurrency_limit: None,
            shadow: None,
            wasm_filters: vec![],
            ..Default::default()
        }],
        wasm_filters: vec![],
    };

    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();
    let admin_addr = rt.bound_addrs.admin.unwrap();
    let client = make_http_client();

    // 3 consecutive failures open the circuit.
    for _ in 0..3 {
        let resp = client
            .get(format!("http://{http_addr}/op").parse().unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
    let hits_before_open = backend.hits.load(Ordering::Relaxed);

    // 4th request fast-fails without reaching the backend.
    let fast_fail = client
        .get(format!("http://{http_addr}/op").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(fast_fail.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        fast_fail
            .headers()
            .get("x-aegis-circuit")
            .unwrap()
            .to_str()
            .unwrap(),
        "open"
    );
    assert_eq!(backend.hits.load(Ordering::Relaxed), hits_before_open);

    // Recover backend and wait for half-open transition.
    backend.fail_500.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(220)).await;

    for _ in 0..2 {
        let resp = client
            .get(format!("http://{http_addr}/op").parse().unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let stats = get_json(&format!("http://{admin_addr}/admin/stats")).await;
    assert_eq!(
        stats["clusters"]["c"]["endpoints"][0]["circuit_state"],
        "closed"
    );
    rt.trigger_shutdown();
}

#[tokio::test]
async fn test_distributed_rate_limiting_two_proxies() {
    let backend = MockBackend::new("rl-backend");
    let backend_url = backend.start_http().await;

    let make_cfg = |node_id: &str, peers: Vec<String>| ProxyConfig {
        node_id: node_id.into(),
        listeners: ListenersConfig {
            http_addr: Some("127.0.0.1:0".into()),
            https_addr: None,
            http3_addr: None,
            admin_addr: Some("127.0.0.1:0".into()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 1000,
            max_body_bytes: 1024 * 1024,
            limits: Default::default(),
            trusted_proxies: vec![],
        },
        tls: None,
        spiffe: None,
        gateway: None,
        rate_limit: Some(GlobalRateLimitConfig {
            backend: RateLimitBackendConfig::PeerSync {
                peers,
                sync_interval_ms: 20,
                auth_token: Some("cluster-secret".into()),
                window_ms: 2_000,
                spiffe: false,
                allowed_spiffe_ids: vec![],
                allowed_trust_domains: vec![],
            },
        }),
        clusters: vec![ClusterConfig {
            name: "c".into(),
            lb_policy: LoadBalancerPolicy::PeakEwma,
            ewma_decay_ms: 5000,
            endpoints: vec![EndpointConfig {
                url: backend_url.clone(),
                weight: 1,
            }],
            http2_prior_knowledge: false,
            connect_timeout_ms: 2000,
            request_timeout_ms: 5000,
            max_response_bytes: 1024 * 1024,
            tls: None,
            health_check: None,
            circuit_breaker: None,
            concurrency_limit: None,
        }],
        routes: vec![RouteConfig {
            name: "api".into(),
            hosts: vec![],
            path_match: PathMatchConfig::Prefix("/".into()),
            methods: vec![],
            headers: HashMap::new(),
            strip_prefix: None,
            rewrite_prefix: None,
            request_headers_add: HashMap::new(),
            response_headers_add: HashMap::new(),
            backends: vec![WeightedBackend {
                cluster: "c".into(),
                weight: 1,
            }],
            timeout_ms: None,
            retries: None,
            rate_limit: Some(RouteRateLimitConfig {
                // Too slow to give anything back while the test runs.
                requests_per_second: 0.1,
                burst: 10,
                key_by: RateLimitKeyBy::Header("x-api-key".into()),
            }),
            concurrency_limit: None,
            shadow: None,
            wasm_filters: vec![],
            ..Default::default()
        }],
        wasm_filters: vec![],
    };

    let rt_a = ProxyRuntime::start(make_cfg("node-a", vec![]), None)
        .await
        .unwrap();
    let admin_a = rt_a.bound_addrs.admin.unwrap();
    let http_a = rt_a.bound_addrs.http.unwrap();

    let rt_b = ProxyRuntime::start(make_cfg("node-b", vec![format!("http://{admin_a}")]), None)
        .await
        .unwrap();
    let admin_b = rt_b.bound_addrs.admin.unwrap();
    let http_b = rt_b.bound_addrs.http.unwrap();

    // Wire node-a -> node-b peer sync via zero-downtime reload.
    rt_a.reload_config(make_cfg("node-a", vec![format!("http://{admin_b}")]))
        .await
        .unwrap();

    let client = make_http_client();
    let mut allowed_total = 0;
    let mut rejected_b = 0;

    // Send 6 requests to node-a (shared window quota is 10).
    for _ in 0..6 {
        let req = Request::builder()
            .uri(format!("http://{http_a}/api"))
            .header("x-api-key", "tenant-1")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        if resp.status() == StatusCode::OK {
            allowed_total += 1;
        }
    }

    // Allow eager peer sync to propagate node-a's counter to node-b.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Send 8 requests to node-b with the same key; only ~4 should pass.
    for _ in 0..8 {
        let req = Request::builder()
            .uri(format!("http://{http_b}/api"))
            .header("x-api-key", "tenant-1")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        match resp.status() {
            StatusCode::OK => allowed_total += 1,
            StatusCode::TOO_MANY_REQUESTS => {
                assert!(resp.headers().contains_key("x-ratelimit-limit"));
                assert!(resp.headers().contains_key("x-ratelimit-remaining"));
                assert!(resp.headers().contains_key("retry-after"));
                rejected_b += 1;
            }
            other => panic!("unexpected status: {other}"),
        }
    }

    assert_eq!(
        allowed_total, 10,
        "shared distributed quota should allow 10 total"
    );
    assert_eq!(rejected_b, 4, "node-b should reject 4 excess requests");

    rt_a.trigger_shutdown();
    rt_b.trigger_shutdown();
}

#[tokio::test]
async fn test_traffic_shadowing_isolation_and_divergence() {
    let primary = MockBackend::new("primary");
    primary.delay_ms.store(1, Ordering::Relaxed);
    let shadow = MockBackend::new("shadow");
    shadow.fail_500.store(true, Ordering::Relaxed);

    let primary_url = primary.start_http().await;
    let shadow_url = shadow.start_http().await;

    let cfg = ProxyConfig {
        node_id: "test-shadow".into(),
        listeners: ListenersConfig {
            http_addr: Some("127.0.0.1:0".into()),
            https_addr: None,
            http3_addr: None,
            admin_addr: Some("127.0.0.1:0".into()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 1000,
            max_body_bytes: 1024 * 1024,
            limits: Default::default(),
            trusted_proxies: vec![],
        },
        tls: None,
        spiffe: None,
        gateway: None,
        rate_limit: None,
        clusters: vec![
            ClusterConfig {
                name: "primary".into(),
                lb_policy: LoadBalancerPolicy::PeakEwma,
                ewma_decay_ms: 5000,
                endpoints: vec![EndpointConfig {
                    url: primary_url,
                    weight: 1,
                }],
                http2_prior_knowledge: false,
                connect_timeout_ms: 2000,
                request_timeout_ms: 5000,
                max_response_bytes: 1024 * 1024,
                tls: None,
                health_check: None,
                circuit_breaker: None,
                concurrency_limit: None,
            },
            ClusterConfig {
                name: "shadow".into(),
                lb_policy: LoadBalancerPolicy::PeakEwma,
                ewma_decay_ms: 5000,
                endpoints: vec![EndpointConfig {
                    url: shadow_url,
                    weight: 1,
                }],
                http2_prior_knowledge: false,
                connect_timeout_ms: 2000,
                request_timeout_ms: 5000,
                max_response_bytes: 1024 * 1024,
                tls: None,
                health_check: None,
                circuit_breaker: None,
                concurrency_limit: None,
            },
        ],
        routes: vec![RouteConfig {
            name: "orders".into(),
            hosts: vec![],
            path_match: PathMatchConfig::Prefix("/orders".into()),
            methods: vec![],
            headers: HashMap::new(),
            strip_prefix: None,
            rewrite_prefix: None,
            request_headers_add: HashMap::new(),
            response_headers_add: HashMap::new(),
            backends: vec![WeightedBackend {
                cluster: "primary".into(),
                weight: 1,
            }],
            timeout_ms: None,
            retries: None,
            rate_limit: None,
            concurrency_limit: None,
            shadow: Some(ShadowConfig {
                cluster: "shadow".into(),
                percentage: 100.0,
                timeout_ms: 60_000,
                max_body_bytes: 65536,
                max_in_flight: 32,
                sample_header: None,
                headers_add: HashMap::new(),
            }),
            wasm_filters: vec![],
            ..Default::default()
        }],
        wasm_filters: vec![],
    };

    let rt = ProxyRuntime::start(cfg, None).await.unwrap();
    let http_addr = rt.bound_addrs.http.unwrap();
    let admin_addr = rt.bound_addrs.admin.unwrap();
    let client = make_http_client();

    // The shadow backend answers nothing yet, so a primary request that waited for it
    // would hang until the shadow timeout.
    let hold = shadow.hold.write().await;
    let primary_requests = async {
        for i in 0..10 {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{http_addr}/orders"))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(format!(r#"{{"id":{i}}}"#))))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = resp.into_body().collect().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), primary_requests)
        .await
        .expect("primary requests must not block on a stalled shadow backend");
    drop(hold);

    let stats_url = format!("http://{admin_addr}/admin/stats");
    wait_until("all shadow requests are compared", async || {
        get_json(&stats_url).await["shadows"]["orders"]["status_mismatch_total"] == 10
    })
    .await;

    // Each shadow request is a task of its own, so they can arrive in any order.
    let mut captured = shadow.captured.lock().await;
    captured.sort_by(|a, b| a.body.cmp(&b.body));
    assert_eq!(captured.len(), 10);
    for (i, c) in captured.iter().enumerate() {
        assert_eq!(c.body, format!(r#"{{"id":{i}}}"#));
        assert!(
            c.headers
                .iter()
                .any(|(k, v)| k == "x-aegis-shadow" && v == "true"),
            "missing x-aegis-shadow header"
        );
    }
    drop(captured);

    let stats = get_json(&stats_url).await;
    assert_eq!(stats["shadows"]["orders"]["mirrored_total"], 10);
    assert_eq!(stats["shadows"]["orders"]["status_mismatch_total"], 10);

    rt.trigger_shutdown();
}
