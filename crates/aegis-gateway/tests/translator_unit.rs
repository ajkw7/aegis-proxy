#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_config::{
    ConnectionLimitsConfig, HeaderEntry, ListenersConfig, PathMatchConfig, ProxyConfig,
    RouteConfig, ValueMatchConfig,
};
use aegis_gateway::{
    AllowedRoutes, BackendObjectReference, ClusterSnapshot, Endpoint, EndpointConditions,
    EndpointPort, EndpointSlice, Fraction, GATEWAY_API_GROUP, Gateway, GatewayClass,
    GatewayClassSpec, GatewaySpec, GatewayTlsConfig, HttpBackendRef, HttpHeader, HttpHeaderFilter,
    HttpHeaderMatch, HttpPathMatch, HttpPathModifier, HttpRequestMirrorFilter, HttpRoute,
    HttpRouteFilter, HttpRouteMatch, HttpRouteRetry, HttpRouteRule, HttpRouteSpec,
    HttpRouteTimeouts, HttpUrlRewriteFilter, LabelSelector, LabelSelectorRequirement, Listener,
    Namespace, NamespacedName, ObjectMeta, ParentReference, ReferenceGrant, ReferenceGrantFrom,
    ReferenceGrantSpec, ReferenceGrantTo, RouteNamespaces, Secret, SecretObjectReference, Service,
    ServicePort, ServiceSpec, TranslationOutput, decode_base64, translate,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

const CTRL: &str = "aegis.io/gateway-controller";

/// `tls.crt` and `tls.key` of a new self-signed certificate.
fn tls_secret_data() -> BTreeMap<String, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let output = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-nodes", "-days", "30"])
        .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
        .args(["-subj", "/CN=gateway-test"])
        .args(["-keyout", &path("key"), "-out", &path("crt")])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    ["crt", "key"]
        .map(|name| {
            let pem = std::fs::read_to_string(path(name)).unwrap();
            (format!("tls.{name}"), pem)
        })
        .into()
}

fn base_proxy_config() -> ProxyConfig {
    ProxyConfig {
        node_id: "test-node".to_string(),
        listeners: ListenersConfig {
            http_addr: Some("127.0.0.1:0".to_string()),
            https_addr: None,
            http3_addr: None,
            admin_addr: None,
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 5_000,
            max_body_bytes: 1024 * 1024,
            limits: ConnectionLimitsConfig::default(),
            trusted_proxies: Vec::new(),
        },
        tls: None,
        spiffe: None,
        rate_limit: None,
        gateway: None,
        clusters: Vec::new(),
        routes: Vec::new(),
        wasm_filters: Vec::new(),
    }
}

fn add_standard_gateway(snap: &mut ClusterSnapshot, listeners: Vec<Listener>) {
    snap.gateway_classes.insert(
        "aegis".to_string(),
        GatewayClass {
            metadata: ObjectMeta {
                name: "aegis".to_string(),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewayClassSpec {
                controller_name: CTRL.to_string(),
                description: None,
            },
            status: None,
        },
    );
    snap.gateways.insert(
        NamespacedName::new("default", "gw"),
        Gateway {
            metadata: ObjectMeta {
                name: "gw".to_string(),
                namespace: Some("default".to_string()),
                generation: Some(2),
                ..Default::default()
            },
            spec: GatewaySpec {
                gateway_class_name: "aegis".to_string(),
                listeners,
                addresses: Vec::new(),
                tls: None,
            },
            status: None,
        },
    );
}

fn add_service_and_slice(snap: &mut ClusterSnapshot, ns: &str, name: &str, port: u16, ip: &str) {
    snap.services.insert(
        NamespacedName::new(ns, name),
        Service {
            metadata: ObjectMeta {
                name: name.to_string(),
                namespace: Some(ns.to_string()),
                ..Default::default()
            },
            spec: ServiceSpec {
                cluster_ip: Some("10.96.0.10".to_string()),
                ports: vec![ServicePort {
                    name: Some("http".to_string()),
                    port,
                    ..Default::default()
                }],
            },
        },
    );
    let mut labels = BTreeMap::new();
    labels.insert("kubernetes.io/service-name".to_string(), name.to_string());
    snap.endpoint_slices.insert(
        NamespacedName::new(ns, format!("{name}-slice")),
        EndpointSlice {
            metadata: ObjectMeta {
                name: format!("{name}-slice"),
                namespace: Some(ns.to_string()),
                labels,
                ..Default::default()
            },
            address_type: Some("IPv4".to_string()),
            ports: vec![EndpointPort {
                name: Some("http".to_string()),
                port: Some(port),
                ..Default::default()
            }],
            endpoints: vec![Endpoint {
                addresses: vec![ip.to_string()],
                conditions: Some(EndpointConditions {
                    ready: Some(true),
                    serving: Some(true),
                    terminating: Some(false),
                }),
            }],
        },
    );
}

fn simple_route(
    ns: &str,
    name: &str,
    created: &str,
    hosts: Vec<&str>,
    matches: Vec<HttpRouteMatch>,
    backend_ns: Option<&str>,
    backend_name: &str,
) -> HttpRoute {
    HttpRoute {
        metadata: ObjectMeta {
            name: name.to_string(),
            namespace: Some(ns.to_string()),
            generation: Some(1),
            creation_timestamp: Some(created.to_string()),
            ..Default::default()
        },
        spec: HttpRouteSpec {
            parent_refs: vec![ParentReference {
                namespace: Some("default".to_string()),
                name: "gw".to_string(),
                ..Default::default()
            }],
            hostnames: hosts.into_iter().map(ToOwned::to_owned).collect(),
            rules: vec![HttpRouteRule {
                matches,
                backend_refs: vec![HttpBackendRef {
                    name: backend_name.to_string(),
                    namespace: backend_ns.map(ToOwned::to_owned),
                    port: Some(8080),
                    weight: Some(1),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        },
        status: None,
    }
}

#[test]
fn base64_decoding_and_secret_validation() {
    let vectors = [
        ("", b"".as_slice()),
        ("Zg==", b"f"),
        ("Zm8=", b"fo"),
        ("Zm9v", b"foo"),
        ("Zm9vYg==", b"foob"),
        ("Zm9vYmE=", b"fooba"),
        ("Zm9vYmFy", b"foobar"),
        ("Zm9v\r\n YmFy\n", b"foobar"),
    ];
    for (encoded, expected) in vectors {
        assert_eq!(decode_base64(encoded).unwrap(), expected, "{encoded}");
    }

    for bad in ["abc", "Zm=v", "Zm9=", "Zg===", "Z!==", "Z==="] {
        assert!(decode_base64(bad).is_err(), "expected failure for {bad}");
    }

    let mut data = BTreeMap::new();
    data.insert("tls.crt".to_string(), "Q0VSVA==".to_string());
    data.insert("tls.key".to_string(), "S0VZ".to_string());
    let sec = Secret {
        metadata: ObjectMeta {
            name: "tls-sec".to_string(),
            namespace: Some("default".to_string()),
            ..Default::default()
        },
        data,
        ..Default::default()
    };
    let (cert, key) = sec.decoded_tls_pair().unwrap();
    assert_eq!(cert, b"CERT");
    assert_eq!(key, b"KEY");
}

#[test]
fn route_precedence_full_matrix() {
    let mut snap = ClusterSnapshot::default();
    add_standard_gateway(
        &mut snap,
        vec![Listener {
            name: "http".to_string(),
            port: 80,
            protocol: "HTTP".to_string(),
            ..Default::default()
        }],
    );
    add_service_and_slice(&mut snap, "default", "svc", 8080, "10.0.0.1");

    // 1. Mixed exact + wildcard host on one route should split into distinct tiers.
    snap.http_routes.insert(
        NamespacedName::new("default", "r-mixed"),
        simple_route(
            "default",
            "r-mixed",
            "2026-01-01T00:00:05Z",
            vec!["*.example.com", "api.example.com"],
            vec![HttpRouteMatch {
                path: Some(HttpPathMatch {
                    match_type: Some("PathPrefix".to_string()),
                    value: Some("/".to_string()),
                }),
                ..Default::default()
            }],
            None,
            "svc",
        ),
    );
    // 2. Exact host with Exact path vs Regex vs Prefix vs Method vs Headers.
    snap.http_routes.insert(
        NamespacedName::new("default", "r-exact-path"),
        simple_route(
            "default",
            "r-exact-path",
            "2026-01-01T00:00:04Z",
            vec!["api.example.com"],
            vec![HttpRouteMatch {
                path: Some(HttpPathMatch {
                    match_type: Some("Exact".to_string()),
                    value: Some("/v1".to_string()),
                }),
                ..Default::default()
            }],
            None,
            "svc",
        ),
    );
    snap.http_routes.insert(
        NamespacedName::new("default", "r-regex-path"),
        simple_route(
            "default",
            "r-regex-path",
            "2026-01-01T00:00:03Z",
            vec!["api.example.com"],
            vec![HttpRouteMatch {
                path: Some(HttpPathMatch {
                    match_type: Some("RegularExpression".to_string()),
                    value: Some("^/v1/.*$".to_string()),
                }),
                ..Default::default()
            }],
            None,
            "svc",
        ),
    );
    snap.http_routes.insert(
        NamespacedName::new("default", "r-prefix-long"),
        simple_route(
            "default",
            "r-prefix-long",
            "2026-01-01T00:00:03Z",
            vec!["api.example.com"],
            vec![HttpRouteMatch {
                path: Some(HttpPathMatch {
                    match_type: Some("PathPrefix".to_string()),
                    value: Some("/v1/users".to_string()),
                }),
                ..Default::default()
            }],
            None,
            "svc",
        ),
    );
    snap.http_routes.insert(
        NamespacedName::new("default", "r-prefix-method"),
        simple_route(
            "default",
            "r-prefix-method",
            "2026-01-01T00:00:06Z",
            vec!["api.example.com"],
            vec![HttpRouteMatch {
                path: Some(HttpPathMatch {
                    match_type: Some("PathPrefix".to_string()),
                    value: Some("/v1/users".to_string()),
                }),
                method: Some("POST".to_string()),
                ..Default::default()
            }],
            None,
            "svc",
        ),
    );
    snap.http_routes.insert(
        NamespacedName::new("default", "r-prefix-headers"),
        simple_route(
            "default",
            "r-prefix-headers",
            "2026-01-01T00:00:07Z",
            vec!["api.example.com"],
            vec![HttpRouteMatch {
                path: Some(HttpPathMatch {
                    match_type: Some("PathPrefix".to_string()),
                    value: Some("/v1/users".to_string()),
                }),
                method: Some("POST".to_string()),
                headers: vec![
                    HttpHeaderMatch {
                        match_type: Some("Exact".to_string()),
                        name: "x-env".to_string(),
                        value: "canary".to_string(),
                    },
                    HttpHeaderMatch {
                        match_type: Some("Exact".to_string()),
                        name: "x-tier".to_string(),
                        value: "gold".to_string(),
                    },
                ],
                ..Default::default()
            }],
            None,
            "svc",
        ),
    );
    // 3. Longer wildcard vs shorter wildcard & oldest creationTimestamp tie-breaker.
    snap.http_routes.insert(
        NamespacedName::new("default", "r-wild-long"),
        simple_route(
            "default",
            "r-wild-long",
            "2026-01-01T00:00:02Z",
            vec!["*.sub.example.com"],
            vec![],
            None,
            "svc",
        ),
    );
    snap.http_routes.insert(
        NamespacedName::new("default", "r-wild-older"),
        simple_route(
            "default",
            "r-wild-older",
            "2026-01-01T00:00:01Z",
            vec!["*.example.com"],
            vec![],
            None,
            "svc",
        ),
    );

    let mut base = base_proxy_config();
    base.clusters.push(aegis_config::ClusterConfig {
        name: "static-cluster".to_string(),
        lb_policy: aegis_config::LoadBalancerPolicy::PeakEwma,
        ewma_decay_ms: 10_000,
        endpoints: vec![aegis_config::EndpointConfig {
            url: "http://127.0.0.1:9999".to_string(),
            weight: 1,
        }],
        http2_prior_knowledge: false,
        connect_timeout_ms: 3_000,
        request_timeout_ms: 15_000,
        max_response_bytes: 1024 * 1024,
        tls: None,
        health_check: None,
        circuit_breaker: None,
        concurrency_limit: None,
    });
    base.routes.push(aegis_config::RouteConfig {
        name: "static-fallback".to_string(),
        hosts: Vec::new(),
        path_match: PathMatchConfig::Prefix("/".to_string()),
        methods: Vec::new(),
        headers: Default::default(),
        strip_prefix: None,
        rewrite_prefix: None,
        request_headers_add: Default::default(),
        response_headers_add: Default::default(),
        backends: vec![aegis_config::WeightedBackend {
            cluster: "static-cluster".to_string(),
            weight: 1,
        }],
        timeout_ms: None,
        retries: None,
        rate_limit: None,
        concurrency_limit: None,
        shadow: None,
        wasm_filters: Vec::new(),
        ..Default::default()
    });

    let out = translate(&snap, &base, CTRL, Some("203.0.113.5"));
    out.proxy_config.validate().unwrap();

    let names: Vec<&str> = out
        .proxy_config
        .routes
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "gw/default/r-exact-path/r0/m0",
            "gw/default/r-regex-path/r0/m0",
            "gw/default/r-prefix-headers/r0/m0",
            "gw/default/r-prefix-method/r0/m0",
            "gw/default/r-prefix-long/r0/m0",
            "gw/default/r-mixed/r0/m0/h0", // exact host tier of r-mixed
            "gw/default/r-wild-long/r0/m0",
            "gw/default/r-wild-older/r0/m0", // older wildcard before r-mixed wildcard
            "gw/default/r-mixed/r0/m0/h1",   // wildcard tier of r-mixed
            "static-fallback",               // static base route always appended after
        ]
    );
}

#[test]
fn reference_grant_allow_and_deny_matrix() {
    let mut snap = ClusterSnapshot::default();
    snap.secrets.insert(
        NamespacedName::new("certs", "edge-tls"),
        Secret {
            metadata: ObjectMeta {
                name: "edge-tls".to_string(),
                namespace: Some("certs".to_string()),
                ..Default::default()
            },
            string_data: tls_secret_data(),
            ..Default::default()
        },
    );

    add_standard_gateway(
        &mut snap,
        vec![
            Listener {
                name: "http".to_string(),
                port: 80,
                protocol: "HTTP".to_string(),
                ..Default::default()
            },
            Listener {
                name: "https".to_string(),
                port: 443,
                protocol: "HTTPS".to_string(),
                tls: Some(GatewayTlsConfig {
                    mode: Some("Terminate".to_string()),
                    certificate_refs: vec![SecretObjectReference {
                        name: "edge-tls".to_string(),
                        namespace: Some("certs".to_string()),
                        ..Default::default()
                    }],
                    frontend_validation: None,
                }),
                ..Default::default()
            },
        ],
    );
    add_service_and_slice(&mut snap, "payments", "checkout", 8080, "10.0.2.1");
    add_service_and_slice(&mut snap, "audit", "mirror-svc", 8080, "10.0.3.1");
    add_service_and_slice(&mut snap, "default", "local-svc", 8080, "10.0.1.1");

    // Route referencing cross-ns backend AND cross-ns mirror.
    let mut route = simple_route(
        "default",
        "cross-ns",
        "2026-01-01T00:00:00Z",
        vec!["pay.example.com"],
        vec![],
        Some("payments"),
        "checkout",
    );
    route.spec.rules[0].filters.push(HttpRouteFilter {
        filter_type: "RequestMirror".to_string(),
        request_mirror: Some(HttpRequestMirrorFilter {
            backend_ref: BackendObjectReference {
                name: "mirror-svc".to_string(),
                namespace: Some("audit".to_string()),
                port: Some(8080),
                ..Default::default()
            },
            percent: Some(50.0),
            fraction: None,
        }),
        ..Default::default()
    });
    snap.http_routes
        .insert(NamespacedName::new("default", "cross-ns"), route);

    // 1. Without ReferenceGrants: cross-ns backend & Secret are denied.
    let mut base = base_proxy_config();
    base.listeners.https_addr = Some("127.0.0.1:0".to_string());
    base.tls = Some(serde_json::from_str(r#"{ "cert_path": "c", "key_path": "k" }"#).unwrap());
    // The requests are not handed to a less specific route either.
    let assert_denied = |out: &aegis_gateway::TranslationOutput| {
        assert_eq!(out.proxy_config.routes.len(), 1);
        assert!(out.proxy_config.routes[0].backends.is_empty());
        assert_eq!(out.proxy_config.routes[0].status_backends[0].status, 500);
        assert!(out.proxy_config.routes[0].shadow.is_none());
        assert!(out.proxy_config.clusters.is_empty());
        assert!(out.overlay.certificates.is_empty());
    };
    let out1 = translate(&snap, &base, CTRL, None);
    assert_denied(&out1);
    let https_status = &out1.status_plan.gateways[0].status.listeners[1];
    assert!(
        https_status
            .conditions
            .iter()
            .any(|c| c.condition_type == "ResolvedRefs"
                && c.status == "False"
                && c.reason == "RefNotPermitted")
    );
    let route_status = &out1.status_plan.http_routes[0].status.parents[0];
    assert!(
        route_status
            .conditions
            .iter()
            .any(|c| c.condition_type == "ResolvedRefs"
                && c.status == "False"
                && c.reason == "RefNotPermitted")
    );

    // 2. Add ReferenceGrant for wrong service name -> still denied.
    snap.reference_grants.insert(
        NamespacedName::new("payments", "wrong-svc"),
        ReferenceGrant {
            metadata: ObjectMeta {
                name: "wrong-svc".to_string(),
                namespace: Some("payments".to_string()),
                ..Default::default()
            },
            spec: ReferenceGrantSpec {
                from: vec![ReferenceGrantFrom {
                    group: GATEWAY_API_GROUP.to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".to_string(),
                    name: Some("other-svc".to_string()),
                }],
            },
        },
    );
    let out2 = translate(&snap, &base, CTRL, None);
    assert_denied(&out2);

    // 3. Grant backend, mirror, and Secret -> all succeed.
    snap.reference_grants.insert(
        NamespacedName::new("payments", "allow-checkout"),
        ReferenceGrant {
            metadata: ObjectMeta {
                name: "allow-checkout".to_string(),
                namespace: Some("payments".to_string()),
                ..Default::default()
            },
            spec: ReferenceGrantSpec {
                from: vec![ReferenceGrantFrom {
                    group: GATEWAY_API_GROUP.to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".to_string(),
                    name: Some("checkout".to_string()),
                }],
            },
        },
    );
    snap.reference_grants.insert(
        NamespacedName::new("audit", "allow-mirror"),
        ReferenceGrant {
            metadata: ObjectMeta {
                name: "allow-mirror".to_string(),
                namespace: Some("audit".to_string()),
                ..Default::default()
            },
            spec: ReferenceGrantSpec {
                from: vec![ReferenceGrantFrom {
                    group: GATEWAY_API_GROUP.to_string(),
                    kind: "HTTPRoute".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Service".to_string(),
                    name: None,
                }],
            },
        },
    );
    snap.reference_grants.insert(
        NamespacedName::new("certs", "allow-secret"),
        ReferenceGrant {
            metadata: ObjectMeta {
                name: "allow-secret".to_string(),
                namespace: Some("certs".to_string()),
                ..Default::default()
            },
            spec: ReferenceGrantSpec {
                from: vec![ReferenceGrantFrom {
                    group: GATEWAY_API_GROUP.to_string(),
                    kind: "Gateway".to_string(),
                    namespace: "default".to_string(),
                }],
                to: vec![ReferenceGrantTo {
                    group: String::new(),
                    kind: "Secret".to_string(),
                    name: Some("edge-tls".to_string()),
                }],
            },
        },
    );

    let out3 = translate(&snap, &base, CTRL, None);
    out3.proxy_config.validate().unwrap();
    // One for the plain listener and one for the TLS listener.
    assert_eq!(out3.proxy_config.routes.len(), 2);
    assert!(out3.proxy_config.routes[0].status_backends.is_empty());
    assert_eq!(out3.overlay.certificates.len(), 1);
    assert_eq!(
        out3.proxy_config.routes[0].shadow.as_ref().unwrap().cluster,
        "gw/audit/mirror-svc:8080"
    );
    assert!(
        out3.status_plan.gateways[0].status.listeners[1]
            .conditions
            .iter()
            .any(|c| c.condition_type == "Programmed" && c.status == "True")
    );
    assert!(
        out3.status_plan.http_routes[0].status.parents[0]
            .conditions
            .iter()
            .any(|c| c.condition_type == "ResolvedRefs" && c.status == "True")
    );
}

#[test]
fn allowed_routes_same_all_and_selector() {
    let mut snap = ClusterSnapshot::default();
    let mut labels_a = BTreeMap::new();
    labels_a.insert("env".to_string(), "prod".to_string());
    labels_a.insert("team".to_string(), "core".to_string());
    snap.namespaces.insert(
        "team-a".to_string(),
        Namespace {
            metadata: ObjectMeta {
                name: "team-a".to_string(),
                labels: labels_a,
                ..Default::default()
            },
        },
    );
    let mut labels_b = BTreeMap::new();
    labels_b.insert("env".to_string(), "staging".to_string());
    labels_b.insert("blocked".to_string(), "yes".to_string());
    snap.namespaces.insert(
        "team-b".to_string(),
        Namespace {
            metadata: ObjectMeta {
                name: "team-b".to_string(),
                labels: labels_b,
                ..Default::default()
            },
        },
    );

    add_standard_gateway(
        &mut snap,
        vec![
            Listener {
                name: "same-only".to_string(),
                port: 80,
                protocol: "HTTP".to_string(),
                hostname: Some("*.same.example.com".to_string()),
                allowed_routes: Some(AllowedRoutes {
                    namespaces: Some(RouteNamespaces {
                        from: Some("Same".to_string()),
                        selector: None,
                    }),
                    kinds: Vec::new(),
                }),
                ..Default::default()
            },
            Listener {
                name: "selector-only".to_string(),
                port: 8080,
                protocol: "HTTP".to_string(),
                hostname: Some("*.prod.example.com".to_string()),
                allowed_routes: Some(AllowedRoutes {
                    namespaces: Some(RouteNamespaces {
                        from: Some("Selector".to_string()),
                        selector: Some(LabelSelector {
                            match_labels: BTreeMap::from([("env".to_string(), "prod".to_string())]),
                            match_expressions: vec![
                                LabelSelectorRequirement {
                                    key: "team".to_string(),
                                    operator: "In".to_string(),
                                    values: vec!["core".to_string(), "edge".to_string()],
                                },
                                LabelSelectorRequirement {
                                    key: "team".to_string(),
                                    operator: "Exists".to_string(),
                                    values: Vec::new(),
                                },
                                LabelSelectorRequirement {
                                    key: "blocked".to_string(),
                                    operator: "DoesNotExist".to_string(),
                                    values: Vec::new(),
                                },
                                LabelSelectorRequirement {
                                    key: "env".to_string(),
                                    operator: "NotIn".to_string(),
                                    values: vec!["dev".to_string()],
                                },
                            ],
                        }),
                    }),
                    kinds: Vec::new(),
                }),
                ..Default::default()
            },
            Listener {
                name: "all-ns".to_string(),
                port: 9090,
                protocol: "HTTP".to_string(),
                hostname: Some("all.example.com".to_string()),
                allowed_routes: Some(AllowedRoutes {
                    namespaces: Some(RouteNamespaces {
                        from: Some("All".to_string()),
                        selector: None,
                    }),
                    kinds: Vec::new(),
                }),
                ..Default::default()
            },
        ],
    );
    add_service_and_slice(&mut snap, "team-a", "svc-a", 8080, "10.0.0.10");
    add_service_and_slice(&mut snap, "team-b", "svc-b", 8080, "10.0.0.11");

    // team-a matches selector-only on *.prod.example.com
    let mut r_a = simple_route(
        "team-a",
        "r-a",
        "2026-01-01T00:00:00Z",
        vec!["app.prod.example.com"],
        vec![],
        None,
        "svc-a",
    );
    r_a.spec.parent_refs[0].section_name = Some("selector-only".to_string());
    snap.http_routes
        .insert(NamespacedName::new("team-a", "r-a"), r_a);

    // team-b rejected by selector-only -> NotAllowedByListeners
    let mut r_b_denied = simple_route(
        "team-b",
        "r-b-denied",
        "2026-01-01T00:00:00Z",
        vec!["app.prod.example.com"],
        vec![],
        None,
        "svc-b",
    );
    r_b_denied.spec.parent_refs[0].section_name = Some("selector-only".to_string());
    snap.http_routes
        .insert(NamespacedName::new("team-b", "r-b-denied"), r_b_denied);

    // team-b tries all-ns with non-matching hostname -> NoMatchingListenerHostname
    let mut r_b_bad_host = simple_route(
        "team-b",
        "r-b-bad-host",
        "2026-01-01T00:00:00Z",
        vec!["wrong.example.com"],
        vec![],
        None,
        "svc-b",
    );
    r_b_bad_host.spec.parent_refs[0].section_name = Some("all-ns".to_string());
    snap.http_routes
        .insert(NamespacedName::new("team-b", "r-b-bad-host"), r_b_bad_host);

    // team-b matches all-ns with exact hostname
    let mut r_b_ok = simple_route(
        "team-b",
        "r-b-ok",
        "2026-01-01T00:00:00Z",
        vec!["all.example.com"],
        vec![],
        None,
        "svc-b",
    );
    r_b_ok.spec.parent_refs[0].section_name = Some("all-ns".to_string());
    snap.http_routes
        .insert(NamespacedName::new("team-b", "r-b-ok"), r_b_ok);

    let out = translate(&snap, &base_proxy_config(), CTRL, None);
    assert_eq!(out.proxy_config.routes.len(), 2);

    let find_route_cond = |ns: &str, name: &str| {
        out.status_plan
            .http_routes
            .iter()
            .find(|r| r.namespace == ns && r.name == name)
            .unwrap()
            .status
            .parents[0]
            .conditions
            .iter()
            .find(|c| c.condition_type == "Accepted")
            .unwrap()
            .clone()
    };

    assert_eq!(find_route_cond("team-a", "r-a").status, "True");
    let denied = find_route_cond("team-b", "r-b-denied");
    assert_eq!(denied.status, "False");
    assert_eq!(denied.reason, "NotAllowedByListeners");
    let bad_host = find_route_cond("team-b", "r-b-bad-host");
    assert_eq!(bad_host.status, "False");
    assert_eq!(bad_host.reason, "NoMatchingListenerHostname");
    assert_eq!(find_route_cond("team-b", "r-b-ok").status, "True");
}

#[test]
fn filters_timeouts_retry_mirror_and_zero_weight_backends() {
    let mut snap = ClusterSnapshot::default();
    add_standard_gateway(
        &mut snap,
        vec![Listener {
            name: "http".to_string(),
            port: 80,
            protocol: "HTTP".to_string(),
            ..Default::default()
        }],
    );
    add_service_and_slice(&mut snap, "default", "primary", 8080, "10.0.0.1");
    add_service_and_slice(&mut snap, "default", "disabled", 8080, "10.0.0.2");
    add_service_and_slice(&mut snap, "default", "shadow", 8080, "10.0.0.3");

    snap.http_routes.insert(
        NamespacedName::new("default", "rich"),
        HttpRoute {
            metadata: ObjectMeta {
                name: "rich".to_string(),
                namespace: Some("default".to_string()),
                generation: Some(1),
                ..Default::default()
            },
            spec: HttpRouteSpec {
                parent_refs: vec![ParentReference {
                    name: "gw".to_string(),
                    ..Default::default()
                }],
                hostnames: vec!["shop.example.com".to_string()],
                rules: vec![HttpRouteRule {
                    matches: vec![HttpRouteMatch {
                        path: Some(HttpPathMatch {
                            match_type: Some("PathPrefix".to_string()),
                            value: Some("/v1".to_string()),
                        }),
                        ..Default::default()
                    }],
                    filters: vec![
                        HttpRouteFilter {
                            filter_type: "RequestHeaderModifier".to_string(),
                            request_header_modifier: Some(HttpHeaderFilter {
                                set: vec![HttpHeader {
                                    name: "X-Custom".to_string(),
                                    value: "one".to_string(),
                                }],
                                add: vec![HttpHeader {
                                    name: "X-Custom".to_string(),
                                    value: "two".to_string(),
                                }],
                                remove: Vec::new(),
                            }),
                            ..Default::default()
                        },
                        HttpRouteFilter {
                            filter_type: "ResponseHeaderModifier".to_string(),
                            response_header_modifier: Some(HttpHeaderFilter {
                                set: vec![HttpHeader {
                                    name: "X-Powered-By".to_string(),
                                    value: "aegis".to_string(),
                                }],
                                ..Default::default()
                            }),
                            ..Default::default()
                        },
                        HttpRouteFilter {
                            filter_type: "URLRewrite".to_string(),
                            url_rewrite: Some(HttpUrlRewriteFilter {
                                hostname: Some("internal.svc.local".to_string()),
                                path: Some(HttpPathModifier {
                                    modifier_type: "ReplacePrefixMatch".to_string(),
                                    replace_prefix_match: Some("/api/v2".to_string()),
                                    replace_full_path: None,
                                }),
                            }),
                            ..Default::default()
                        },
                        HttpRouteFilter {
                            filter_type: "RequestMirror".to_string(),
                            request_mirror: Some(HttpRequestMirrorFilter {
                                backend_ref: BackendObjectReference {
                                    name: "shadow".to_string(),
                                    port: Some(8080),
                                    ..Default::default()
                                },
                                percent: None,
                                fraction: Some(Fraction {
                                    numerator: 1,
                                    denominator: Some(4),
                                }),
                            }),
                            ..Default::default()
                        },
                    ],
                    timeouts: Some(HttpRouteTimeouts {
                        request: Some("5s".to_string()),
                        backend_request: Some("1m30s".to_string()),
                    }),
                    retry: Some(HttpRouteRetry {
                        codes: vec![502, 503],
                        backoff: Some("75ms".to_string()),
                        attempts: Some(4),
                    }),
                    backend_refs: vec![
                        HttpBackendRef {
                            name: "primary".to_string(),
                            port: Some(8080),
                            weight: Some(10),
                            ..Default::default()
                        },
                        HttpBackendRef {
                            name: "disabled".to_string(),
                            port: Some(8080),
                            weight: Some(0),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                }],
            },
            status: None,
        },
    );

    let out = translate(&snap, &base_proxy_config(), CTRL, None);
    out.proxy_config.validate().unwrap();
    assert_eq!(out.proxy_config.routes.len(), 1);
    let r = &out.proxy_config.routes[0];
    assert_eq!(r.strip_prefix.as_deref(), Some("/v1"));
    assert_eq!(r.rewrite_prefix.as_deref(), Some("/api/v2"));
    assert_eq!(
        r.request_headers_add.get("x-custom").map(String::as_str),
        Some("one, two")
    );
    assert_eq!(
        r.request_headers_add.get("host").map(String::as_str),
        Some("internal.svc.local")
    );
    assert_eq!(
        r.response_headers_add
            .get("x-powered-by")
            .map(String::as_str),
        Some("aegis")
    );
    // An attempt cannot take longer than the whole request.
    assert_eq!(r.timeout_ms, Some(5_000));
    assert_eq!(r.total_timeout_ms, Some(5_000));
    let retry = r.retries.as_ref().unwrap();
    // Four retries after the first attempt.
    assert_eq!(retry.max_attempts, 5);
    assert_eq!(retry.retry_on_statuses, vec![502, 503]);
    assert_eq!(retry.backoff_ms, 75);
    assert_eq!(r.backends.len(), 1);
    assert_eq!(r.backends[0].cluster, "gw/default/primary:8080");
    assert_eq!(r.backends[0].weight, 10);
    let shadow = r.shadow.as_ref().unwrap();
    assert_eq!(shadow.cluster, "gw/default/shadow:8080");
    assert!((shadow.percentage - 25.0).abs() < 1e-6);
}

#[test]
fn endpoint_slice_readiness_ipv6_protocols_and_cluster_ip_fallback() {
    let mut snap = ClusterSnapshot::default();
    add_standard_gateway(
        &mut snap,
        vec![Listener {
            name: "http".to_string(),
            port: 80,
            protocol: "HTTP".to_string(),
            ..Default::default()
        }],
    );

    // 1. Service with mixed readiness + IPv6 + h2c appProtocol.
    snap.services.insert(
        NamespacedName::new("default", "grpc-svc"),
        Service {
            metadata: ObjectMeta {
                name: "grpc-svc".to_string(),
                namespace: Some("default".to_string()),
                ..Default::default()
            },
            spec: ServiceSpec {
                cluster_ip: Some("10.96.0.50".to_string()),
                ports: vec![ServicePort {
                    name: Some("h2c".to_string()),
                    port: 50051,
                    app_protocol: Some("kubernetes.io/h2c".to_string()),
                    ..Default::default()
                }],
            },
        },
    );
    snap.endpoint_slices.insert(
        NamespacedName::new("default", "grpc-slice"),
        EndpointSlice {
            metadata: ObjectMeta {
                name: "grpc-slice".to_string(),
                namespace: Some("default".to_string()),
                labels: BTreeMap::from([(
                    "kubernetes.io/service-name".to_string(),
                    "grpc-svc".to_string(),
                )]),
                ..Default::default()
            },
            address_type: Some("IPv6".to_string()),
            ports: vec![EndpointPort {
                name: Some("h2c".to_string()),
                port: Some(50051),
                ..Default::default()
            }],
            endpoints: vec![
                Endpoint {
                    addresses: vec!["fd00::1".to_string()],
                    conditions: Some(EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    }),
                },
                Endpoint {
                    addresses: vec!["fd00::2".to_string()],
                    conditions: Some(EndpointConditions {
                        ready: Some(false),
                        serving: Some(false),
                        terminating: Some(false),
                    }),
                },
                Endpoint {
                    addresses: vec!["fd00::3".to_string()],
                    conditions: Some(EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(true),
                    }),
                },
            ],
        },
    );

    // 2. Service with NO EndpointSlice -> falls back to clusterIP + https appProtocol.
    snap.services.insert(
        NamespacedName::new("default", "tls-svc"),
        Service {
            metadata: ObjectMeta {
                name: "tls-svc".to_string(),
                namespace: Some("default".to_string()),
                ..Default::default()
            },
            spec: ServiceSpec {
                cluster_ip: Some("10.96.1.99".to_string()),
                ports: vec![ServicePort {
                    name: Some("https".to_string()),
                    port: 443,
                    app_protocol: Some("https".to_string()),
                    ..Default::default()
                }],
            },
        },
    );

    snap.http_routes.insert(
        NamespacedName::new("default", "proto-routes"),
        HttpRoute {
            metadata: ObjectMeta {
                name: "proto-routes".to_string(),
                namespace: Some("default".to_string()),
                ..Default::default()
            },
            spec: HttpRouteSpec {
                parent_refs: vec![ParentReference {
                    name: "gw".to_string(),
                    ..Default::default()
                }],
                hostnames: Vec::new(),
                rules: vec![
                    HttpRouteRule {
                        matches: vec![HttpRouteMatch {
                            path: Some(HttpPathMatch {
                                match_type: Some("PathPrefix".to_string()),
                                value: Some("/grpc".to_string()),
                            }),
                            ..Default::default()
                        }],
                        backend_refs: vec![HttpBackendRef {
                            name: "grpc-svc".to_string(),
                            port: Some(50051),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                    HttpRouteRule {
                        matches: vec![HttpRouteMatch {
                            path: Some(HttpPathMatch {
                                match_type: Some("PathPrefix".to_string()),
                                value: Some("/tls".to_string()),
                            }),
                            ..Default::default()
                        }],
                        backend_refs: vec![HttpBackendRef {
                            name: "tls-svc".to_string(),
                            port: Some(443),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                ],
            },
            status: None,
        },
    );

    let out = translate(&snap, &base_proxy_config(), CTRL, None);
    out.proxy_config.validate().unwrap();

    let grpc_cluster = out
        .proxy_config
        .clusters
        .iter()
        .find(|c| c.name == "gw/default/grpc-svc:50051")
        .unwrap();
    assert!(grpc_cluster.http2_prior_knowledge);
    assert_eq!(grpc_cluster.endpoints.len(), 1);
    assert_eq!(grpc_cluster.endpoints[0].url, "http://[fd00::1]:50051");

    let tls_cluster = out
        .proxy_config
        .clusters
        .iter()
        .find(|c| c.name == "gw/default/tls-svc:443")
        .unwrap();
    assert!(!tls_cluster.http2_prior_knowledge);
    assert_eq!(tls_cluster.endpoints.len(), 1);
    assert_eq!(tls_cluster.endpoints[0].url, "https://10.96.1.99:443");
}

/// A snapshot with an HTTP listener on `gw`, the services `a` and `b`, and some routes.
fn snapshot_with(listeners: Value, routes: &[(&str, Value)]) -> ClusterSnapshot {
    let mut items = vec![
        json!({ "kind": "GatewayClass", "metadata": { "name": "aegis" },
            "spec": { "controllerName": CTRL } }),
        json!({ "kind": "Gateway", "metadata": { "name": "gw", "namespace": "default" },
            "spec": { "gatewayClassName": "aegis", "listeners": listeners } }),
    ];
    for (name, spec) in routes {
        let mut spec = spec.clone();
        if spec.get("parentRefs").is_none() {
            spec["parentRefs"] = json!([{ "name": "gw" }]);
        }
        items.push(json!({ "kind": "HTTPRoute",
            "metadata": { "name": name, "namespace": "default" }, "spec": spec }));
    }
    let mut snap = ClusterSnapshot::from_manifest_json(&json!(items).to_string()).unwrap();
    for (name, ip) in [("a", "10.0.0.1"), ("b", "10.0.0.2"), ("idle", "10.0.0.3")] {
        add_service_and_slice(&mut snap, "default", name, 80, ip);
    }
    let idle = NamespacedName::new("default", "idle-slice");
    snap.endpoint_slices.get_mut(&idle).unwrap().endpoints[0].conditions =
        Some(EndpointConditions {
            ready: Some(false),
            ..Default::default()
        });
    snap
}

fn http_listener() -> Value {
    json!([{ "name": "http", "port": 80, "protocol": "HTTP" }])
}

fn translate_routes(routes: &[(&str, Value)]) -> TranslationOutput {
    let snap = snapshot_with(http_listener(), routes);
    let out = translate(&snap, &base_proxy_config(), CTRL, None);
    out.proxy_config.validate().unwrap();
    out
}

fn translate_rule(rule: Value) -> TranslationOutput {
    translate_routes(&[("r", json!({ "rules": [rule] }))])
}

/// The status and reason of a condition of the only parent of a route.
fn route_condition(out: &TranslationOutput, route: &str, kind: &str) -> Option<(String, String)> {
    let mut routes = out.status_plan.http_routes.iter();
    let status = &routes.find(|r| r.name == route).unwrap().status;
    let mut conditions = status.parents[0].conditions.iter();
    conditions
        .find(|c| c.condition_type == kind)
        .map(|c| (c.status.clone(), c.reason.clone()))
}

fn condition(status: &str, reason: &str) -> Option<(String, String)> {
    Some((status.to_string(), reason.to_string()))
}

type Shares<K> = Vec<(K, u32)>;

/// The cluster weights and error weights of a route.
fn shares(route: &RouteConfig) -> (Shares<&str>, Shares<u16>) {
    let clusters = route.backends.iter();
    let statuses = route.status_backends.iter();
    (
        clusters.map(|b| (b.cluster.as_str(), b.weight)).collect(),
        statuses.map(|b| (b.status, b.weight)).collect(),
    )
}

#[test]
fn unusable_backends_fail_their_share_of_the_requests() {
    let a = ("gw/default/a:80", 1);
    for (refs, clusters, statuses) in [
        (json!([]), vec![], vec![(500, 1)]),
        (
            json!([{ "name": "missing", "port": 80 }]),
            vec![],
            vec![(500, 1)],
        ),
        (
            json!([{ "name": "idle", "port": 80 }]),
            vec![],
            vec![(503, 1)],
        ),
        (
            json!([{ "name": "a", "port": 80, "weight": 0 }]),
            vec![],
            vec![(500, 1)],
        ),
        (
            json!([{ "name": "a", "port": 80 }, { "name": "missing", "port": 80, "weight": 3 },
                { "name": "idle", "port": 80, "weight": 4 }, { "kind": "Bucket", "name": "x" }]),
            vec![a],
            vec![(500, 4), (503, 4)],
        ),
        (
            json!([{ "name": "a", "port": 80 }, { "name": "missing", "weight": 0 }]),
            vec![a],
            vec![],
        ),
    ] {
        let out = translate_rule(json!({ "backendRefs": refs }));
        assert_eq!(out.overlay.routes.len(), 1, "{refs}");
        assert_eq!(
            shares(&out.overlay.routes[0]),
            (clusters, statuses),
            "{refs}"
        );
        assert_eq!(
            route_condition(&out, "r", "Accepted"),
            condition("True", "Accepted")
        );
    }
}

#[test]
fn matches_keep_all_of_their_conditions_or_are_not_served() {
    let served = translate_rule(json!({
        "matches": [{
            "headers": [
                { "name": "X-Env", "value": "prod" },
                { "name": "x-env", "value": "ignored" },
                { "name": "x-ver", "type": "RegularExpression", "value": "v[0-9]+" },
            ],
            "queryParams": [
                { "name": "debug", "value": "1" },
                { "name": "id", "type": "RegularExpression", "value": "[0-9]+" },
            ],
        }],
        "backendRefs": [{ "name": "a", "port": 80 }],
    }));
    let route = &served.overlay.routes[0];
    assert_eq!(
        route.headers,
        HashMap::from([("x-env".into(), "prod".into())])
    );
    let list = |matches: &[ValueMatchConfig]| -> Vec<(String, String, bool)> {
        let matches = matches.iter();
        matches
            .map(|m| (m.name.clone(), m.value.clone(), m.regex))
            .collect()
    };
    assert_eq!(
        list(&route.header_matches),
        [("x-ver".into(), "v[0-9]+".into(), true)]
    );
    assert_eq!(
        list(&route.query_matches),
        [
            ("debug".into(), "1".into(), false),
            ("id".into(), "[0-9]+".into(), true)
        ]
    );

    for bad in [
        json!({ "headers": [{ "name": "x", "type": "Fuzzy", "value": "v" }] }),
        json!({ "headers": [{ "name": "x", "type": "RegularExpression", "value": "(" }] }),
        json!({ "queryParams": [{ "name": "x", "type": "Fuzzy", "value": "v" }] }),
        json!({ "path": { "type": "Glob", "value": "/*" } }),
        json!({ "path": { "type": "RegularExpression", "value": "(" } }),
        json!({ "method": "GET POST" }),
        json!({ "cookies": [{ "name": "x" }] }),
    ] {
        let refs = json!([{ "name": "a", "port": 80 }]);
        let out = translate_rule(json!({ "matches": [bad], "backendRefs": refs }));
        assert!(out.overlay.routes.is_empty(), "{bad}");
        let refused = condition("False", "UnsupportedValue");
        assert_eq!(route_condition(&out, "r", "Accepted"), refused, "{bad}");
        assert!(!out.diagnostics.is_empty());

        let good = json!({ "path": { "value": "/good" } });
        let out = translate_rule(json!({ "matches": [bad, good], "backendRefs": refs }));
        assert_eq!(out.overlay.routes.len(), 1, "{bad}");
        assert_eq!(out.overlay.routes[0].name, "gw/default/r/r0/m1");
        assert_eq!(
            route_condition(&out, "r", "Accepted"),
            condition("True", "Accepted")
        );
        assert_eq!(
            route_condition(&out, "r", "PartiallyInvalid"),
            condition("True", "UnsupportedValue"),
            "{bad}"
        );
    }
}

#[test]
fn rules_are_not_served_without_their_filters() {
    let refs = json!([{ "name": "a", "port": 80 }]);
    let set = |name: &str| {
        json!({ "type": "RequestHeaderModifier",
            "requestHeaderModifier": { "set": [{ "name": name, "value": "v" }] } })
    };
    let rewrite = |path: Value| json!({ "type": "URLRewrite", "urlRewrite": { "path": path } });
    for filter in [
        json!({ "type": "ExtensionRef", "extensionRef": { "name": "auth" } }),
        json!({ "type": "CORS", "cors": {} }),
        json!({ "type": "RequestHeaderModifier" }),
        json!({ "type": "RequestRedirect", "requestRedirect": { "statusCode": 200 } }),
        json!({ "type": "RequestRedirect", "requestRedirect": { "scheme": "ftp" } }),
        rewrite(json!({ "type": "ReplaceSuffix" })),
        rewrite(json!({ "type": "ReplaceFullPath" })),
        rewrite(json!({ "type": "ReplaceFullPath", "replaceFullPath": "no-slash" })),
        set("bad name"),
        set("X-Client-Cert-CN"),
        set("x-forwarded-for"),
        set("Transfer-Encoding"),
        json!({ "type": "RequestHeaderModifier", "requestHeaderModifier": { "remove": ["Host"] } }),
    ] {
        let out = translate_rule(json!({ "filters": [filter], "backendRefs": refs }));
        assert_eq!(out.overlay.routes.len(), 1, "{filter}");
        assert_eq!(
            shares(&out.overlay.routes[0]),
            (vec![], vec![(500, 1)]),
            "{filter}"
        );
        assert!(out.overlay.routes[0].redirect.is_none());
        assert!(out.overlay.clusters.is_empty());
        let refused = condition("False", "UnsupportedValue");
        assert_eq!(route_condition(&out, "r", "Accepted"), refused, "{filter}");
    }

    // A prefix can only be replaced where one was matched, so this rule works in part.
    let replace = json!({ "type": "ReplacePrefixMatch", "replacePrefixMatch": "/new" });
    let out = translate_rule(json!({
        "matches": [{ "path": { "value": "/old" } }, { "path": { "type": "Exact", "value": "/x" } }],
        "filters": [rewrite(replace)],
        "backendRefs": refs,
    }));
    let route = |name: &str| {
        out.overlay
            .routes
            .iter()
            .find(|r| r.name.ends_with(name))
            .unwrap()
    };
    assert_eq!(shares(route("m0")).0.len(), 1);
    assert_eq!(shares(route("m1")), (vec![], vec![(500, 1)]));
    assert!(route_condition(&out, "r", "PartiallyInvalid").is_some());

    // Filters of a backend concern only its own share.
    let out = translate_rule(json!({ "backendRefs": [
        { "name": "a", "port": 80, "weight": 2 },
        { "name": "b", "port": 80, "weight": 3, "filters": [set("x-ok")] },
    ] }));
    let expected = (vec![("gw/default/a:80", 2)], vec![(500, 3)]);
    assert_eq!(shares(&out.overlay.routes[0]), expected);
    assert!(route_condition(&out, "r", "PartiallyInvalid").is_some());
}

#[test]
fn header_modifiers_remove_replace_and_append() {
    let out = translate_rule(json!({
        "filters": [
            { "type": "RequestHeaderModifier", "requestHeaderModifier": {
                "set": [{ "name": "X-Set", "value": "s" }],
                "add": [{ "name": "X-Add", "value": "a" }],
                "remove": ["X-Secret"],
            } },
            { "type": "ResponseHeaderModifier", "responseHeaderModifier": {
                "set": [{ "name": "Set-Cookie", "value": "a=1" }],
                "add": [{ "name": "Set-Cookie", "value": "b=2" }],
                "remove": ["Server"],
            } },
        ],
        "backendRefs": [{ "name": "a", "port": 80 }],
    }));
    let r = &out.overlay.routes[0];
    let entries = |list: &[HeaderEntry]| -> Vec<(String, String)> {
        let list = list.iter();
        list.map(|h| (h.name.clone(), h.value.clone())).collect()
    };
    assert_eq!(r.request_headers_remove, ["x-secret"]);
    assert_eq!(
        r.request_headers_add,
        HashMap::from([("x-set".into(), "s".into())])
    );
    assert_eq!(
        entries(&r.request_headers_append),
        [("x-add".into(), "a".into())]
    );
    assert_eq!(r.response_headers_remove, ["server"]);
    assert_eq!(
        r.response_headers_add,
        HashMap::from([("set-cookie".into(), "a=1".into())])
    );
    // Cookies cannot share a line.
    assert_eq!(
        entries(&r.response_headers_append),
        [("set-cookie".into(), "b=2".into())]
    );
}

#[test]
fn redirects_need_no_backend() {
    let out = translate_rule(json!({
        "matches": [{ "path": { "value": "/old/" } }],
        "filters": [{ "type": "RequestRedirect", "requestRedirect": {
            "scheme": "https", "statusCode": 301,
            "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/new" },
        } }],
    }));
    let r = &out.overlay.routes[0];
    assert_eq!(shares(r), (vec![], vec![]));
    let redirect = r.redirect.as_ref().unwrap();
    assert_eq!(
        (redirect.scheme.as_deref(), redirect.status),
        (Some("https"), 301)
    );
    // The slash at the end of a prefix has no meaning, so `/old` is matched as well.
    assert!(matches!(&r.path_match, PathMatchConfig::Prefix(p) if p == "/old"));
    assert_eq!(r.strip_prefix.as_deref(), Some("/old"));
    assert_eq!(
        route_condition(&out, "r", "Accepted"),
        condition("True", "Accepted")
    );
}

#[test]
fn an_invalid_route_does_not_affect_the_others() {
    let refs = json!([{ "name": "a", "port": 80 }]);
    let out = translate_routes(&[
        (
            "bad",
            json!({ "rules": [{ "matches": [{ "method": "NOT OK" }], "backendRefs": refs }] }),
        ),
        ("good", json!({ "rules": [{ "backendRefs": refs }] })),
    ]);
    let names: Vec<_> = out.overlay.routes.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["gw/default/good/r0/m0"]);
    assert_eq!(
        route_condition(&out, "good", "Accepted"),
        condition("True", "Accepted")
    );

    // Nor does a backend that the proxy cannot contact.
    let mut snap = snapshot_with(
        http_listener(),
        &[(
            "r",
            json!({ "rules": [
        { "matches": [{ "path": { "value": "/b" } }], "backendRefs": [{ "name": "b", "port": 80 }] },
        { "backendRefs": refs },
    ] }),
        )],
    );
    let slice = NamespacedName::new("default", "b-slice");
    snap.endpoint_slices.get_mut(&slice).unwrap().endpoints[0].addresses =
        vec!["not a host".into()];
    let out = translate(&snap, &base_proxy_config(), CTRL, None);
    out.proxy_config.validate().unwrap();
    assert_eq!(shares(&out.overlay.routes[0]), (vec![], vec![(500, 1)]));
    assert_eq!(shares(&out.overlay.routes[1]).0.len(), 1);
}

#[test]
fn listeners_only_serve_their_own_protocol() {
    let mut base = base_proxy_config();
    let tls = json!({ "certificateRefs": [{ "name": "cert" }] });
    let listeners = json!([
        { "name": "http", "port": 80, "protocol": "HTTP" },
        { "name": "https", "port": 443, "protocol": "HTTPS", "hostname": "*.Example.com", "tls": tls },
    ]);
    let to = |section: &str| {
        json!({
            "parentRefs": [{ "name": "gw", "sectionName": section }],
            "hostnames": ["a.example.com"],
            "rules": [{ "backendRefs": [{ "name": "a", "port": 80 }] }],
        })
    };
    let mut both = to("");
    both["parentRefs"] = json!([{ "name": "gw" }]);
    let routes = [
        ("plain", to("http")),
        ("secure", to("https")),
        ("both", both),
    ];
    let mut snap = snapshot_with(listeners, &routes);
    let scopes = |out: &TranslationOutput| -> Vec<(String, Option<bool>)> {
        let routes = out.overlay.routes.iter();
        let mut scopes: Vec<_> = routes.map(|r| (r.name.clone(), r.client_tls)).collect();
        scopes.sort();
        scopes
    };
    let programmed = |out: &TranslationOutput| {
        let listener = &out.status_plan.gateways[0].status.listeners[1];
        let mut conditions = listener.conditions.iter();
        conditions.any(|c| c.condition_type == "Programmed" && c.status == "True")
    };
    let plain_only = [
        ("gw/default/both/r0/m0".to_string(), Some(false)),
        ("gw/default/plain/r0/m0".to_string(), Some(false)),
    ];

    // The proxy has no TLS address.
    let mut secret = Secret {
        string_data: tls_secret_data(),
        ..Default::default()
    };
    let key = NamespacedName::new("default", "cert");
    snap.secrets.insert(key.clone(), secret.clone());
    let out = translate(&snap, &base, CTRL, None);
    assert_eq!(scopes(&out), plain_only);
    assert!(!programmed(&out) && out.overlay.certificates.is_empty());

    base.listeners.https_addr = Some("127.0.0.1:0".to_string());
    base.tls = Some(serde_json::from_value(json!({ "cert_path": "c", "key_path": "k" })).unwrap());
    let out = translate(&snap, &base, CTRL, None);
    out.proxy_config.validate().unwrap();
    assert!(programmed(&out));
    assert_eq!(
        scopes(&out),
        [
            ("gw/default/both/r0/m0".to_string(), Some(false)),
            ("gw/default/both/r0/m0/tls".to_string(), Some(true)),
            ("gw/default/plain/r0/m0".to_string(), Some(false)),
            ("gw/default/secure/r0/m0".to_string(), Some(true)),
        ]
    );
    let hostname = out.overlay.certificates[0].hostname.as_deref();
    assert_eq!(hostname, Some("*.example.com"));

    // Client certificates would not be asked for.
    let gw = NamespacedName::new("default", "gw");
    let mut strict = snap.clone();
    strict.gateways.get_mut(&gw).unwrap().spec.listeners[1]
        .tls
        .as_mut()
        .unwrap()
        .frontend_validation = Some(json!({}));
    let out = translate(&strict, &base, CTRL, None);
    assert_eq!(scopes(&out), plain_only);
    assert!(!programmed(&out));

    // The key belongs to another certificate.
    let private_key = secret.string_data["tls.key"].clone();
    let other = tls_secret_data().remove("tls.key").unwrap();
    secret.string_data.insert("tls.key".to_string(), other);
    snap.secrets.insert(key, secret);
    let out = translate(&snap, &base, CTRL, None);
    assert_eq!(scopes(&out), plain_only);
    assert!(!programmed(&out));

    // Keys are in none of what could be printed.
    let secret_line = private_key.lines().nth(1).unwrap();
    let printed = format!("{strict:?} {:?}", translate(&strict, &base, CTRL, None));
    assert!(!printed.contains(secret_line));
}
