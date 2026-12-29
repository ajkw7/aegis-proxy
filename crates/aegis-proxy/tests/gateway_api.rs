#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aegis_config::{ConnectionLimitsConfig, GatewayControllerConfig, ListenersConfig, ProxyConfig};
use aegis_proxy::ProxyRuntime;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch};
use axum::{Json, Router};
use bytes::Bytes;
use common::{
    MockBackend, TestCerts, fetch_peer_server_cn, make_http_client, make_https_h2_client,
    wait_until,
};
use futures_util::StreamExt;
use http::{Request, Uri};
use http_body_util::{BodyExt, Full};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[derive(Deserialize)]
struct ListWatchQuery {
    watch: Option<bool>,
    #[serde(rename = "resourceVersion")]
    resource_version: Option<String>,
}

type StatusEdit = Box<dyn FnOnce(&mut Value) + Send>;

struct MockKubeState {
    expected_token: String,
    /// The version of the last change. Held while the resources and the log change.
    version: Mutex<u64>,
    resources: Mutex<HashMap<String, Vec<Value>>>,
    /// All events of a resource, with their versions, for watches that begin before them.
    event_log: Mutex<HashMap<String, Vec<(u64, String)>>>,
    watch_txs: Mutex<HashMap<String, broadcast::Sender<String>>>,
    status_patches: Mutex<HashMap<String, Vec<Value>>>,
    /// How long lists of a resource are under way after they have been made up.
    list_delays: Mutex<HashMap<String, Duration>>,
    lists: Mutex<HashMap<String, usize>>,
    watches: Mutex<HashMap<String, usize>>,
    close_watches: AtomicBool,
    /// What another controller does to the status of an object right after it has been read.
    interference: Mutex<HashMap<String, StatusEdit>>,
}

impl MockKubeState {
    fn new(expected_token: &str) -> Arc<Self> {
        Arc::new(Self {
            expected_token: expected_token.to_string(),
            version: Mutex::new(10),
            resources: Mutex::new(HashMap::new()),
            event_log: Mutex::new(HashMap::new()),
            watch_txs: Mutex::new(HashMap::new()),
            status_patches: Mutex::new(HashMap::new()),
            list_delays: Mutex::new(HashMap::new()),
            lists: Mutex::new(HashMap::new()),
            watches: Mutex::new(HashMap::new()),
            close_watches: AtomicBool::new(false),
            interference: Mutex::new(HashMap::new()),
        })
    }

    fn set_items(&self, resource: &str, mut items: Vec<Value>) {
        let version = self.version.lock().to_string();
        for item in &mut items {
            item["metadata"]["resourceVersion"] = version.clone().into();
        }
        self.resources.lock().insert(resource.to_string(), items);
    }

    fn watch_sender(&self, resource: &str) -> broadcast::Sender<String> {
        let mut map = self.watch_txs.lock();
        map.entry(resource.to_string())
            .or_insert_with(|| broadcast::channel(64).0)
            .clone()
    }

    fn emit_watch(&self, resource: &str, event_type: &str, object: Value) {
        let mut version = self.version.lock();
        self.change(&mut version, resource, event_type, object);
    }

    /// Changes the store as well, so that later lists reflect the new object.
    fn change(&self, version: &mut u64, resource: &str, event_type: &str, mut object: Value) {
        *version += 1;
        object["metadata"]["resourceVersion"] = version.to_string().into();
        let key = object_key(&object);
        {
            let mut store = self.resources.lock();
            let list = store.entry(resource.to_string()).or_default();
            list.retain(|item| object_key(item) != key);
            if event_type != "DELETED" {
                list.push(object.clone());
            }
        }
        let line = format!("{}\n", json!({ "type": event_type, "object": object }));
        let mut log = self.event_log.lock();
        let log = log.entry(resource.to_string()).or_default();
        log.push((*version, line.clone()));
        let _ = self.watch_sender(resource).send(line);
    }

    fn object(&self, resource: &str, ns: &str, name: &str) -> Option<Value> {
        let store = self.resources.lock();
        let mut items = store.get(resource)?.iter();
        let key = (ns.to_string(), name.to_string());
        items.find(|item| object_key(item) == key).cloned()
    }

    /// Like the server does it: a patch that names an old version is refused.
    fn patch_object(&self, resource: &str, ns: &str, name: &str, patch: &Value) -> StatusCode {
        let mut version = self.version.lock();
        let Some(mut object) = self.object(resource, ns, name) else {
            return StatusCode::NOT_FOUND;
        };
        let based_on = &patch["metadata"]["resourceVersion"];
        if !based_on.is_null() && *based_on != object["metadata"]["resourceVersion"] {
            return StatusCode::CONFLICT;
        }
        for (field, value) in patch["status"].as_object().unwrap() {
            object["status"][field] = value.clone();
        }
        self.change(&mut version, resource, "MODIFIED", object);
        StatusCode::OK
    }

    fn latest_status(&self, path: &str) -> Option<Value> {
        self.status_patches
            .lock()
            .get(path)
            .and_then(|v| v.last())
            .cloned()
    }
}

fn check_auth(headers: &HeaderMap, expected: &str) -> bool {
    let want = format!("Bearer {expected}");
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == want)
}

fn object_key(object: &Value) -> (String, String) {
    let field = |name: &str| object["metadata"][name].as_str().unwrap_or("").to_string();
    (field("namespace"), field("name"))
}

async fn handle_list_or_watch(
    state: Arc<MockKubeState>,
    resource: &str,
    headers: HeaderMap,
    query: ListWatchQuery,
) -> Response {
    if !check_auth(&headers, &state.expected_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    if query.watch == Some(true) {
        *state.watches.lock().entry(resource.into()).or_default() += 1;
        if state.close_watches.load(Ordering::Relaxed) {
            return StatusCode::OK.into_response();
        }
        let from = query.resource_version.map_or(0, |rv| rv.parse().unwrap());
        // No event can come between the log and the subscription.
        let (missed, rx) = {
            let _version = state.version.lock();
            let log = state.event_log.lock();
            let events = log.get(resource).into_iter().flatten();
            let missed: Vec<_> = events.filter(|(rv, _)| *rv > from).cloned().collect();
            (missed, state.watch_sender(resource).subscribe())
        };
        let missed = futures_util::stream::iter(missed)
            .map(|(_, line)| Ok::<Bytes, std::io::Error>(Bytes::from(line)));
        let live = futures_util::stream::unfold(rx, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(line) => {
                        return Some((Ok::<Bytes, std::io::Error>(Bytes::from(line)), rx));
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        });
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Body::from_stream(missed.chain(live).boxed()))
            .unwrap();
    }

    let list = {
        let version = state.version.lock();
        let items = state.resources.lock().get(resource).cloned();
        json!({
            "apiVersion": "v1",
            "kind": "List",
            "metadata": { "resourceVersion": version.to_string() },
            "items": items.unwrap_or_default()
        })
    };
    *state.lists.lock().entry(resource.into()).or_default() += 1;
    let delay = state.list_delays.lock().get(resource).copied();
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }
    Json(list).into_response()
}

async fn handle_get(
    state: Arc<MockKubeState>,
    resource: &str,
    ns: &str,
    name: &str,
    headers: HeaderMap,
) -> Response {
    if !check_auth(&headers, &state.expected_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let Some(object) = state.object(resource, ns, name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let edit = state
        .interference
        .lock()
        .remove(&format!("{resource}/{ns}/{name}"));
    if let Some(edit) = edit {
        let mut changed = object.clone();
        edit(&mut changed["status"]);
        state.emit_watch(resource, "MODIFIED", changed);
    }
    Json(object).into_response()
}

async fn handle_status_patch(
    state: Arc<MockKubeState>,
    path: String,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if !check_auth(&headers, &state.expected_token) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let (resource, name) = path.split_once('/').unwrap();
    let (ns, name) = name.split_once('/').unwrap_or(("", name));
    let status = state.patch_object(resource, ns, name, &payload);
    if status == StatusCode::OK {
        state
            .status_patches
            .lock()
            .entry(path)
            .or_default()
            .push(payload.clone());
    }
    (status, Json(payload)).into_response()
}

async fn start_mock_apiserver(state: Arc<MockKubeState>) -> SocketAddr {
    let list_route = |res: &'static str| {
        get(
            move |State(st): State<Arc<MockKubeState>>,
                  headers: HeaderMap,
                  Query(q): Query<ListWatchQuery>| async move {
                handle_list_or_watch(st, res, headers, q).await
            },
        )
    };

    let get_route = |res: &'static str| {
        get(
            move |State(st): State<Arc<MockKubeState>>,
                  Path((ns, name)): Path<(String, String)>,
                  headers: HeaderMap| async move {
                handle_get(st, res, &ns, &name, headers).await
            },
        )
    };

    let app = Router::new()
        .route(
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses/{name}",
            get(
                |State(st): State<Arc<MockKubeState>>,
                 Path(name): Path<String>,
                 headers: HeaderMap| async move {
                    handle_get(st, "gatewayclasses", "", &name, headers).await
                },
            ),
        )
        .route(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{ns}/gateways/{name}",
            get_route("gateways"),
        )
        .route(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{ns}/httproutes/{name}",
            get_route("httproutes"),
        )
        .route(
            "/api/v1/namespaces/{ns}/secrets/{name}",
            get_route("secrets"),
        )
        .route(
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
            list_route("gatewayclasses"),
        )
        .route(
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses/{name}/status",
            patch(
                |State(st): State<Arc<MockKubeState>>,
                 Path(name): Path<String>,
                 headers: HeaderMap,
                 body: Json<Value>| async move {
                    handle_status_patch(st, format!("gatewayclasses/{name}"), headers, body).await
                },
            ),
        )
        .route(
            "/apis/gateway.networking.k8s.io/v1/gateways",
            list_route("gateways"),
        )
        .route(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{ns}/gateways/{name}/status",
            patch(
                |State(st): State<Arc<MockKubeState>>,
                 Path((ns, name)): Path<(String, String)>,
                 headers: HeaderMap,
                 body: Json<Value>| async move {
                    handle_status_patch(st, format!("gateways/{ns}/{name}"), headers, body).await
                },
            ),
        )
        .route(
            "/apis/gateway.networking.k8s.io/v1/httproutes",
            list_route("httproutes"),
        )
        .route(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{ns}/httproutes/{name}/status",
            patch(
                |State(st): State<Arc<MockKubeState>>,
                 Path((ns, name)): Path<(String, String)>,
                 headers: HeaderMap,
                 body: Json<Value>| async move {
                    handle_status_patch(st, format!("httproutes/{ns}/{name}"), headers, body).await
                },
            ),
        )
        .route(
            "/apis/gateway.networking.k8s.io/v1beta1/referencegrants",
            list_route("referencegrants"),
        )
        .route("/api/v1/services", list_route("services"))
        .route("/api/v1/namespaces", list_route("namespaces"))
        .route(
            "/apis/discovery.k8s.io/v1/endpointslices",
            list_route("endpointslices"),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn parse_port(url: &str) -> u16 {
    url.rsplit(':').next().unwrap().parse().unwrap()
}

async fn send_proxy_req(
    proxy_addr: SocketAddr,
    host: &str,
    path: &str,
) -> (StatusCode, HeaderMap, String) {
    let client = make_http_client();
    let uri: Uri = format!("http://{proxy_addr}{path}").parse().unwrap();
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn gateway_api_e2e_routing_reference_grant_watch_and_status() {
    let alpha = MockBackend::new("alpha");
    let beta = MockBackend::new("beta");
    let payments = MockBackend::new("payments-secret");
    let mirror = MockBackend::new("mirror");

    let alpha_port = parse_port(&alpha.start_http().await);
    let beta_port = parse_port(&beta.start_http().await);
    let payments_port = parse_port(&payments.start_http().await);
    let mirror_port = parse_port(&mirror.start_http().await);

    let token_dir = tempfile::tempdir().unwrap();
    let token_path = token_dir.path().join("sa-token");
    std::fs::write(&token_path, "test-sa-token-v1\n").unwrap();

    let kube = MockKubeState::new("test-sa-token-v1");
    kube.set_items(
        "namespaces",
        vec![
            json!({ "metadata": { "name": "default" } }),
            json!({ "metadata": { "name": "payments" } }),
        ],
    );
    kube.set_items(
        "gatewayclasses",
        vec![json!({
            "metadata": { "name": "aegis", "generation": 1 },
            "spec": { "controllerName": "aegis.io/gateway-controller" }
        })],
    );
    kube.set_items(
        "gateways",
        vec![json!({
            "metadata": { "name": "edge", "namespace": "default", "generation": 1 },
            "spec": {
                "gatewayClassName": "aegis",
                "listeners": [{
                    "name": "http",
                    "port": 80,
                    "protocol": "HTTP",
                    "hostname": "*.example.com"
                }]
            }
        })],
    );
    kube.set_items(
        "services",
        vec![
            json!({
                "metadata": { "name": "api", "namespace": "default" },
                "spec": { "ports": [{ "name": "http", "port": 80 }] }
            }),
            json!({
                "metadata": { "name": "mirror", "namespace": "default" },
                "spec": { "ports": [{ "name": "http", "port": 80 }] }
            }),
            json!({
                "metadata": { "name": "checkout", "namespace": "payments" },
                "spec": { "ports": [{ "name": "http", "port": 80 }] }
            }),
        ],
    );
    kube.set_items(
        "endpointslices",
        vec![
            json!({
                "metadata": {
                    "name": "api-es",
                    "namespace": "default",
                    "labels": { "kubernetes.io/service-name": "api" }
                },
                "ports": [{ "name": "http", "port": alpha_port }],
                "endpoints": [{
                    "addresses": ["127.0.0.1"],
                    "conditions": { "ready": true, "terminating": false }
                }]
            }),
            json!({
                "metadata": {
                    "name": "mirror-es",
                    "namespace": "default",
                    "labels": { "kubernetes.io/service-name": "mirror" }
                },
                "ports": [{ "name": "http", "port": mirror_port }],
                "endpoints": [{
                    "addresses": ["127.0.0.1"],
                    "conditions": { "ready": true, "terminating": false }
                }]
            }),
            json!({
                "metadata": {
                    "name": "checkout-es",
                    "namespace": "payments",
                    "labels": { "kubernetes.io/service-name": "checkout" }
                },
                "ports": [{ "name": "http", "port": payments_port }],
                "endpoints": [{
                    "addresses": ["127.0.0.1"],
                    "conditions": { "ready": true, "terminating": false }
                }]
            }),
        ],
    );
    kube.set_items(
        "httproutes",
        vec![
            json!({
                "metadata": {
                    "name": "api-route",
                    "namespace": "default",
                    "generation": 1,
                    "creationTimestamp": "2026-01-01T00:00:00Z"
                },
                "spec": {
                    "parentRefs": [{ "name": "edge" }],
                    "hostnames": ["api.example.com"],
                    "rules": [{
                        "matches": [{ "path": { "type": "PathPrefix", "value": "/v1" } }],
                        "filters": [
                            {
                                "type": "URLRewrite",
                                "urlRewrite": {
                                    "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/rewritten" }
                                }
                            },
                            {
                                "type": "RequestHeaderModifier",
                                "requestHeaderModifier": {
                                    "set": [{ "name": "x-gw-req", "value": "injected" }]
                                }
                            },
                            {
                                "type": "ResponseHeaderModifier",
                                "responseHeaderModifier": {
                                    "set": [{ "name": "x-gw-resp", "value": "added" }]
                                }
                            }
                        ],
                        "backendRefs": [{ "name": "api", "port": 80 }]
                    }]
                }
            }),
            json!({
                "metadata": {
                    "name": "pay-route",
                    "namespace": "default",
                    "generation": 1,
                    "creationTimestamp": "2026-01-01T00:00:01Z"
                },
                "spec": {
                    "parentRefs": [{ "name": "edge" }],
                    "hostnames": ["pay.example.com"],
                    "rules": [{
                        "matches": [{ "path": { "type": "PathPrefix", "value": "/pay" } }],
                        "backendRefs": [{ "name": "checkout", "namespace": "payments", "port": 80 }]
                    }]
                }
            }),
        ],
    );

    let api_addr = start_mock_apiserver(Arc::clone(&kube)).await;

    let cfg = ProxyConfig {
        node_id: "gw-test".to_string(),
        listeners: ListenersConfig {
            http_addr: Some("127.0.0.1:0".to_string()),
            https_addr: None,
            http3_addr: None,
            admin_addr: Some("127.0.0.1:0".to_string()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 2_000,
            max_body_bytes: 1024 * 1024,
            limits: ConnectionLimitsConfig::default(),
            trusted_proxies: Vec::new(),
        },
        tls: None,
        spiffe: None,
        rate_limit: None,
        gateway: Some(GatewayControllerConfig {
            enabled: true,
            controller_name: "aegis.io/gateway-controller".to_string(),
            api_server_url: Some(format!("http://{api_addr}")),
            bearer_token: None,
            bearer_token_path: Some(token_path),
            ca_cert_path: None,
            insecure_skip_tls_verify: false,
            watch_namespaces: Vec::new(),
            resync_interval_ms: 60_000,
            connect_timeout_ms: 2_000,
            update_status: true,
            status_address: Some("198.51.100.42".to_string()),
        }),
        clusters: Vec::new(),
        routes: Vec::new(),
        wasm_filters: Vec::new(),
    };

    let runtime = ProxyRuntime::start(cfg, None).await.unwrap();
    let http_addr = runtime.bound_addrs.http.unwrap();
    let admin_addr = runtime.bound_addrs.admin.unwrap();

    // 1. Wait for initial reconciliation and verify real HTTP routing + filters + status patches.
    wait_until("api-route serves alpha", || async {
        let (status, _, body) = send_proxy_req(http_addr, "api.example.com", "/v1/items").await;
        status == StatusCode::OK && body.contains("\"backend\":\"alpha\"")
    })
    .await;

    let (status, resp_headers, body_str) =
        send_proxy_req(http_addr, "api.example.com", "/v1/items").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        resp_headers.get("x-gw-resp").and_then(|v| v.to_str().ok()),
        Some("added")
    );
    let body_json: Value = serde_json::from_str(&body_str).unwrap();
    assert_eq!(body_json["backend"], "alpha");
    assert_eq!(body_json["path"], "/rewritten/items");
    let captured = alpha.captured.lock().await;
    assert!(
        captured
            .last()
            .unwrap()
            .headers
            .iter()
            .any(|(k, v)| k == "x-gw-req" && v == "injected")
    );
    drop(captured);

    // Verify GatewayClass, Gateway, and HTTPRoute status patches were sent.
    wait_until("status patches recorded", || async {
        kube.latest_status("gatewayclasses/aegis").is_some()
            && kube.latest_status("gateways/default/edge").is_some()
            && kube.latest_status("httproutes/default/pay-route").is_some()
    })
    .await;

    let gw_status = kube.latest_status("gateways/default/edge").unwrap();
    assert_eq!(
        gw_status["status"]["addresses"][0]["value"],
        "198.51.100.42"
    );
    assert_eq!(gw_status["status"]["listeners"][0]["attachedRoutes"], 2);
    assert!(
        gw_status["status"]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["type"] == "Programmed" && c["status"] == "True")
    );

    // 2. Cross-namespace backendRef must be BLOCKED without ReferenceGrant.
    let (pay_status, _, _) = send_proxy_req(http_addr, "pay.example.com", "/pay/order").await;
    assert_eq!(pay_status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(payments.hits.load(Ordering::Relaxed), 0);
    let pay_route_status = kube.latest_status("httproutes/default/pay-route").unwrap();
    assert!(
        pay_route_status["status"]["parents"][0]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["type"] == "ResolvedRefs"
                && c["status"] == "False"
                && c["reason"] == "RefNotPermitted")
    );

    // 3. Emit ReferenceGrant ADDED over live WATCH -> cross-ns route activates & status flips True!
    kube.emit_watch(
        "referencegrants",
        "ADDED",
        json!({
            "metadata": { "name": "allow-pay", "namespace": "payments", "resourceVersion": "20" },
            "spec": {
                "from": [{
                    "group": "gateway.networking.k8s.io",
                    "kind": "HTTPRoute",
                    "namespace": "default"
                }],
                "to": [{
                    "group": "",
                    "kind": "Service",
                    "name": "checkout"
                }]
            }
        }),
    );

    wait_until(
        "cross-ns route allowed after ReferenceGrant watch",
        || async {
            let (st, _, b) = send_proxy_req(http_addr, "pay.example.com", "/pay/order").await;
            st == StatusCode::OK && b.contains("\"backend\":\"payments-secret\"")
        },
    )
    .await;

    wait_until("pay-route ResolvedRefs becomes True", || async {
        kube.latest_status("httproutes/default/pay-route")
            .is_some_and(|v| {
                v["status"]["parents"][0]["conditions"]
                    .as_array()
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|c| c["type"] == "ResolvedRefs" && c["status"] == "True")
                    })
            })
    })
    .await;

    // 4. Live EndpointSlice MODIFIED watch shifts traffic from alpha -> beta with zero downtime.
    kube.emit_watch(
        "endpointslices",
        "MODIFIED",
        json!({
            "metadata": {
                "name": "api-es",
                "namespace": "default",
                "resourceVersion": "21",
                "labels": { "kubernetes.io/service-name": "api" }
            },
            "ports": [{ "name": "http", "port": beta_port }],
            "endpoints": [{
                "addresses": ["127.0.0.1"],
                "conditions": { "ready": true, "terminating": false }
            }]
        }),
    );

    wait_until("traffic shifts to beta via EndpointSlice watch", || async {
        let (st, _, b) = send_proxy_req(http_addr, "api.example.com", "/v1/shift").await;
        st == StatusCode::OK && b.contains("\"backend\":\"beta\"")
    })
    .await;

    // 5. Live HTTPRoute MODIFIED watch adds RequestMirror -> ShadowConfig works live!
    kube.emit_watch(
        "httproutes",
        "MODIFIED",
        json!({
            "metadata": {
                "name": "api-route",
                "namespace": "default",
                "generation": 2,
                "resourceVersion": "22",
                "creationTimestamp": "2026-01-01T00:00:00Z"
            },
            "spec": {
                "parentRefs": [{ "name": "edge" }],
                "hostnames": ["api.example.com"],
                "rules": [{
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/v1" } }],
                    "filters": [{
                        "type": "RequestMirror",
                        "requestMirror": {
                            "backendRef": { "name": "mirror", "port": 80 },
                            "percent": 100.0
                        }
                    }],
                    "backendRefs": [{ "name": "api", "port": 80 }]
                }]
            }
        }),
    );

    wait_until("mirrored traffic hits shadow backend", || async {
        let _ = send_proxy_req(http_addr, "api.example.com", "/v1/shadow-check").await;
        mirror.hits.load(Ordering::Relaxed) >= 1
    })
    .await;

    // 6. Verify Prometheus /metrics exposes gateway reconcile counters.
    let (metrics_status, _, metrics_body) =
        send_proxy_req(admin_addr, "127.0.0.1", "/metrics").await;
    assert_eq!(metrics_status, StatusCode::OK);
    assert!(
        metrics_body.contains("aegis_gateway_reconciles_total "),
        "{metrics_body}"
    );
    assert!(
        metrics_body.contains("aegis_gateway_reconcile_errors_total 0"),
        "{metrics_body}"
    );
    assert!(
        runtime
            .metrics
            .gateway_reconciles_total
            .load(Ordering::Relaxed)
            >= 3
    );

    runtime.trigger_shutdown();
    runtime.wait_stopped().await;
}

/// The cluster that the tests below begin with: a class, and `edge` as its only Gateway.
fn mock_cluster(listeners: Value) -> Arc<MockKubeState> {
    let kube = MockKubeState::new("token");
    kube.set_items(
        "gatewayclasses",
        vec![json!({
            "metadata": { "name": "aegis", "generation": 1 },
            "spec": { "controllerName": "aegis.io/gateway-controller" }
        })],
    );
    kube.set_items(
        "gateways",
        vec![json!({
            "metadata": { "name": "edge", "namespace": "default", "generation": 1 },
            "spec": { "gatewayClassName": "aegis", "listeners": listeners }
        })],
    );
    kube
}

fn http_only() -> Value {
    json!([{ "name": "http", "port": 80, "protocol": "HTTP" }])
}

impl MockKubeState {
    /// Adds a service, whose endpoints are only ready if there is a port for them.
    fn add_service(&self, name: &str, port: Option<u16>) {
        let mut store = self.resources.lock();
        store.entry("services".into()).or_default().push(json!({
            "metadata": { "name": name, "namespace": "default" },
            "spec": { "ports": [{ "name": "http", "port": 80 }] }
        }));
        store
            .entry("endpointslices".into())
            .or_default()
            .push(json!({
                "metadata": { "name": name, "namespace": "default",
                    "labels": { "kubernetes.io/service-name": name } },
                "ports": [{ "name": "http", "port": port.unwrap_or(9) }],
                "endpoints": [{ "addresses": ["127.0.0.1"],
                    "conditions": { "ready": port.is_some() } }]
            }));
    }

    fn put_route(&self, name: &str, spec: Value) {
        self.emit_watch("httproutes", "MODIFIED", route_object(name, spec));
    }

    fn condition(&self, resource: &str, name: &str, kind: &str) -> Option<Value> {
        let status = self.object(resource, "default", name)?["status"].clone();
        let conditions = match resource {
            "httproutes" => {
                let mut parents = status["parents"].as_array()?.iter();
                let own = |p: &&Value| p["controllerName"] == "aegis.io/gateway-controller";
                parents.find(own)?["conditions"].clone()
            }
            _ => status["conditions"].clone(),
        };
        let mut conditions = conditions.as_array()?.iter();
        conditions.find(|c| c["type"] == kind).cloned()
    }

    fn has_condition(&self, resource: &str, name: &str, kind: &str, status: &str) -> bool {
        self.condition(resource, name, kind)
            .is_some_and(|c| c["status"] == status)
    }
}

fn route_object(name: &str, mut spec: Value) -> Value {
    if spec["parentRefs"].is_null() {
        spec["parentRefs"] = json!([{ "name": "edge" }]);
    }
    json!({
        "metadata": { "name": name, "namespace": "default", "generation": 1,
            "creationTimestamp": "2026-01-01T00:00:00Z" },
        "spec": spec
    })
}

/// A route with one rule for a path prefix.
fn prefix_route(prefix: &str, mut rule: Value) -> Value {
    if rule["matches"].is_null() {
        rule["matches"] = json!([{}]);
    }
    rule["matches"][0]["path"] = json!({ "type": "PathPrefix", "value": prefix });
    json!({ "rules": [rule] })
}

fn to_service(name: &str) -> Value {
    json!({ "backendRefs": [{ "name": name, "port": 80 }] })
}

async fn proxy_config(kube: &Arc<MockKubeState>, resync_ms: u64, extra: &str) -> ProxyConfig {
    let api_addr = start_mock_apiserver(Arc::clone(kube)).await;
    let toml = format!(
        r#"
[listeners]
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"

[gateway]
api_server_url = "http://{api_addr}"
bearer_token = "token"
resync_interval_ms = {resync_ms}
{extra}"#
    );
    aegis_config::parse_config_str(&toml, false).unwrap()
}

async fn status_of(rt: &ProxyRuntime, path: &str) -> StatusCode {
    let addr = rt.bound_addrs.http.unwrap();
    send_proxy_req(addr, "any.example.com", path).await.0
}

async fn wait_for_ok(rt: &ProxyRuntime, path: &str) {
    wait_until(path, || async {
        status_of(rt, path).await == StatusCode::OK
    })
    .await;
}

async fn send_with_headers(
    rt: &ProxyRuntime,
    path: &str,
    headers: &[(&str, &str)],
) -> http::Response<hyper::body::Incoming> {
    let uri = format!("http://{}{path}", rt.bound_addrs.http.unwrap());
    let mut req = Request::builder().uri(uri);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let req = req.body(Full::new(Bytes::new())).unwrap();
    make_http_client().request(req).await.unwrap()
}

#[tokio::test]
async fn requests_of_unusable_rules_do_not_fall_through_to_other_routes() {
    let backend = MockBackend::new("fallback");
    let kube = mock_cluster(http_only());
    kube.add_service("fallback", Some(parse_port(&backend.start_http().await)));
    kube.add_service("idle", None);
    let with_filter = |filter: Value| {
        let mut rule = to_service("fallback");
        rule["filters"] = json!([filter]);
        rule
    };
    let mixed = json!({ "backendRefs": [
        { "name": "fallback", "port": 80, "weight": 1 },
        { "name": "missing", "port": 80, "weight": 1 },
    ] });
    let to_zero = json!({ "backendRefs": [{ "name": "fallback", "port": 80, "weight": 0 }] });
    kube.set_items(
        "httproutes",
        [
            ("fallback", prefix_route("/", to_service("fallback"))),
            ("missing", prefix_route("/missing", to_service("missing"))),
            ("idle", prefix_route("/idle", to_service("idle"))),
            ("zero", prefix_route("/zero", to_zero)),
            ("mixed", prefix_route("/mixed", mixed)),
            (
                "ext",
                prefix_route("/ext", with_filter(json!({ "type": "ExtensionRef" }))),
            ),
        ]
        .map(|(name, spec)| route_object(name, spec))
        .into(),
    );
    let rt = ProxyRuntime::start(proxy_config(&kube, 60_000, "").await, None)
        .await
        .unwrap();
    wait_for_ok(&rt, "/other").await;

    for (path, status) in [
        ("/missing", 500),
        ("/idle", 503),
        ("/zero", 500),
        ("/ext", 500),
    ] {
        assert_eq!(status_of(&rt, path).await, status, "{path}");
    }
    let mut failed = 0;
    for _ in 0..200 {
        match status_of(&rt, "/mixed").await {
            StatusCode::OK => {}
            status => {
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                failed += 1;
            }
        }
    }
    assert!((50..=150).contains(&failed), "{failed} of 200 failed");
    wait_until("the status tells", || async {
        kube.has_condition("httproutes", "ext", "Accepted", "False")
            && kube.has_condition("httproutes", "missing", "ResolvedRefs", "False")
    })
    .await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn query_and_header_conditions_and_redirects_are_followed() {
    let backend = MockBackend::new("b");
    let kube = mock_cluster(http_only());
    kube.add_service("b", Some(parse_port(&backend.start_http().await)));
    let mut query = to_service("b");
    query["matches"] = json!([{ "queryParams": [{ "name": "beta", "value": "yes" }] }]);
    let mut header = to_service("b");
    header["matches"] = json!([{ "headers": [
        { "name": "x-ver", "type": "RegularExpression", "value": "v[0-9]" },
    ] }]);
    let redirect = |redirect: Value| json!({ "filters": [{ "type": "RequestRedirect", "requestRedirect": redirect }] });
    let new_path = json!({
        "statusCode": 301, "hostname": "new.example.com", "port": 8443, "scheme": "https",
        "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/new" },
    });
    kube.set_items(
        "httproutes",
        [
            ("ready", prefix_route("/ready", to_service("b"))),
            ("query", prefix_route("/query", query)),
            ("header", prefix_route("/header", header)),
            (
                "to-https",
                prefix_route("/secure", redirect(json!({ "scheme": "https" }))),
            ),
            ("moved", prefix_route("/old", redirect(new_path))),
        ]
        .map(|(name, spec)| route_object(name, spec))
        .into(),
    );
    let rt = ProxyRuntime::start(proxy_config(&kube, 60_000, "").await, None)
        .await
        .unwrap();
    wait_for_ok(&rt, "/ready").await;

    for (path, headers, status) in [
        ("/query?a=1&beta=yes", &[][..], 200),
        ("/query?beta=no", &[], 404),
        ("/query", &[], 404),
        ("/header", &[("x-ver", "v2")], 200),
        ("/header", &[("x-ver", "v22")], 404),
        ("/header", &[], 404),
    ] {
        let resp = send_with_headers(&rt, path, headers).await;
        assert_eq!(resp.status(), status, "{path} {headers:?}");
    }

    let hits = backend.hits.load(Ordering::Relaxed);
    for (path, status, location) in [
        (
            "/secure/x?q=1",
            302,
            "https://shop.example.com/secure/x?q=1",
        ),
        ("/old/x?q=1", 301, "https://new.example.com:8443/new/x?q=1"),
    ] {
        let resp = send_with_headers(&rt, path, &[("host", "shop.example.com:8080")]).await;
        assert_eq!(resp.status(), status);
        assert_eq!(resp.headers()["location"], location);
    }
    assert_eq!(backend.hits.load(Ordering::Relaxed), hits);
    rt.trigger_shutdown();
}

#[tokio::test]
async fn header_filters_change_what_clients_and_upstreams_have_sent() {
    let backend = MockBackend::new("b");
    let kube = mock_cluster(http_only());
    kube.add_service("b", Some(parse_port(&backend.start_http().await)));
    let mut rule = to_service("b");
    rule["filters"] = json!([
        { "type": "RequestHeaderModifier", "requestHeaderModifier": {
            "set": [{ "name": "X-Set", "value": "proxy" }],
            "add": [{ "name": "X-Add", "value": "proxy" }],
            "remove": ["X-Secret"],
        } },
        { "type": "ResponseHeaderModifier", "responseHeaderModifier": {
            "add": [{ "name": "Vary", "value": "accept" }],
            "remove": ["Content-Type"],
        } },
    ]);
    let mut appending = to_service("b");
    appending["filters"] = json!([{ "type": "ResponseHeaderModifier", "responseHeaderModifier": {
        "add": [{ "name": "Content-Type", "value": "x/added" }],
    } }]);
    kube.set_items(
        "httproutes",
        vec![
            route_object("edit", prefix_route("/edit", rule)),
            route_object("append", prefix_route("/append", appending)),
        ],
    );
    let rt = ProxyRuntime::start(proxy_config(&kube, 60_000, "").await, None)
        .await
        .unwrap();
    wait_for_ok(&rt, "/edit").await;

    let sent = [
        ("x-set", "client"),
        ("x-add", "client"),
        ("x-secret", "client"),
        ("x-forwarded-for", "6.6.6.6"),
    ];
    let resp = send_with_headers(&rt, "/edit", &sent).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!resp.headers().contains_key("content-type"));
    assert_eq!(resp.headers()["vary"], "accept");
    let captured = backend.captured.lock().await.last().unwrap().clone();
    let received = |name: &str| -> Vec<String> {
        let headers = captured.headers.iter().filter(|(k, _)| k == name);
        headers.map(|(_, v)| v.clone()).collect()
    };
    assert_eq!(received("x-set"), ["proxy"]);
    assert_eq!(received("x-add"), ["client", "proxy"]);
    assert!(received("x-secret").is_empty());
    assert_eq!(received("x-forwarded-for"), ["127.0.0.1"]);

    let resp = send_with_headers(&rt, "/append", &[]).await;
    let types: Vec<_> = resp.headers().get_all("content-type").iter().collect();
    assert_eq!(types, ["application/json", "x/added"]);
    rt.trigger_shutdown();
}

#[tokio::test]
async fn config_reloads_and_gateway_changes_leave_each_other_alone() {
    let backend = MockBackend::new("b");
    let url = backend.start_http().await;
    let kube = mock_cluster(http_only());
    kube.add_service("b", Some(parse_port(&url)));
    kube.set_items(
        "httproutes",
        vec![route_object("gw", prefix_route("/gw1", to_service("b")))],
    );
    let with_static = |config: &ProxyConfig, path: &str| {
        let mut config = config.clone();
        let part = format!(
            r#"{{ "listeners": {{ "http_addr": "127.0.0.1:0" }},
                "clusters": [{{ "name": "c", "endpoints": [{{ "url": "{url}" }}] }}],
                "routes": [{{ "name": "file", "backends": [{{ "cluster": "c" }}],
                    "path_match": {{ "type": "prefix", "value": "{path}" }} }}] }}"#
        );
        let part = aegis_config::parse_config_str(&part, true).unwrap();
        config.clusters = part.clusters;
        config.routes = part.routes;
        config
    };
    let base = proxy_config(&kube, 500, "").await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("aegis.json");
    let write = |config: &ProxyConfig| {
        let new = dir.path().join("new.json");
        std::fs::write(&new, serde_json::to_vec(config).unwrap()).unwrap();
        std::fs::rename(&new, &path).unwrap();
    };
    let first = with_static(&base, "/file1");
    write(&first);
    let rt = ProxyRuntime::start(first, Some(path.clone()))
        .await
        .unwrap();
    wait_for_ok(&rt, "/gw1").await;
    assert_eq!(status_of(&rt, "/file1").await, StatusCode::OK);

    // The file changes.
    write(&with_static(&base, "/file2"));
    rt.reload_from_disk().await.unwrap();
    assert_eq!(status_of(&rt, "/gw1").await, StatusCode::OK);
    assert_eq!(status_of(&rt, "/file2").await, StatusCode::OK);
    assert_eq!(status_of(&rt, "/file1").await, StatusCode::NOT_FOUND);

    // Then the cluster does.
    kube.put_route("gw", prefix_route("/gw2", to_service("b")));
    wait_for_ok(&rt, "/gw2").await;
    assert_eq!(status_of(&rt, "/gw1").await, StatusCode::NOT_FOUND);
    assert_eq!(status_of(&rt, "/file2").await, StatusCode::OK);

    // A broken file changes nothing, not even for what the cluster does next.
    std::fs::write(&path, "{").unwrap();
    rt.reload_from_disk().await.unwrap_err();
    kube.put_route("gw", prefix_route("/gw3", to_service("b")));
    wait_for_ok(&rt, "/gw3").await;
    assert_eq!(status_of(&rt, "/file2").await, StatusCode::OK);

    // At the same time.
    let last = with_static(&base, "/file4");
    write(&last);
    kube.put_route("gw", prefix_route("/gw4", to_service("b")));
    for _ in 0..20 {
        rt.reload_config(last.clone()).await.unwrap();
    }
    wait_for_ok(&rt, "/gw4").await;
    assert_eq!(status_of(&rt, "/file4").await, StatusCode::OK);
    rt.trigger_shutdown();
}

fn tls_secret(cert: &std::path::Path, key: &std::path::Path) -> Value {
    json!({
        "metadata": { "name": "cert", "namespace": "default" },
        "type": "kubernetes.io/tls",
        "stringData": {
            "tls.crt": std::fs::read_to_string(cert).unwrap(),
            "tls.key": std::fs::read_to_string(key).unwrap(),
        }
    })
}

#[tokio::test]
async fn https_listeners_use_their_certificates_and_keep_their_routes_to_themselves() {
    let certs = TestCerts::generate();
    let backend = MockBackend::new("b");
    let tls = |secret: &str| json!({ "certificateRefs": [{ "name": secret }] });
    let kube = mock_cluster(json!([
        { "name": "http", "port": 80, "protocol": "HTTP" },
        { "name": "https", "port": 443, "protocol": "HTTPS", "hostname": "localhost",
            "tls": tls("cert") },
        { "name": "broken", "port": 443, "protocol": "HTTPS", "hostname": "127.0.0.1",
            "tls": tls("missing") },
    ]));
    kube.add_service("b", Some(parse_port(&backend.start_http().await)));
    kube.set_items(
        "secrets",
        vec![tls_secret(
            &certs.rotated_server_cert,
            &certs.rotated_server_key,
        )],
    );
    let on = |section: &str, mut spec: Value| {
        spec["parentRefs"] = json!([{ "name": "edge", "sectionName": section }]);
        spec
    };
    let to_https = json!({ "filters": [
        { "type": "RequestRedirect", "requestRedirect": { "scheme": "https" } },
    ] });
    kube.set_items(
        "httproutes",
        vec![
            route_object("plain", on("http", prefix_route("/plain", to_service("b")))),
            route_object("redirect", on("http", prefix_route("/app", to_https))),
            route_object("app", on("https", prefix_route("/app", to_service("b")))),
            route_object(
                "secret",
                on("https", prefix_route("/secret", to_service("b"))),
            ),
            route_object(
                "broken",
                on("broken", prefix_route("/broken", to_service("b"))),
            ),
        ],
    );
    let mut config = proxy_config(&kube, 500, "").await;
    config.listeners.https_addr = Some("127.0.0.1:0".to_string());
    config.tls = Some(
        serde_json::from_value(
            json!({ "cert_path": certs.server_cert, "key_path": certs.server_key }),
        )
        .unwrap(),
    );
    let rt = ProxyRuntime::start(config, None).await.unwrap();
    let https_addr = rt.bound_addrs.https.unwrap();
    wait_for_ok(&rt, "/plain").await;

    let client = make_https_h2_client(&certs.ca_cert, None);
    let status_over_tls = async |path: &str| {
        let port = https_addr.port();
        let uri: Uri = format!("https://localhost:{port}{path}").parse().unwrap();
        client.get(uri).await.unwrap().status()
    };
    assert_eq!(
        fetch_peer_server_cn(https_addr, &certs.ca_cert).await,
        "rotated-server"
    );
    assert_eq!(status_over_tls("/secret").await, StatusCode::OK);
    assert_eq!(status_over_tls("/plain").await, StatusCode::NOT_FOUND);
    // A redirect to HTTPS does not redirect again.
    assert_eq!(status_over_tls("/app").await, StatusCode::OK);

    let http_addr = rt.bound_addrs.http.unwrap();
    let over_http = async |path: &str| send_proxy_req(http_addr, "localhost", path).await.0;
    assert_eq!(over_http("/secret").await, StatusCode::NOT_FOUND);
    assert_eq!(over_http("/broken").await, StatusCode::NOT_FOUND);
    assert_eq!(over_http("/app").await, StatusCode::FOUND);

    wait_until("the listeners have a status", || async {
        kube.latest_status("gateways/default/edge").is_some()
    })
    .await;
    let status = kube.latest_status("gateways/default/edge").unwrap();
    let programmed = |listener: usize| {
        let conditions = &status["status"]["listeners"][listener]["conditions"];
        let mut conditions = conditions.as_array().unwrap().iter();
        conditions.find(|c| c["type"] == "Programmed").unwrap()["status"].clone()
    };
    assert_eq!([0, 1, 2].map(programmed), ["True", "True", "False"]);

    let admin = rt.bound_addrs.admin.unwrap();
    let (_, _, shown) = send_proxy_req(admin, "127.0.0.1", "/admin/config").await;
    assert!(shown.contains("gw/default/secret") && !shown.contains("PRIVATE KEY"));

    // A renewed Secret and a reload of the config, which has a certificate of its own.
    kube.set_items(
        "secrets",
        vec![tls_secret(&certs.server_cert, &certs.server_key)],
    );
    wait_until("the renewed certificate is used", || async {
        fetch_peer_server_cn(https_addr, &certs.ca_cert).await == "localhost"
    })
    .await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn route_status_keeps_the_entries_of_other_controllers() {
    let backend = MockBackend::new("b");
    let kube = mock_cluster(http_only());
    kube.add_service("b", Some(parse_port(&backend.start_http().await)));
    let other = |status: &str| {
        json!({ "controllerName": "example.com/other", "parentRef": { "name": "theirs" },
            "conditions": [{ "type": "Accepted", "status": status, "reason": "Accepted",
                "message": "", "lastTransitionTime": "2026-01-01T00:00:00Z", "extra": 1 }] })
    };
    let mut route = route_object("r", prefix_route("/r", to_service("b")));
    route["status"] = json!({ "parents": [other("False")] });
    kube.set_items("httproutes", vec![route]);
    // The other controller writes between this one's read and write.
    let changed = other("True");
    kube.interference.lock().insert(
        "httproutes/default/r".to_string(),
        Box::new(move |status| status["parents"][0] = changed),
    );
    let rt = ProxyRuntime::start(proxy_config(&kube, 500, "").await, None)
        .await
        .unwrap();
    wait_until("the route is accepted", || async {
        kube.has_condition("httproutes", "r", "Accepted", "True")
    })
    .await;
    let parents =
        || kube.object("httproutes", "default", "r").unwrap()["status"]["parents"].clone();
    assert_eq!(parents()[0], other("True"));
    assert_eq!(parents().as_array().unwrap().len(), 2);

    // The time is that of the last change, not of the last update or of the route.
    let accepted = kube.condition("httproutes", "r", "Accepted").unwrap();
    let since = accepted["lastTransitionTime"].as_str().unwrap().to_string();
    assert!(since.as_str() > "2026-01-01T00:00:00Z", "{since}");
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let mut updated = kube.object("httproutes", "default", "r").unwrap();
    updated["metadata"]["generation"] = 2.into();
    updated["spec"]["rules"][0]["backendRefs"][0]["name"] = "missing".into();
    kube.emit_watch("httproutes", "MODIFIED", updated.clone());
    wait_until("the reference is reported", || async {
        kube.has_condition("httproutes", "r", "ResolvedRefs", "False")
    })
    .await;
    let accepted = kube.condition("httproutes", "r", "Accepted").unwrap();
    assert_eq!(accepted["observedGeneration"], 2);
    assert_eq!(accepted["lastTransitionTime"], since.as_str());
    let resolved = kube.condition("httproutes", "r", "ResolvedRefs").unwrap();
    assert!(resolved["lastTransitionTime"].as_str().unwrap() > since.as_str());

    // Once everything is published, there is nothing more to write.
    let patches = || kube.status_patches.lock()["httproutes/default/r"].len();
    let before = patches();
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(patches(), before);

    // A route that leaves takes its entry along, and only that.
    updated["spec"]["parentRefs"] = json!([{ "name": "theirs" }]);
    updated["status"] = json!({ "parents": parents() });
    kube.emit_watch("httproutes", "MODIFIED", updated);
    wait_until("the entry is gone", || async {
        parents() == json!([other("True")])
    })
    .await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn a_config_that_is_not_applied_is_reported_and_tried_again() {
    let backend = MockBackend::new("b");
    let kube = mock_cluster(http_only());
    kube.add_service("b", Some(parse_port(&backend.start_http().await)));
    kube.set_items(
        "httproutes",
        vec![route_object("r", prefix_route("/one", to_service("b")))],
    );
    let dir = tempfile::tempdir().unwrap();
    let filter = dir.path().join("filter.wat");
    let component = include_str!("../../aegis-wasm/tests/noop.wat");
    std::fs::write(&filter, component).unwrap();
    let mut config = proxy_config(&kube, 60_000, "").await;
    config.wasm_filters =
        serde_json::from_value(json!([{ "name": "noop", "path": filter }])).unwrap();
    let rt = ProxyRuntime::start(config, None).await.unwrap();
    wait_for_ok(&rt, "/one").await;
    wait_until("the status is good", || async {
        kube.has_condition("gateways", "edge", "Programmed", "True")
            && kube.has_condition("httproutes", "r", "Accepted", "True")
    })
    .await;

    // No config can be applied while a file is broken that it refers to.
    std::fs::write(&filter, "broken").unwrap();
    kube.put_route("r", prefix_route("/two", to_service("b")));
    wait_until("the status is bad", || async {
        kube.has_condition("gateways", "edge", "Programmed", "False")
            && kube.has_condition("httproutes", "r", "Accepted", "False")
    })
    .await;
    assert_eq!(status_of(&rt, "/one").await, StatusCode::OK);

    std::fs::write(&filter, component).unwrap();
    wait_for_ok(&rt, "/two").await;
    wait_until("the status is good again", || async {
        kube.has_condition("gateways", "edge", "Programmed", "True")
            && kube.has_condition("httproutes", "r", "Accepted", "True")
    })
    .await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn a_slow_resync_does_not_undo_newer_events() {
    let backend = MockBackend::new("b");
    let kube = mock_cluster(http_only());
    kube.add_service("b", Some(parse_port(&backend.start_http().await)));
    kube.set_items(
        "httproutes",
        vec![route_object("r", prefix_route("/old", to_service("b")))],
    );
    let rt = ProxyRuntime::start(proxy_config(&kube, 1_500, "").await, None)
        .await
        .unwrap();
    wait_for_ok(&rt, "/old").await;

    let lists = || kube.lists.lock().get("httproutes").copied().unwrap_or(0);
    let delays = HashMap::from([("httproutes".to_string(), Duration::from_millis(700))]);
    *kube.list_delays.lock() = delays;
    let before = lists();
    wait_until("a list is under way", || async { lists() > before }).await;
    kube.put_route("r", prefix_route("/new", to_service("b")));
    wait_for_ok(&rt, "/new").await;
    // It was not left to the next list to bring it back.
    assert_eq!(lists(), before + 1);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        assert_eq!(status_of(&rt, "/new").await, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // What a list no longer has is gone, even if no event has said so.
    kube.set_items("httproutes", vec![]);
    wait_until("the route is gone", || async {
        status_of(&rt, "/new").await == StatusCode::NOT_FOUND
    })
    .await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn watches_that_end_at_once_are_not_repeated_without_a_pause() {
    let kube = mock_cluster(http_only());
    kube.close_watches.store(true, Ordering::Relaxed);
    let rt = ProxyRuntime::start(proxy_config(&kube, 60_000, "").await, None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let watches = kube.watches.lock().clone();
    // 250 ms, then twice as long each time.
    assert!(
        !watches.is_empty() && watches.values().all(|n| *n <= 4),
        "{watches:?}"
    );
    rt.trigger_shutdown();
}

#[tokio::test]
async fn timeouts_and_retries_count_as_the_gateway_api_says() {
    let backend = MockBackend::new("b");
    let kube = mock_cluster(http_only());
    kube.add_service("b", Some(parse_port(&backend.start_http().await)));
    let rule = |timeouts: Value, retry: Value| {
        let mut rule = to_service("b");
        rule["timeouts"] = timeouts;
        rule["retry"] = retry;
        rule
    };
    let long_attempts = json!({ "request": "300ms", "backendRequest": "10s" });
    kube.set_items(
        "httproutes",
        [
            ("ready", prefix_route("/ready", to_service("b"))),
            (
                "slow",
                prefix_route("/slow", rule(long_attempts, Value::Null)),
            ),
            (
                "retry",
                prefix_route(
                    "/retry",
                    rule(Value::Null, json!({ "attempts": 2, "codes": [500] })),
                ),
            ),
            (
                "both",
                prefix_route(
                    "/both",
                    rule(
                        json!({ "request": "500ms", "backendRequest": "400ms" }),
                        json!({ "attempts": 50, "codes": [500], "backoff": "10ms" }),
                    ),
                ),
            ),
        ]
        .map(|(name, spec)| route_object(name, spec))
        .into(),
    );
    let rt = ProxyRuntime::start(proxy_config(&kube, 60_000, "").await, None)
        .await
        .unwrap();
    wait_for_ok(&rt, "/ready").await;

    backend.fail_500.store(true, Ordering::Relaxed);
    let hits = backend.hits.load(Ordering::Relaxed);
    assert_eq!(status_of(&rt, "/retry").await, 500);
    assert_eq!(backend.hits.load(Ordering::Relaxed) - hits, 3);

    backend.delay_ms.store(100, Ordering::Relaxed);
    let start = Instant::now();
    assert!(status_of(&rt, "/both").await.is_server_error());
    let took = start.elapsed();
    assert!(took < Duration::from_millis(1_500), "{took:?}");
    let hits = backend.hits.load(Ordering::Relaxed) - hits - 3;
    assert!((2..=5).contains(&hits), "{hits}");

    backend.delay_ms.store(2_000, Ordering::Relaxed);
    let start = Instant::now();
    assert_eq!(status_of(&rt, "/slow").await, 504);
    assert!(start.elapsed() < Duration::from_millis(1_500));
    rt.trigger_shutdown();
}

#[tokio::test]
async fn one_broken_route_does_not_stop_the_others() {
    let backend = MockBackend::new("b");
    let kube = mock_cluster(http_only());
    kube.add_service("b", Some(parse_port(&backend.start_http().await)));
    let mut bad_method = to_service("b");
    bad_method["matches"] = json!([{ "method": "NOT OK" }]);
    kube.set_items(
        "httproutes",
        vec![
            route_object("bad", prefix_route("/bad", bad_method)),
            // Does not even have the right types.
            route_object("odd", json!({ "rules": "none" })),
            route_object("good", prefix_route("/good/", to_service("b"))),
        ],
    );
    let rt = ProxyRuntime::start(proxy_config(&kube, 60_000, "").await, None)
        .await
        .unwrap();
    wait_for_ok(&rt, "/good/x").await;
    // The slash at the end of the prefix does not count.
    assert_eq!(status_of(&rt, "/good").await, StatusCode::OK);
    assert_eq!(status_of(&rt, "/goodness").await, StatusCode::NOT_FOUND);
    assert_eq!(status_of(&rt, "/bad").await, StatusCode::NOT_FOUND);

    // The same for one that is broken later.
    kube.put_route("odd", json!({ "rules": 5 }));
    kube.put_route("good", prefix_route("/better", to_service("b")));
    wait_for_ok(&rt, "/better").await;
    rt.trigger_shutdown();
}
