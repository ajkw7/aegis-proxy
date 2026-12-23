use crate::runtime::ProxyRuntime;
use aegis_config::parse_config_str;
use aegis_traffic::{ConcurrencySnapshot, EndpointSnapshot, RateLimitSyncPayload, ShadowSnapshot};
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[derive(Serialize)]
struct ClusterStats {
    lb_policy: String,
    endpoints: Vec<EndpointSnapshot>,
    concurrency: Option<ConcurrencySnapshot>,
}

#[derive(Serialize)]
struct StatsResponse {
    node_id: String,
    generation: u64,
    clusters: HashMap<String, ClusterStats>,
    route_concurrency: HashMap<String, ConcurrencySnapshot>,
    shadows: HashMap<String, ShadowSnapshot>,
    config_reload_total: u64,
    config_reload_errors_total: u64,
    active_connections: i64,
}

pub fn serve_admin(listener: TcpListener, runtime: Arc<ProxyRuntime>, cancel: CancellationToken) {
    let admin = Router::new()
        .route("/metrics", get(metrics))
        .route("/admin/config", get(get_config))
        .route("/admin/stats", get(get_stats))
        .route("/admin/reload", post(reload))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&runtime),
            require_admin_token,
        ));
    let peer = Router::new()
        .route("/internal/ratelimit/sync", post(ratelimit_sync))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&runtime),
            require_peer_token,
        ));
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .merge(admin)
        .merge(peer)
        .with_state(runtime);

    tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            cancel.cancelled().await;
        });
        let _ = server.await;
    });
}

async fn require_admin_token(
    State(rt): State<Arc<ProxyRuntime>>,
    req: Request,
    next: Next,
) -> Response {
    let state = rt.state.load_full();
    let expected = state.config.listeners.admin_token.as_deref();
    if !is_authorized(expected, rt.admin_on_loopback(), req.headers()) {
        return unauthorized();
    }
    next.run(req).await
}

async fn require_peer_token(
    State(rt): State<Arc<ProxyRuntime>>,
    req: Request,
    next: Next,
) -> Response {
    let state = rt.state.load_full();
    let expected = state.config.peer_sync_token();
    if !is_authorized(expected, rt.admin_on_loopback(), req.headers()) {
        return unauthorized();
    }
    next.run(req).await
}

/// Without a configured token only a loopback listener may be used, and not by web
/// pages: a browser on this machine reaches it too, and adds `Origin` to every
/// cross-site request that could change something. `Host` must name this machine too,
/// because a page whose own DNS name points here (DNS rebinding) sends no `Origin`.
fn is_authorized(expected: Option<&str>, on_loopback: bool, headers: &HeaderMap) -> bool {
    let Some(expected) = expected else {
        return on_loopback && !headers.contains_key(header::ORIGIN) && host_is_loopback(headers);
    };
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|provided| constant_time_eq(provided, expected.as_bytes()))
}

/// Whether every `Host` header is `localhost` or a loopback address, with any port. Browsers
/// always send one, so a request without it is not from a web page.
fn host_is_loopback(headers: &HeaderMap) -> bool {
    headers.get_all(header::HOST).iter().all(|value| {
        let Some(authority) = value
            .to_str()
            .ok()
            .and_then(|v| v.parse::<Authority>().ok())
        else {
            return false;
        };
        let host = authority.host();
        let ip = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        host.eq_ignore_ascii_case("localhost")
            || ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    })
}

/// Compares digests so that timing reveals neither the content nor the length of the token.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let (a, b) = (Sha256::digest(a), Sha256::digest(b));
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(serde_json::json!({ "error": "unauthorized" })),
    )
        .into_response()
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

async fn readyz(State(rt): State<Arc<ProxyRuntime>>) -> impl IntoResponse {
    let state = rt.state.load_full();
    let (code, status) = if rt.shutdown.is_cancelled() {
        (StatusCode::SERVICE_UNAVAILABLE, "draining")
    } else {
        (StatusCode::OK, "ready")
    };
    (
        code,
        Json(serde_json::json!({
            "status": status,
            "generation": state.generation,
        })),
    )
}

async fn metrics(State(rt): State<Arc<ProxyRuntime>>) -> Response {
    let body = rt.metrics.render_prometheus();
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn get_config(State(rt): State<Arc<ProxyRuntime>>) -> impl IntoResponse {
    let state = rt.state.load_full();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "generation": state.generation,
            "config": state.config.redacted(),
        })),
    )
}

async fn get_stats(State(rt): State<Arc<ProxyRuntime>>) -> impl IntoResponse {
    let state = rt.state.load_full();
    let mut clusters = HashMap::new();
    for (name, c) in &state.clusters {
        let endpoints = c.lb.endpoints().iter().map(|e| e.snapshot()).collect();
        clusters.insert(
            name.clone(),
            ClusterStats {
                lb_policy: format!("{:?}", c.lb.policy()),
                endpoints,
                concurrency: c.concurrency_limiter.as_ref().map(|l| l.snapshot()),
            },
        );
    }

    let mut route_concurrency = HashMap::new();
    let mut shadows = HashMap::new();
    for r in &state.router.routes {
        if let Some(lim) = &r.concurrency_limiter {
            route_concurrency.insert(r.config.name.clone(), lim.snapshot());
        }
        if let Some(sh) = &r.shadow_dispatcher {
            shadows.insert(r.config.name.clone(), sh.snapshot());
        }
    }

    let resp = StatsResponse {
        node_id: state.config.node_id.clone(),
        generation: state.generation,
        clusters,
        route_concurrency,
        shadows,
        config_reload_total: rt
            .metrics
            .config_reload_total
            .load(std::sync::atomic::Ordering::Relaxed),
        config_reload_errors_total: rt
            .metrics
            .config_reload_errors_total
            .load(std::sync::atomic::Ordering::Relaxed),
        active_connections: rt
            .metrics
            .active_connections
            .load(std::sync::atomic::Ordering::Relaxed),
    };
    (StatusCode::OK, Json(resp))
}

async fn reload(
    State(rt): State<Arc<ProxyRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let res = if body.is_empty() {
        rt.reload_from_disk().await
    } else {
        let is_json = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("json"));
        match std::str::from_utf8(&body) {
            Ok(s) => match parse_config_str(s, is_json) {
                Ok(cfg) => rt.reload_config(cfg).await,
                Err(e) => Err(e.into()),
            },
            Err(e) => Err(crate::error::ProxyError::Runtime(format!(
                "invalid UTF-8 body: {e}"
            ))),
        }
    };

    match res {
        Ok(generation) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "reloaded": true,
                "generation": generation,
            })),
        ),
        Err(err) => {
            rt.metrics
                .config_reload_errors_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "reloaded": false,
                    "error": err.to_string(),
                })),
            )
        }
    }
}

async fn ratelimit_sync(
    State(rt): State<Arc<ProxyRuntime>>,
    Json(payload): Json<RateLimitSyncPayload>,
) -> impl IntoResponse {
    let state = rt.state.load_full();
    if let Some(peer_limiter) = state.rate_limiter.as_peer_sync() {
        peer_limiter.merge_payload(&payload);
    }

    (StatusCode::OK, Json(serde_json::json!({ "merged": true })))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn missing_token_is_only_allowed_on_loopback() {
        let mut headers = HeaderMap::new();
        assert!(is_authorized(None, true, &headers));
        assert!(!is_authorized(None, false, &headers));
        assert!(!is_authorized(Some("tok"), true, &headers));

        for origin in ["https://evil.example", "http://127.0.0.1:9090", "null"] {
            let mut from_page = HeaderMap::new();
            from_page.insert(header::ORIGIN, origin.parse().unwrap());
            assert!(!is_authorized(None, true, &from_page));
            from_page.insert(header::AUTHORIZATION, "Bearer tok".parse().unwrap());
            assert!(is_authorized(Some("tok"), true, &from_page));
        }

        for (host, allowed) in [
            ("127.0.0.1:9090", true),
            ("localhost:9090", true),
            ("LOCALHOST", true),
            ("[::1]:9090", true),
            ("evil.example:9090", false),
            ("localhost.evil.example", false),
            ("127.0.0.1.evil.example", false),
            ("192.168.1.5:9090", false),
            ("", false),
        ] {
            let mut named = HeaderMap::new();
            named.insert(header::HOST, host.parse().unwrap());
            assert_eq!(is_authorized(None, true, &named), allowed, "{host}");
            named.insert(header::AUTHORIZATION, "Bearer tok".parse().unwrap());
            assert!(is_authorized(Some("tok"), true, &named), "{host}");
        }

        headers.insert(header::AUTHORIZATION, "Bearer tok".parse().unwrap());
        assert!(is_authorized(Some("tok"), false, &headers));
        assert!(!is_authorized(Some("token"), false, &headers));
        assert!(!is_authorized(None, false, &headers));
        headers.insert(header::AUTHORIZATION, "tok".parse().unwrap());
        assert!(!is_authorized(Some("tok"), false, &headers));
    }
}
