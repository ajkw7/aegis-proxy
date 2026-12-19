use crate::runtime::ProxyRuntime;
use aegis_config::parse_config_str;
use aegis_traffic::{ConcurrencySnapshot, EndpointSnapshot, RateLimitSyncPayload, ShadowSnapshot};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use std::collections::HashMap;
use std::net::SocketAddr;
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

pub async fn bind_and_serve_admin(
    addr: &str,
    runtime: Arc<ProxyRuntime>,
    cancel: CancellationToken,
) -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/admin/config", get(get_config))
        .route("/admin/stats", get(get_stats))
        .route("/admin/reload", post(reload))
        .route("/internal/ratelimit/sync", post(ratelimit_sync))
        .with_state(runtime);

    tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            cancel.cancelled().await;
        });
        let _ = server.await;
    });

    Ok(local_addr)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

async fn readyz(State(rt): State<Arc<ProxyRuntime>>) -> impl IntoResponse {
    let state = rt.state.load_full();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ready",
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
            "config": state.config,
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
    headers: HeaderMap,
    Json(payload): Json<RateLimitSyncPayload>,
) -> impl IntoResponse {
    let state = rt.state.load_full();
    if let Some(rl_cfg) = &state.config.rate_limit
        && let aegis_config::RateLimitBackendConfig::PeerSync {
            auth_token: Some(expected),
            ..
        } = &rl_cfg.backend
    {
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        if provided != Some(expected.as_str()) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "unauthorized" })),
            );
        }
    }

    if let Some(peer_limiter) = state.rate_limiter.as_peer_sync() {
        peer_limiter.merge_payload(&payload);
    }

    (StatusCode::OK, Json(serde_json::json!({ "merged": true })))
}
