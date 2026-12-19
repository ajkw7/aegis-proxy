use crate::router::{CompiledRoute, Router};
use crate::tls::ClientCertIdentity;
use crate::upstream::ClusterRuntime;
use aegis_config::{ProxyConfig, RateLimitKeyBy};
use aegis_traffic::{MetricsRegistry, RateLimiter, SelectError};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HOST, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

const HOP_BY_HOP_HEADERS: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpProtocol {
    Http1,
    Http2,
    Http3,
}

impl HttpProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http/1.1",
            Self::Http2 => "h2",
            Self::Http3 => "h3",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RequestContext {
    pub protocol: HttpProtocol,
    pub client_addr: SocketAddr,
    pub client_cert: Option<ClientCertIdentity>,
}

pub struct RuntimeState {
    pub generation: u64,
    pub config: ProxyConfig,
    pub router: Router,
    pub clusters: HashMap<String, Arc<ClusterRuntime>>,
    pub rate_limiter: Arc<dyn RateLimiter>,
    pub forward_client_cert_headers: bool,
    pub alt_svc_port: Option<u16>,
    pub health_cancel: CancellationToken,
}

pub struct ProxyEngine {
    pub state: Arc<ArcSwap<RuntimeState>>,
    pub metrics: Arc<MetricsRegistry>,
}

impl ProxyEngine {
    pub fn new(state: Arc<ArcSwap<RuntimeState>>, metrics: Arc<MetricsRegistry>) -> Self {
        Self { state, metrics }
    }

    pub async fn handle_request(&self, req: Request<Bytes>, ctx: RequestContext) -> Response<Bytes> {
        let start = Instant::now();
        let state = self.state.load_full();
        let resp = self.dispatch(&state, req, &ctx).await;
        let status = resp.status().as_u16();
        self.metrics.record_request(status, start.elapsed());
        resp
    }

    async fn dispatch(
        &self,
        state: &Arc<RuntimeState>,
        req: Request<Bytes>,
        ctx: &RequestContext,
    ) -> Response<Bytes> {
        let (parts, body) = req.into_parts();
        let method = parts.method;
        let orig_uri = parts.uri;
        let mut headers = parts.headers;

        // HTTP/2 and HTTP/3 carry host in `:authority` (uri.authority()) rather than Host header.
        let host = headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
            .or_else(|| orig_uri.authority().map(|a| a.as_str().to_owned()))
            .unwrap_or_default();

        let path = orig_uri.path();
        let path_and_query = orig_uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");

        let Some(route) = state.router.match_request(&host, path, &method, &headers).cloned() else {
            return plain_error(StatusCode::NOT_FOUND, "no matching route", &[], state.alt_svc_port, ctx.protocol);
        };

        // Always strip spoofable client cert headers before injecting verified ones.
        headers.remove("x-client-cert-subject");
        headers.remove("x-client-cert-cn");
        headers.remove("x-client-cert-fingerprint");

        if state.forward_client_cert_headers
            && let Some(id) = &ctx.client_cert
        {
            if let Ok(v) = HeaderValue::from_str(&id.subject) {
                headers.insert(HeaderName::from_static("x-client-cert-subject"), v);
            }
            if let Some(cn) = &id.common_name
                && let Ok(v) = HeaderValue::from_str(cn)
            {
                headers.insert(HeaderName::from_static("x-client-cert-cn"), v);
            }
            if let Ok(v) = HeaderValue::from_str(&id.sha256_fingerprint) {
                headers.insert(HeaderName::from_static("x-client-cert-fingerprint"), v);
            }
        }

        // Standard forwarding headers.
        let client_ip = ctx.client_addr.ip().to_string();
        let xff = match headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            Some(existing) => format!("{existing}, {client_ip}"),
            None => client_ip.clone(),
        };
        if let Ok(v) = HeaderValue::from_str(&xff) {
            headers.insert(HeaderName::from_static("x-forwarded-for"), v);
        }
        let proto = if matches!(ctx.protocol, HttpProtocol::Http2 | HttpProtocol::Http3) {
            "https"
        } else {
            "http"
        };
        headers.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static(proto),
        );

        // 1. Distributed rate limiting.
        let mut extra_resp_headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
        if let Some(rl_cfg) = &route.config.rate_limit {
            let key = build_rate_limit_key(
                &route.config.name,
                &rl_cfg.key_by,
                &client_ip,
                &headers,
                ctx.client_cert.as_ref(),
            );
            let decision = state
                .rate_limiter
                .check(&key, rl_cfg.requests_per_second, rl_cfg.burst)
                .await;

            if let Ok(v) = HeaderValue::from_str(&decision.limit.to_string()) {
                extra_resp_headers.push((HeaderName::from_static("x-ratelimit-limit"), v));
            }
            if let Ok(v) = HeaderValue::from_str(&decision.remaining.to_string()) {
                extra_resp_headers.push((HeaderName::from_static("x-ratelimit-remaining"), v));
            }
            let reset_secs = decision.reset_after.as_secs_f64().ceil().max(1.0) as u64;
            if let Ok(v) = HeaderValue::from_str(&reset_secs.to_string()) {
                extra_resp_headers.push((HeaderName::from_static("x-ratelimit-reset"), v));
            }

            if !decision.allowed {
                self.metrics
                    .rate_limit_rejected_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let retry_secs = decision
                    .retry_after
                    .map(|d| d.as_secs_f64().ceil().max(1.0) as u64)
                    .unwrap_or(1);
                if let Ok(v) = HeaderValue::from_str(&retry_secs.to_string()) {
                    extra_resp_headers.push((header::RETRY_AFTER, v));
                }
                return plain_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate limit exceeded",
                    &extra_resp_headers,
                    state.alt_svc_port,
                    ctx.protocol,
                );
            }
        }

        // 2. Select backend cluster.
        let Some(backend_sel) = route.pick_backend() else {
            return plain_error(
                StatusCode::BAD_GATEWAY,
                "route has no backend cluster",
                &extra_resp_headers,
                state.alt_svc_port,
                ctx.protocol,
            );
        };
        let Some(cluster) = state.clusters.get(&backend_sel.cluster).cloned() else {
            return plain_error(
                StatusCode::BAD_GATEWAY,
                "backend cluster unavailable",
                &extra_resp_headers,
                state.alt_svc_port,
                ctx.protocol,
            );
        };

        // 3. Adaptive concurrency limiting (Little's Law) — route and cluster levels.
        let mut _route_permit = match &route.concurrency_limiter {
            Some(lim) => match lim.try_acquire() {
                Some(p) => Some(p),
                None => {
                    self.metrics
                        .concurrency_shed_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    extra_resp_headers.push((
                        HeaderName::from_static("x-aegis-load-shed"),
                        HeaderValue::from_static("concurrency-limit"),
                    ));
                    extra_resp_headers.push((header::RETRY_AFTER, HeaderValue::from_static("1")));
                    return plain_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "route concurrency limit reached",
                        &extra_resp_headers,
                        state.alt_svc_port,
                        ctx.protocol,
                    );
                }
            },
            None => None,
        };
        let mut _cluster_permit = match &cluster.concurrency_limiter {
            Some(lim) => match lim.try_acquire() {
                Some(p) => Some(p),
                None => {
                    self.metrics
                        .concurrency_shed_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    extra_resp_headers.push((
                        HeaderName::from_static("x-aegis-load-shed"),
                        HeaderValue::from_static("concurrency-limit"),
                    ));
                    extra_resp_headers.push((header::RETRY_AFTER, HeaderValue::from_static("1")));
                    return plain_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "cluster concurrency limit reached",
                        &extra_resp_headers,
                        state.alt_svc_port,
                        ctx.protocol,
                    );
                }
            },
            None => None,
        };

        // Apply route request header additions & strip hop-by-hop headers.
        strip_hop_by_hop(&mut headers);
        for (k, v) in &route.config.request_headers_add {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(name, val);
            }
        }

        let rewritten_pq = route.rewrite_path_and_query(path_and_query);
        let timeout = Duration::from_millis(
            route
                .config
                .timeout_ms
                .unwrap_or(cluster.config.request_timeout_ms)
                .max(50),
        );

        let retry_cfg = route.config.retries.as_ref();
        let max_attempts = match retry_cfg {
            Some(rc) if !rc.idempotent_only || is_idempotent(&method) => rc.max_attempts.max(1),
            _ => 1,
        };

        let mut last_exclude: Option<String> = None;
        let mut final_resp: Option<(Response<Bytes>, String)> = None;
        let mut last_err_status = StatusCode::BAD_GATEWAY;
        let mut last_err_msg = "upstream request failed".to_string();

        for attempt in 0..max_attempts {
            let mut selected = match cluster.lb.select(last_exclude.as_deref()) {
                Ok(s) => s,
                Err(SelectError::CircuitOpen) => {
                    self.metrics
                        .circuit_breaker_open_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    extra_resp_headers.push((
                        HeaderName::from_static("x-aegis-circuit"),
                        HeaderValue::from_static("open"),
                    ));
                    last_err_status = StatusCode::SERVICE_UNAVAILABLE;
                    last_err_msg = "circuit breaker open".to_string();
                    break;
                }
                Err(SelectError::NoHealthyUpstream) => {
                    extra_resp_headers.push((
                        HeaderName::from_static("x-aegis-circuit"),
                        HeaderValue::from_static("no-healthy-upstream"),
                    ));
                    last_err_status = StatusCode::SERVICE_UNAVAILABLE;
                    last_err_msg = "no healthy upstream available".to_string();
                    break;
                }
            };

            let ep_url = selected.endpoint.url.clone();
            last_exclude = Some(ep_url.clone());

            let target_str = format!("{}{}", ep_url.trim_end_matches('/'), rewritten_pq);
            let Ok(target_uri) = target_str.parse::<Uri>() else {
                selected.record_outcome(false);
                last_err_msg = format!("invalid upstream URI: {target_str}");
                continue;
            };

            let mut out_headers = headers.clone();
            // Let hyper derive the Host header matching the upstream URI authority.
            out_headers.remove(HOST);

            let mut builder = Request::builder().method(method.clone()).uri(target_uri);
            if let Some(h) = builder.headers_mut() {
                *h = out_headers;
            }
            let Ok(upstream_req) = builder.body(Full::new(body.clone())) else {
                selected.record_outcome(false);
                last_err_msg = "failed to build upstream request".to_string();
                continue;
            };

            let result = tokio::time::timeout(timeout, cluster.client.request(upstream_req)).await;
            match result {
                Ok(Ok(up_resp)) => {
                    let (up_parts, up_body) = up_resp.into_parts();
                    let status = up_parts.status;
                    let is_server_err = status.is_server_error();
                    let body_bytes = match up_body.collect().await {
                        Ok(c) => c.to_bytes(),
                        Err(err) => {
                            selected.record_outcome(false);
                            last_err_status = StatusCode::BAD_GATEWAY;
                            last_err_msg = format!("upstream body error: {err}");
                            continue;
                        }
                    };

                    selected.record_outcome(!is_server_err);

                    let should_retry = attempt + 1 < max_attempts
                        && retry_cfg
                            .is_some_and(|rc| rc.retry_on_statuses.contains(&status.as_u16()));
                    if should_retry {
                        if let Some(rc) = retry_cfg
                            && rc.backoff_ms > 0
                        {
                            tokio::time::sleep(Duration::from_millis(rc.backoff_ms)).await;
                        }
                        continue;
                    }

                    let mut resp_headers = up_parts.headers;
                    strip_hop_by_hop(&mut resp_headers);
                    resp_headers.remove(header::CONTENT_LENGTH);
                    for (k, v) in &route.config.response_headers_add {
                        if let (Ok(name), Ok(val)) = (
                            HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(v),
                        ) {
                            resp_headers.insert(name, val);
                        }
                    }
                    for (k, v) in &extra_resp_headers {
                        resp_headers.insert(k.clone(), v.clone());
                    }
                    if let Ok(v) = HeaderValue::from_str(&route.config.name) {
                        resp_headers.insert(HeaderName::from_static("x-aegis-route"), v);
                    }
                    if let Ok(v) = HeaderValue::from_str(&ep_url) {
                        resp_headers.insert(HeaderName::from_static("x-aegis-upstream"), v);
                    }
                    apply_common_headers(&mut resp_headers, state.alt_svc_port, ctx.protocol);

                    let mut builder = Response::builder().status(status);
                    if let Some(rh) = builder.headers_mut() {
                        *rh = resp_headers;
                    }
                    let resp = builder
                        .body(body_bytes)
                        .unwrap_or_else(|_| Response::new(Bytes::new()));
                    final_resp = Some((resp, ep_url));
                    break;
                }
                Ok(Err(err)) => {
                    selected.record_outcome(false);
                    last_err_status = StatusCode::BAD_GATEWAY;
                    last_err_msg = format!("upstream connect/send error: {err}");
                    if attempt + 1 < max_attempts
                        && let Some(rc) = retry_cfg
                        && rc.backoff_ms > 0
                    {
                        tokio::time::sleep(Duration::from_millis(rc.backoff_ms)).await;
                    }
                }
                Err(_) => {
                    selected.record_outcome(false);
                    last_err_status = StatusCode::GATEWAY_TIMEOUT;
                    last_err_msg = "upstream request timed out".to_string();
                    if attempt + 1 < max_attempts
                        && let Some(rc) = retry_cfg
                        && rc.backoff_ms > 0
                    {
                        tokio::time::sleep(Duration::from_millis(rc.backoff_ms)).await;
                    }
                }
            }
        }

        if let Some(p) = _route_permit.as_mut() {
            p.complete();
        }
        if let Some(p) = _cluster_permit.as_mut() {
            p.complete();
        }
        drop(_route_permit);
        drop(_cluster_permit);

        match final_resp {
            Some((resp, _upstream)) => {
                if let Some(shadow_cfg) = &route.config.shadow
                    && let Some(shadow_cluster) = state.clusters.get(&shadow_cfg.cluster).cloned()
                {
                    spawn_shadow_request(
                        Arc::clone(&self.metrics),
                        route,
                        shadow_cluster,
                        method,
                        rewritten_pq,
                        headers,
                        body,
                        resp.status(),
                    );
                }
                resp
            }
            None => plain_error(
                last_err_status,
                &last_err_msg,
                &extra_resp_headers,
                state.alt_svc_port,
                ctx.protocol,
            ),
        }
    }
}

fn build_rate_limit_key(
    route_name: &str,
    key_by: &RateLimitKeyBy,
    client_ip: &str,
    headers: &HeaderMap,
    cert: Option<&ClientCertIdentity>,
) -> String {
    match key_by {
        RateLimitKeyBy::ClientIp => format!("{route_name}:ip:{client_ip}"),
        RateLimitKeyBy::Header(name) => {
            let val = headers
                .get(name.as_str())
                .and_then(|v| v.to_str().ok())
                .unwrap_or("anonymous");
            format!("{route_name}:hdr:{name}:{val}")
        }
        RateLimitKeyBy::ClientCertFingerprint => {
            let fp = cert
                .map(|c| c.sha256_fingerprint.as_str())
                .unwrap_or(client_ip);
            format!("{route_name}:cert:{fp}")
        }
        RateLimitKeyBy::Route => format!("{route_name}:global"),
    }
}

fn is_idempotent(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS
    )
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    if let Some(conn) = headers
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
    {
        for token in conn.split(',') {
            let t = token.trim();
            if !t.is_empty()
                && let Ok(name) = HeaderName::from_bytes(t.as_bytes())
            {
                headers.remove(name);
            }
        }
    }
    for h in HOP_BY_HOP_HEADERS {
        headers.remove(h);
    }
}

fn apply_common_headers(
    headers: &mut HeaderMap,
    alt_svc_port: Option<u16>,
    protocol: HttpProtocol,
) {
    headers.insert(
        HeaderName::from_static("via"),
        HeaderValue::from_static("1.1 aegis-proxy"),
    );
    if let Some(port) = alt_svc_port
        && protocol != HttpProtocol::Http3
        && let Ok(v) = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400"))
    {
        headers.insert(HeaderName::from_static("alt-svc"), v);
    }
}

fn plain_error(
    status: StatusCode,
    msg: &str,
    extra: &[(HeaderName, HeaderValue)],
    alt_svc_port: Option<u16>,
    protocol: HttpProtocol,
) -> Response<Bytes> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
    if let Some(h) = builder.headers_mut() {
        for (k, v) in extra {
            h.insert(k.clone(), v.clone());
        }
        apply_common_headers(h, alt_svc_port, protocol);
    }
    builder
        .body(Bytes::from(msg.to_string()))
        .unwrap_or_else(|_| Response::new(Bytes::new()))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_shadow_request(
    metrics: Arc<MetricsRegistry>,
    route: Arc<CompiledRoute>,
    shadow_cluster: Arc<ClusterRuntime>,
    method: Method,
    rewritten_pq: String,
    base_headers: HeaderMap,
    body: Bytes,
    primary_status: StatusCode,
) {
    let Some(dispatcher) = route.shadow_dispatcher.clone() else {
        return;
    };
    if body.len() > dispatcher.config.max_body_bytes {
        return;
    }
    let sample_key = dispatcher
        .config
        .sample_header
        .as_deref()
        .and_then(|h| base_headers.get(h))
        .and_then(|v| v.to_str().ok());
    if !dispatcher.should_shadow(sample_key) {
        return;
    }
    let Some(slot) = dispatcher.try_acquire_slot() else {
        metrics
            .shadow_dropped_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return;
    };

    let route_name = route.config.name.clone();
    let timeout = Duration::from_millis(dispatcher.config.timeout_ms.max(50));

    tokio::spawn(async move {
        let _permit = slot;
        let Ok(mut selected) = shadow_cluster.lb.select(None) else {
            dispatcher.record_error();
            metrics
                .shadow_errors_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        };

        let target_str = format!(
            "{}{}",
            selected.endpoint.url.trim_end_matches('/'),
            rewritten_pq
        );
        let Ok(target_uri) = target_str.parse::<Uri>() else {
            selected.record_outcome(false);
            dispatcher.record_error();
            metrics
                .shadow_errors_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        };

        let mut s_headers = base_headers;
        s_headers.remove(HOST);
        s_headers.insert(
            HeaderName::from_static("x-aegis-shadow"),
            HeaderValue::from_static("true"),
        );
        if let Ok(v) = HeaderValue::from_str(&route_name) {
            s_headers.insert(HeaderName::from_static("x-aegis-shadow-primary-route"), v);
        }
        for (k, v) in &dispatcher.config.headers_add {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                s_headers.insert(name, val);
            }
        }

        let mut builder = Request::builder().method(method).uri(target_uri);
        if let Some(h) = builder.headers_mut() {
            *h = s_headers;
        }
        let Ok(s_req) = builder.body(Full::new(body)) else {
            selected.record_outcome(false);
            dispatcher.record_error();
            metrics
                .shadow_errors_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        };

        dispatcher.record_mirrored();
        metrics
            .shadow_requests_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        match tokio::time::timeout(timeout, shadow_cluster.client.request(s_req)).await {
            Ok(Ok(resp)) => {
                let s_status = resp.status();
                let _ = resp.into_body().collect().await;
                selected.record_outcome(!s_status.is_server_error());
                if s_status != primary_status {
                    dispatcher.record_status_mismatch();
                    metrics
                        .shadow_status_mismatch_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    debug!(
                        route = %route_name,
                        primary = %primary_status,
                        shadow = %s_status,
                        "shadow response status divergence"
                    );
                }
            }
            Ok(Err(err)) => {
                selected.record_outcome(false);
                dispatcher.record_error();
                metrics
                    .shadow_errors_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                warn!(route = %route_name, error = %err, "shadow request failed");
            }
            Err(_) => {
                selected.record_outcome(false);
                dispatcher.record_error();
                metrics
                    .shadow_errors_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                warn!(route = %route_name, "shadow request timed out");
            }
        }
    });
}
