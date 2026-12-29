use crate::body::{
    Buffered, Exchange, ProxyBody, RequestBody, RequestBodyError, ResponseBody, ResponseBodyError,
    UpstreamLease, full, peek,
};
use crate::connection::{ClientConnection, ServerLimits};
use crate::router::{BackendChoice, CompiledRoute, RequestLine, Router};
use crate::tls::ClientCertIdentity;
use crate::tunnel;
use crate::upstream::{ClusterRuntime, FetchError, fetch, is_long_lived, send};
use aegis_config::{IpRange, ProxyConfig, RateLimitKeyBy, RedirectConfig};
use aegis_traffic::{ConcurrencyPermit, MetricsRegistry, RateLimiter, SelectError};
use aegis_wasm::{FilterAction, FilterExecutionStats, WasmFilterRegistry};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HOST, HeaderName, HeaderValue};
use http::uri::Authority;
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::Body;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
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

/// Responses that announce at most this length are held back until they are complete, so
/// that a broken one can still be retried or answered with an error.
const MAX_HELD_RESPONSE_BYTES: u64 = 64 * 1024;

/// Headers that claim to know the client's address, dropped unless a trusted proxy sent them.
const CLIENT_ADDRESS_HEADERS: [&str; 3] = ["x-forwarded-for", "forwarded", "x-real-ip"];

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

#[derive(Clone)]
pub struct RequestContext {
    pub protocol: HttpProtocol,
    /// Whether the client connection is encrypted, which the HTTP version does not tell.
    pub tls: bool,
    pub client_addr: SocketAddr,
    pub client_cert: Option<ClientCertIdentity>,
    pub connection: ClientConnection,
}

/// A request body that has not been sent upstream yet.
enum RequestSource {
    /// Can be sent any number of times.
    Held(Buffered),
    /// Can be sent once.
    Stream(ProxyBody),
}

impl RequestSource {
    /// Reads and drops the body before an answer that does not depend on it. An HTTP/1
    /// client that is still sending when its connection closes may never see the answer.
    async fn discard(self, ctx: &RequestContext) -> Result<(), RequestBodyError> {
        match self {
            Self::Stream(body) if ctx.protocol == HttpProtocol::Http1 => {
                limited(body, &Exchange::new(), &ctx.connection.server.limits())
                    .discard()
                    .await
            }
            _ => Ok(()),
        }
    }
}

fn limited(body: ProxyBody, exchange: &Arc<Exchange>, limits: &ServerLimits) -> RequestBody {
    RequestBody::new(
        body,
        Arc::clone(exchange),
        limits.max_body_bytes,
        limits.body_read_timeout,
    )
}

#[derive(Clone)]
pub struct RuntimeState {
    pub generation: u64,
    pub config: ProxyConfig,
    pub router: Router,
    pub clusters: HashMap<String, Arc<ClusterRuntime>>,
    pub rate_limiter: Arc<dyn RateLimiter>,
    pub wasm_registry: Arc<WasmFilterRegistry>,
    /// Peers whose forwarded client addresses are believed.
    pub trusted_proxies: Vec<IpRange>,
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

    /// Returns as soon as the response can start; its body arrives as the upstream sends it.
    pub async fn handle_request(
        &self,
        req: Request<ProxyBody>,
        ctx: RequestContext,
    ) -> Response<ProxyBody> {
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
        mut req: Request<ProxyBody>,
        ctx: &RequestContext,
    ) -> Response<ProxyBody> {
        let limits = ctx.connection.server.limits();
        let mut client_upgrade =
            is_websocket_request(&req, ctx.protocol).then(|| hyper::upgrade::on(&mut req));
        let (parts, body) = req.into_parts();
        if body.size_hint().lower() > limits.max_body_bytes as u64 {
            return body_error(
                RequestBodyError::TooLarge,
                &[],
                state.alt_svc_port,
                ctx.protocol,
            );
        }
        let mut source = if body.is_end_stream() || body.size_hint().exact() == Some(0) {
            RequestSource::Held(Buffered::default())
        } else {
            RequestSource::Stream(body)
        };
        if ctx.connection.is_refused() {
            return reject(
                source,
                StatusCode::MISDIRECTED_REQUEST,
                "client certificate no longer accepted on this connection",
                &[],
                state,
                ctx,
            )
            .await;
        }
        let method = parts.method;
        let orig_uri = parts.uri;
        let mut headers = parts.headers;
        if ctx.protocol != HttpProtocol::Http1 {
            join_cookies(&mut headers);
        }

        // HTTP/2 and HTTP/3 carry host in `:authority` (uri.authority()) rather than Host header.
        let host = headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
            .or_else(|| orig_uri.authority().map(|a| a.as_str().to_owned()))
            .unwrap_or_default();

        // Before routing, so that a made-up address cannot select a route either.
        let peer_trusted = is_trusted(&state.trusted_proxies, ctx.client_addr.ip());
        if !peer_trusted {
            for name in CLIENT_ADDRESS_HEADERS {
                headers.remove(name);
            }
        }

        // Likewise, and again below because `Connection` could name them.
        let client_cert = ctx
            .client_cert
            .as_ref()
            .filter(|_| state.forward_client_cert_headers);
        set_client_cert_headers(&mut headers, client_cert);

        let path = orig_uri.path();
        let mut path_and_query = orig_uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/")
            .to_string();

        // The upstream may resolve them, and then serve a path that no route has allowed.
        if has_dot_segment(path) {
            return reject(
                source,
                StatusCode::BAD_REQUEST,
                "path has dot segments",
                &[],
                state,
                ctx,
            )
            .await;
        }

        let line = RequestLine {
            host: &host,
            path,
            query: orig_uri.query(),
            method: &method,
            tls: ctx.tls,
        };
        let Some(route) = state.router.match_request(&line, &headers).cloned() else {
            return reject(
                source,
                StatusCode::NOT_FOUND,
                "no matching route",
                &[],
                state,
                ctx,
            )
            .await;
        };

        // The only thing `TE` can ask for end to end, and gRPC servers insist on it.
        let accepts_trailers = headers.get_all(header::TE).iter().any(|v| {
            v.to_str().is_ok_and(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("trailers"))
            })
        });
        // Before the proxy adds its own headers, which `Connection` could name otherwise.
        strip_hop_by_hop(&mut headers);
        headers.remove(header::TE);
        if accepts_trailers {
            headers.insert(header::TE, HeaderValue::from_static("trailers"));
        }

        set_client_cert_headers(&mut headers, client_cert);

        // Standard forwarding headers.
        let (client_ip, xff) =
            resolve_client(&state.trusted_proxies, ctx.client_addr.ip(), &headers);
        let client_ip = client_ip.to_string();
        if let Ok(v) = HeaderValue::from_str(&xff) {
            headers.insert(HeaderName::from_static("x-forwarded-for"), v);
        }
        if !(peer_trusted && has_valid_single(&headers, "x-forwarded-proto", is_http_scheme)) {
            let proto = if ctx.tls { "https" } else { "http" };
            headers.insert(
                HeaderName::from_static("x-forwarded-proto"),
                HeaderValue::from_static(proto),
            );
        }
        if !(peer_trusted && has_valid_single(&headers, "x-forwarded-host", is_host_and_port)) {
            headers.remove("x-forwarded-host");
            if !host.is_empty()
                && let Ok(v) = HeaderValue::from_str(&host)
            {
                headers.insert(HeaderName::from_static("x-forwarded-host"), v);
            }
        }

        // 1. WASM L7 request-header filters (run before rate limiting).
        let mut extra_resp_headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
        if !route.config.wasm_filters.is_empty() {
            match state
                .wasm_registry
                .run_request_headers(
                    &route.config.wasm_filters,
                    &method,
                    &mut path_and_query,
                    &mut headers,
                )
                .await
            {
                Ok(outcome) => {
                    record_wasm_stats(&self.metrics, outcome.stats);
                    if let FilterAction::ShortCircuit(local) = outcome.action {
                        return reject_local(
                            source,
                            local.status,
                            local.body,
                            &local.headers,
                            state,
                            ctx,
                        )
                        .await;
                    }
                }
                Err(err) => {
                    self.metrics
                        .wasm_filter_errors_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    warn!(route = %route.config.name, error = %err, "WASM request filter failed");
                    return reject(
                        source,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "wasm filter error",
                        &extra_resp_headers,
                        state,
                        ctx,
                    )
                    .await;
                }
            }
        }

        // 2. Distributed rate limiting.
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
                return reject(
                    source,
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate limit exceeded",
                    &extra_resp_headers,
                    state,
                    ctx,
                )
                .await;
            }
        }

        if let Some(redirect) = &route.config.redirect {
            let target = route.rewrite_path_and_query(&path_and_query);
            let Some(location) = redirect_location(redirect, &headers, &target) else {
                return reject(
                    source,
                    StatusCode::BAD_REQUEST,
                    "redirect needs a valid host",
                    &extra_resp_headers,
                    state,
                    ctx,
                )
                .await;
            };
            let status = StatusCode::from_u16(redirect.status).unwrap_or(StatusCode::FOUND);
            let mut resp = reject(source, status, "", &extra_resp_headers, state, ctx).await;
            if resp.status() == status {
                route.response_headers.apply(resp.headers_mut());
                resp.headers_mut().insert(header::LOCATION, location);
            }
            return resp;
        }

        // 2. Select backend cluster.
        let backend_sel = match route.pick_backend() {
            Some(BackendChoice::Cluster(backend)) => backend,
            choice => {
                let (status, msg) = match choice {
                    Some(BackendChoice::Status(status)) => (status, "no usable backend"),
                    _ => (StatusCode::BAD_GATEWAY, "route has no backend cluster"),
                };
                return reject(source, status, msg, &extra_resp_headers, state, ctx).await;
            }
        };
        let Some(cluster) = state.clusters.get(&backend_sel.cluster).cloned() else {
            return reject(
                source,
                StatusCode::BAD_GATEWAY,
                "backend cluster unavailable",
                &extra_resp_headers,
                state,
                ctx,
            )
            .await;
        };

        let retry_cfg = route.config.retries.as_ref();
        let max_attempts = match retry_cfg {
            Some(rc) if !rc.idempotent_only || is_idempotent(&method) => rc.max_attempts.max(1),
            _ => 1,
        };
        // Only the first read tells whether these requests have a body. It rarely does, and
        // the upstream should not be told otherwise.
        source = match source {
            RequestSource::Stream(body)
                if rarely_has_body(&method) && body.size_hint().exact().is_none() =>
            {
                let peeked = tokio::time::timeout(limits.body_read_timeout, peek(body)).await;
                let peeked = match peeked {
                    Ok(Ok(Some(body))) => Ok(RequestSource::Stream(body)),
                    Ok(Ok(None)) => Ok(RequestSource::Held(Buffered::default())),
                    Ok(Err(_)) => Err(RequestBodyError::Read),
                    Err(_) => Err(RequestBodyError::TimedOut),
                };
                match peeked {
                    Ok(source) => source,
                    Err(err) => {
                        return body_error(
                            err,
                            &extra_resp_headers,
                            state.alt_svc_port,
                            ctx.protocol,
                        );
                    }
                }
            }
            source => source,
        };
        // A body can only be sent again if it is kept. Read before a concurrency slot is
        // taken, so that a slow client does not occupy one.
        if max_attempts > 1
            && let RequestSource::Stream(body) = source
        {
            match Buffered::read(limited(body, &Exchange::new(), &limits)).await {
                Ok(held) => source = RequestSource::Held(held),
                Err(err) => {
                    return body_error(err, &extra_resp_headers, state.alt_svc_port, ctx.protocol);
                }
            }
        }

        // 3. Adaptive concurrency limiting (Little's Law) — route and cluster levels.
        let route_permit = match &route.concurrency_limiter {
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
                    return reject(
                        source,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "route concurrency limit reached",
                        &extra_resp_headers,
                        state,
                        ctx,
                    )
                    .await;
                }
            },
            None => None,
        };
        let cluster_permit = match &cluster.concurrency_limiter {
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
                    return reject(
                        source,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "cluster concurrency limit reached",
                        &extra_resp_headers,
                        state,
                        ctx,
                    )
                    .await;
                }
            },
            None => None,
        };

        route.request_headers.apply(&mut headers);
        join_cookies(&mut headers);

        let rewritten_pq = route.rewrite_path_and_query(&path_and_query);
        let timeout = Duration::from_millis(
            route
                .config
                .timeout_ms
                .unwrap_or(cluster.config.request_timeout_ms)
                .max(50),
        );

        // Decided up front, because the body has to be copied while it passes.
        let mut shadow_copy = None;
        let shadowed = client_upgrade.is_none() && wants_shadow(&route, &headers, &source);

        let mut permits = [route_permit, cluster_permit];
        let mut last_exclude: Option<String> = None;
        let mut final_resp: Option<Response<ProxyBody>> = None;
        let mut last_err_status = StatusCode::BAD_GATEWAY;
        let mut last_err_msg = "upstream request failed".to_string();

        // Requests with retries are read completely beforehand, so that the client's own time
        // does not count here either.
        let started = Instant::now();
        let total_timeout = route.config.total_timeout_ms.map(Duration::from_millis);
        let backoff = Duration::from_millis(retry_cfg.map_or(0, |rc| rc.backoff_ms));
        let can_retry = |attempt: u32| {
            attempt + 1 < max_attempts
                && total_timeout.is_none_or(|total| started.elapsed() + backoff < total)
        };

        for attempt in 0..max_attempts {
            let timeout = match total_timeout {
                Some(total) if attempt == 0 => timeout.min(total),
                Some(total) => {
                    let left = total.saturating_sub(started.elapsed());
                    if left.is_zero() {
                        last_err_status = StatusCode::GATEWAY_TIMEOUT;
                        last_err_msg = "request timed out".to_string();
                        break;
                    }
                    timeout.min(left)
                }
                None => timeout,
            };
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

            let target_uri = match upstream_uri(&ep_url, &rewritten_pq) {
                Ok(uri) => uri,
                Err(TargetError::TooLong) => {
                    // Says nothing about the endpoint.
                    drop(selected);
                    drop(permits);
                    return reject(
                        source,
                        StatusCode::URI_TOO_LONG,
                        "request URI too long",
                        &extra_resp_headers,
                        state,
                        ctx,
                    )
                    .await;
                }
                Err(TargetError::Invalid) => {
                    selected.record_outcome(false);
                    last_err_msg = "invalid upstream URI".to_string();
                    continue;
                }
            };

            let mut out_headers = headers.clone();
            // Let hyper derive the Host header matching the upstream URI authority,
            // unless the route explicitly overrides Host via request_headers_add.
            let explicit_host = route
                .config
                .request_headers_add
                .keys()
                .any(|k| k.eq_ignore_ascii_case("host"));
            if !explicit_host {
                out_headers.remove(HOST);
            }
            // Likewise the framing, which can differ from that of the incoming request.
            out_headers.remove(header::CONTENT_LENGTH);
            if client_upgrade.is_some() {
                set_upgrade_headers(&mut out_headers);
            }

            let exchange = Exchange::new();
            let taken = std::mem::replace(&mut source, RequestSource::Held(Buffered::default()));
            let out_body = match taken {
                RequestSource::Held(held) => {
                    let body = held.to_body();
                    source = RequestSource::Held(held);
                    body
                }
                // Happens once at most: without retries there is a single attempt.
                RequestSource::Stream(body) => {
                    let mut body = limited(body, &exchange, &limits);
                    if shadowed && let Some(dispatcher) = &route.shadow_dispatcher {
                        let (tx, rx) = oneshot::channel();
                        body.copy_to(dispatcher.config.max_body_bytes, tx);
                        shadow_copy = Some(rx);
                    }
                    body.map_err(Into::into).boxed_unsync()
                }
            };

            // HTTP/1 has no body without framing, and hyper does not expect one here.
            // For HTTP/2, it removes the header.
            if matches!(method, Method::GET | Method::HEAD)
                && !out_body.is_end_stream()
                && out_body.size_hint().exact().is_none()
            {
                out_headers.insert(
                    header::TRANSFER_ENCODING,
                    HeaderValue::from_static("chunked"),
                );
            }

            let mut builder = Request::builder().method(method.clone()).uri(target_uri);
            if let Some(h) = builder.headers_mut() {
                *h = out_headers;
            }
            let Ok(upstream_req) = builder.body(out_body) else {
                selected.record_outcome(false);
                last_err_msg = "failed to build upstream request".to_string();
                continue;
            };

            let client = if client_upgrade.is_some() {
                &cluster.upgrade_client
            } else {
                &cluster.client
            };
            let result = send(client, upstream_req, &exchange, timeout).await;
            // Of this attempt only: what came before it says nothing about the upstream.
            let latency = exchange.upstream_time();
            // Whatever the upstream made of it, a broken request is the client's fault.
            if result.is_err()
                && let Some(err) = exchange.failure()
            {
                (last_err_status, last_err_msg) = (body_error_status(err), err.to_string());
                break;
            }
            match result {
                Ok(mut up_resp) => {
                    let status = up_resp.status();
                    let is_server_err = status.is_server_error();

                    let should_retry = can_retry(attempt)
                        && retry_cfg
                            .is_some_and(|rc| rc.retry_on_statuses.contains(&status.as_u16()));
                    if should_retry {
                        selected.response_started(exchange.client_wait());
                        selected.record_outcome(!is_server_err);
                        tokio::time::sleep(backoff).await;
                        continue;
                    }

                    let upgrade = if status == StatusCode::SWITCHING_PROTOCOLS {
                        match client_upgrade.take() {
                            Some(client) if is_websocket(up_resp.headers()) => {
                                Some((client, hyper::upgrade::on(&mut up_resp)))
                            }
                            _ => {
                                selected.record_outcome(false);
                                last_err_status = StatusCode::BAD_GATEWAY;
                                last_err_msg = "unexpected protocol switch by upstream".to_string();
                                break;
                            }
                        }
                    } else {
                        None
                    };

                    let (up_parts, up_body) = up_resp.into_parts();
                    let public_url = selected.endpoint.public_url.clone();
                    let announced = up_body.size_hint();
                    let max_bytes = cluster.config.max_response_bytes;
                    let long_lived = is_long_lived(&up_parts.headers);
                    if !long_lived && announced.lower() > max_bytes as u64 {
                        // The endpoint works; retrying would only fetch the same body again.
                        selected.record_outcome(!is_server_err);
                        last_err_status = StatusCode::BAD_GATEWAY;
                        last_err_msg = ResponseBodyError::TooLarge.to_string();
                        break;
                    }

                    let body = if let Some((client, upstream)) = upgrade {
                        selected.response_started(exchange.client_wait());
                        selected.record_outcome(true);
                        record_latency(&mut permits, latency);
                        let lease = UpstreamLease {
                            selected,
                            success: true,
                            permits: std::mem::take(&mut permits),
                        };
                        ctx.connection.server.tasks.spawn(tunnel::run(
                            client,
                            upstream,
                            ctx.connection.clone(),
                            lease,
                        ));
                        full(Bytes::new())
                    } else {
                        if long_lived {
                            exchange.make_long_lived(limits.stream_idle_timeout);
                        }
                        let up_body =
                            ResponseBody::new(up_body, Arc::clone(&exchange), timeout, max_bytes);
                        let small = announced
                            .exact()
                            .is_some_and(|n| n <= MAX_HELD_RESPONSE_BYTES);
                        if small && !long_lived {
                            match Buffered::read(up_body).await {
                                Ok(held) => {
                                    selected.record_outcome(!is_server_err);
                                    if !is_server_err {
                                        record_latency(&mut permits, latency);
                                    }
                                    held.to_body()
                                }
                                Err(err) => {
                                    selected.record_outcome(false);
                                    last_err_status = match err {
                                        ResponseBodyError::TimedOut => StatusCode::GATEWAY_TIMEOUT,
                                        _ => StatusCode::BAD_GATEWAY,
                                    };
                                    last_err_msg = err.to_string();
                                    continue;
                                }
                            }
                        } else {
                            selected.response_started(exchange.client_wait());
                            if long_lived {
                                // Its end may be hours away and says little about the endpoint.
                                selected.record_outcome(!is_server_err);
                            }
                            if !is_server_err {
                                record_latency(&mut permits, latency);
                            }
                            let lease = UpstreamLease {
                                selected,
                                success: !is_server_err,
                                permits: std::mem::take(&mut permits),
                            };
                            up_body
                                .stream_to(ctx.connection.clone(), lease)
                                .map_err(Into::into)
                                .boxed_unsync()
                        }
                    };

                    let mut resp_headers = up_parts.headers;
                    strip_hop_by_hop(&mut resp_headers);
                    // hyper adds it again where the length of the body is known. Without a
                    // body it is information about the resource.
                    if method != Method::HEAD && status != StatusCode::NOT_MODIFIED {
                        resp_headers.remove(header::CONTENT_LENGTH);
                    }
                    if status == StatusCode::SWITCHING_PROTOCOLS {
                        set_upgrade_headers(&mut resp_headers);
                    }
                    route.response_headers.apply(&mut resp_headers);
                    for (k, v) in &extra_resp_headers {
                        resp_headers.insert(k.clone(), v.clone());
                    }
                    if let Ok(v) = HeaderValue::from_str(&route.config.name) {
                        resp_headers.insert(HeaderName::from_static("x-aegis-route"), v);
                    }
                    if let Ok(v) = HeaderValue::from_str(&public_url) {
                        resp_headers.insert(HeaderName::from_static("x-aegis-upstream"), v);
                    }
                    apply_common_headers(&mut resp_headers, state.alt_svc_port, ctx.protocol);

                    let mut resp_status = status;
                    if resp_status != StatusCode::SWITCHING_PROTOCOLS
                        && !route.config.wasm_filters.is_empty()
                    {
                        match state
                            .wasm_registry
                            .run_response_headers(
                                &route.config.wasm_filters,
                                &method,
                                &rewritten_pq,
                                &mut resp_status,
                                &mut resp_headers,
                            )
                            .await
                        {
                            Ok(outcome) => {
                                record_wasm_stats(&self.metrics, outcome.stats);
                            }
                            Err(err) => {
                                self.metrics
                                    .wasm_filter_errors_total
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                warn!(route = %route.config.name, error = %err, "WASM response filter failed");
                                final_resp = Some(plain_error(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "wasm filter error",
                                    &extra_resp_headers,
                                    state.alt_svc_port,
                                    ctx.protocol,
                                ));
                                break;
                            }
                        }
                    }

                    let mut resp = Response::new(body);
                    *resp.status_mut() = resp_status;
                    *resp.headers_mut() = resp_headers;
                    final_resp = Some(resp);
                    break;
                }
                Err(FetchError::Send(err)) => {
                    selected.record_outcome(false);
                    last_err_status = StatusCode::BAD_GATEWAY;
                    last_err_msg = format!("upstream connect/send error: {err}");
                    if !can_retry(attempt) {
                        break;
                    }
                    tokio::time::sleep(backoff).await;
                }
                Err(FetchError::Timeout) => {
                    selected.record_outcome(false);
                    last_err_status = StatusCode::GATEWAY_TIMEOUT;
                    last_err_msg = "upstream request timed out".to_string();
                    if !can_retry(attempt) {
                        break;
                    }
                    tokio::time::sleep(backoff).await;
                }
            }
        }

        drop(permits);

        match final_resp {
            Some(resp) => {
                if shadowed
                    && let Some(shadow_cfg) = &route.config.shadow
                    && let Some(shadow_cluster) = state.clusters.get(&shadow_cfg.cluster).cloned()
                {
                    let metrics = Arc::clone(&self.metrics);
                    let status = resp.status();
                    let mirror = move |body| {
                        spawn_shadow_request(
                            metrics,
                            route,
                            shadow_cluster,
                            method,
                            rewritten_pq,
                            headers,
                            body,
                            status,
                        );
                    };
                    match (shadow_copy, source) {
                        (None, RequestSource::Held(held)) => mirror(held),
                        (Some(copy), _) => {
                            // The upstream may have answered before the body was complete.
                            tokio::spawn(async move {
                                if let Ok(body) = copy.await {
                                    mirror(body);
                                }
                            });
                        }
                        (None, RequestSource::Stream(_)) => {}
                    }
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

/// Only for successful attempts: refused and failed ones can be over in no time.
fn record_latency(permits: &mut [Option<ConcurrencyPermit>], latency: Duration) {
    for permit in permits.iter_mut().flatten() {
        permit.complete(latency);
    }
}

/// Where a redirect leads. The forwarding headers say how the client reached the proxy; `None`
/// if they are needed but do not name a host.
fn redirect_location(
    redirect: &RedirectConfig,
    headers: &HeaderMap,
    path_and_query: &str,
) -> Option<HeaderValue> {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let requested = header("x-forwarded-host")
        .filter(|host| is_host_and_port(host))
        .and_then(|host| host.parse::<Authority>().ok());
    let scheme = match redirect.scheme.as_deref() {
        Some(scheme) => scheme,
        None => header("x-forwarded-proto")?,
    };
    let host = match redirect.hostname.as_deref() {
        Some(host) => host,
        None => requested.as_ref()?.host(),
    };
    let port = redirect.port.or_else(|| match redirect.scheme {
        Some(_) => None,
        None => requested.as_ref()?.port_u16(),
    });
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = match port {
        Some(port) if port != default_port => format!(":{port}"),
        _ => String::new(),
    };
    HeaderValue::from_str(&format!("{scheme}://{host}{port}{path_and_query}")).ok()
}

/// Whether some upstream could take a segment of the path for `.` or `..`. Other spellings
/// of the same characters count, and so do parameters, which some servers cut off first.
fn has_dot_segment(path: &str) -> bool {
    let path = path
        .to_ascii_lowercase()
        .replace("%2e", ".")
        .replace("%2f", "/")
        .replace("%5c", "/")
        .replace("%3b", ";");
    path.split(['/', '\\']).any(|segment| {
        let name = segment.split_once(';').map_or(segment, |(name, _)| name);
        matches!(name, "." | "..")
    })
}

/// Longest URI that [`Uri`] can hold.
const MAX_URI_LEN: usize = u16::MAX as usize - 1;

#[derive(Debug, PartialEq, Eq)]
enum TargetError {
    /// The client's path is too long to follow the endpoint's URL.
    TooLong,
    Invalid,
}

fn upstream_uri(endpoint: &str, path_and_query: &str) -> Result<Uri, TargetError> {
    let endpoint = endpoint.trim_end_matches('/');
    let target = format!("{endpoint}{path_and_query}");
    target.parse().map_err(|_| {
        if target.len() > MAX_URI_LEN && endpoint.parse::<Uri>().is_ok() {
            TargetError::TooLong
        } else {
            TargetError::Invalid
        }
    })
}

/// HTTP/2 and HTTP/3 clients may split the cookies into several fields, which have to be one
/// again for HTTP/1 (RFC 9113, 8.2.3).
fn join_cookies(headers: &mut HeaderMap) {
    let cookies: Vec<&HeaderValue> = headers.get_all(header::COOKIE).iter().collect();
    if cookies.len() < 2 {
        return;
    }
    let parts: Vec<&[u8]> = cookies.iter().map(|v| v.as_bytes()).collect();
    if let Ok(mut joined) = HeaderValue::from_bytes(&parts.join(&b"; "[..])) {
        joined.set_sensitive(cookies.iter().any(|v| v.is_sensitive()));
        headers.insert(header::COOKIE, joined);
    }
}

/// Replaces whatever the client claims about its certificate with what was verified.
fn set_client_cert_headers(headers: &mut HeaderMap, cert: Option<&ClientCertIdentity>) {
    headers.remove("x-client-cert-subject");
    headers.remove("x-client-cert-cn");
    headers.remove("x-client-cert-fingerprint");
    headers.remove("x-client-cert-spiffe-id");
    let Some(id) = cert else {
        return;
    };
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
    if let Some(sid) = &id.spiffe_id
        && let Ok(v) = HeaderValue::from_str(sid)
    {
        headers.insert(HeaderName::from_static("x-client-cert-spiffe-id"), v);
    }
}

/// Whether to mirror a request, as far as can be told before its body has passed.
fn wants_shadow(route: &CompiledRoute, headers: &HeaderMap, source: &RequestSource) -> bool {
    let Some(dispatcher) = &route.shadow_dispatcher else {
        return false;
    };
    let min_len = match source {
        RequestSource::Held(held) => held.data.len() as u64,
        RequestSource::Stream(body) => body.size_hint().lower(),
    };
    let sample_key = dispatcher
        .config
        .sample_header
        .as_deref()
        .and_then(|h| headers.get(h))
        .and_then(|v| v.to_str().ok());
    min_len <= dispatcher.config.max_body_bytes as u64 && dispatcher.should_shadow(sample_key)
}

fn is_websocket(headers: &HeaderMap) -> bool {
    has_valid_single(headers, "upgrade", |v| v.eq_ignore_ascii_case("websocket"))
}

/// Other protocols are not passed on: `h2c`, for one, would let a client past the checks
/// that this proxy makes for each request.
fn is_websocket_request(req: &Request<ProxyBody>, protocol: HttpProtocol) -> bool {
    protocol == HttpProtocol::Http1
        && req.version() == Version::HTTP_11
        && req.method() == Method::GET
        && req.body().is_end_stream()
        && is_websocket(req.headers())
        && req.headers().get_all(header::CONNECTION).iter().any(|v| {
            v.to_str().is_ok_and(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
            })
        })
}

fn set_upgrade_headers(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

fn is_trusted(trusted: &[IpRange], ip: IpAddr) -> bool {
    trusted.iter().any(|range| range.contains(ip))
}

/// The client's address and the `X-Forwarded-For` value to send upstream.
///
/// Each proxy appends the address it was contacted from, so the entries are read from
/// the right, and the first one that is not a trusted proxy is the client. Whatever
/// stands left of it was sent by the client and proves nothing.
fn resolve_client(trusted: &[IpRange], peer: IpAddr, headers: &HeaderMap) -> (IpAddr, String) {
    let mut chain: Vec<&str> = Vec::new();
    // Proxies may add a line of their own instead of extending the existing one.
    for line in headers.get_all("x-forwarded-for") {
        match line.to_str() {
            Ok(line) => chain.extend(line.split(',').map(str::trim).filter(|e| !e.is_empty())),
            Err(_) => chain.clear(),
        }
    }
    let mut client = peer;
    for entry in chain.iter().rev() {
        if !is_trusted(trusted, client) {
            break;
        }
        let Some(ip) = parse_forwarded_ip(entry) else {
            break;
        };
        client = ip;
    }
    let peer = peer.to_string();
    chain.push(&peer);
    (client, chain.join(", "))
}

/// Some proxies add the port, which IPv6 addresses need brackets for.
fn parse_forwarded_ip(entry: &str) -> Option<IpAddr> {
    entry
        .parse()
        .ok()
        .or_else(|| entry.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| entry.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
}

/// Whether the header occurs exactly once, with a value that `valid` accepts.
fn has_valid_single(headers: &HeaderMap, name: &str, valid: fn(&str) -> bool) -> bool {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().is_ok_and(valid),
        _ => false,
    }
}

fn is_http_scheme(value: &str) -> bool {
    matches!(value, "http" | "https")
}

/// The authority grammar also allows user info, and commas as in a list of hosts.
fn is_host_and_port(value: &str) -> bool {
    if value.contains(['@', ',']) {
        return false;
    }
    value
        .parse::<Authority>()
        .is_ok_and(|a| !a.host().is_empty() && (a.as_str() == a.host() || a.port_u16().is_some()))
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
        RateLimitKeyBy::SpiffeId => {
            let sid = cert
                .and_then(|c| c.spiffe_id.as_deref())
                .unwrap_or(client_ip);
            format!("{route_name}:spiffe:{sid}")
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

fn rarely_has_body(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::DELETE | Method::OPTIONS
    )
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|line| line.as_bytes().split(|b| *b == b','))
        .filter_map(|token| HeaderName::from_bytes(token.trim_ascii()).ok())
        .collect();
    for name in named {
        headers.remove(name);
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

fn body_error_status(error: RequestBodyError) -> StatusCode {
    match error {
        RequestBodyError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        RequestBodyError::TimedOut => StatusCode::REQUEST_TIMEOUT,
        RequestBodyError::Read => StatusCode::BAD_REQUEST,
    }
}

fn body_error(
    error: RequestBodyError,
    extra: &[(HeaderName, HeaderValue)],
    alt_svc_port: Option<u16>,
    protocol: HttpProtocol,
) -> Response<ProxyBody> {
    plain_error(
        body_error_status(error),
        &error.to_string(),
        extra,
        alt_svc_port,
        protocol,
    )
}

/// Answers a request whose body has not been used.
async fn reject(
    source: RequestSource,
    status: StatusCode,
    msg: &str,
    extra: &[(HeaderName, HeaderValue)],
    state: &RuntimeState,
    ctx: &RequestContext,
) -> Response<ProxyBody> {
    match source.discard(ctx).await {
        Ok(()) => plain_error(status, msg, extra, state.alt_svc_port, ctx.protocol),
        Err(err) => body_error(err, extra, state.alt_svc_port, ctx.protocol),
    }
}

async fn reject_local(
    source: RequestSource,
    status: StatusCode,
    body: Bytes,
    extra: &[(HeaderName, HeaderValue)],
    state: &RuntimeState,
    ctx: &RequestContext,
) -> Response<ProxyBody> {
    if let Err(err) = source.discard(ctx).await {
        return body_error(err, extra, state.alt_svc_port, ctx.protocol);
    }
    let mut builder = Response::builder().status(status);
    if !extra.iter().any(|(k, _)| k == header::CONTENT_TYPE) {
        builder = builder.header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
    }
    if let Some(h) = builder.headers_mut() {
        for (k, v) in extra {
            h.insert(k.clone(), v.clone());
        }
        apply_common_headers(h, state.alt_svc_port, ctx.protocol);
    }
    builder
        .body(full(body))
        .unwrap_or_else(|_| Response::new(full(Bytes::new())))
}

fn record_wasm_stats(metrics: &MetricsRegistry, stats: FilterExecutionStats) {
    if stats.invocations > 0 {
        metrics
            .wasm_filter_invocations_total
            .fetch_add(stats.invocations, std::sync::atomic::Ordering::Relaxed);
    }
    if stats.errors > 0 {
        metrics
            .wasm_filter_errors_total
            .fetch_add(stats.errors, std::sync::atomic::Ordering::Relaxed);
    }
    if stats.short_circuits > 0 {
        metrics
            .wasm_filter_short_circuits_total
            .fetch_add(stats.short_circuits, std::sync::atomic::Ordering::Relaxed);
    }
}

fn plain_error(
    status: StatusCode,
    msg: &str,
    extra: &[(HeaderName, HeaderValue)],
    alt_svc_port: Option<u16>,
    protocol: HttpProtocol,
) -> Response<ProxyBody> {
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
        .body(full(Bytes::from(msg.to_string())))
        .unwrap_or_else(|_| Response::new(full(Bytes::new())))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_shadow_request(
    metrics: Arc<MetricsRegistry>,
    route: Arc<CompiledRoute>,
    shadow_cluster: Arc<ClusterRuntime>,
    method: Method,
    rewritten_pq: String,
    base_headers: HeaderMap,
    body: Buffered,
    primary_status: StatusCode,
) {
    let Some(dispatcher) = route.shadow_dispatcher.clone() else {
        return;
    };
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

        let target_uri = match upstream_uri(&selected.endpoint.url, &rewritten_pq) {
            Ok(uri) => uri,
            Err(err) => {
                if err == TargetError::Invalid {
                    selected.record_outcome(false);
                }
                dispatcher.record_error();
                metrics
                    .shadow_errors_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return;
            }
        };

        let mut s_headers = base_headers;
        s_headers.remove(HOST);
        s_headers.remove(header::CONTENT_LENGTH);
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
        let Ok(s_req) = builder.body(body.to_body()) else {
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

        let max_response_bytes = shadow_cluster.config.max_response_bytes;
        match fetch(&shadow_cluster.client, s_req, timeout, max_response_bytes).await {
            Ok((parts, _)) => {
                let s_status = parts.status;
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
            Err(FetchError::Send(err)) => {
                selected.record_outcome(false);
                dispatcher.record_error();
                metrics
                    .shadow_errors_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                warn!(route = %route_name, error = %err, "shadow request failed");
            }
            Err(FetchError::Timeout) => {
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_path_too_long_for_the_endpoint_is_not_the_endpoints_fault() {
        let endpoint = "http://10.0.0.1:8080/";
        let path = |len: usize| format!("/{}", "a".repeat(len - 1));
        let room = MAX_URI_LEN - endpoint.len() + 1;
        assert!(upstream_uri(endpoint, &path(room)).is_ok());
        assert_eq!(
            upstream_uri(endpoint, &path(room + 1)),
            Err(TargetError::TooLong)
        );
        for (endpoint, len) in [("http://a b", 1), ("http://a b", MAX_URI_LEN)] {
            assert_eq!(
                upstream_uri(endpoint, &path(len)),
                Err(TargetError::Invalid)
            );
        }
    }

    #[test]
    fn dot_segments_are_found_in_every_spelling() {
        for path in [
            "/..",
            "/api/../internal",
            "/api/./x",
            "/api/%2e%2E/x",
            "/api/.%2e",
            "/api%2f..%2Fx",
            "/api/..%5cx",
            "/api\\..\\x",
            "/api/..;v=1/x",
            "/api/..%3bv=1/x",
        ] {
            assert!(has_dot_segment(path), "{path}");
        }
        for path in [
            "/",
            "*",
            "/a/...",
            "/a/.b/c.",
            "/a..b/%2e%2ex",
            "/a//b",
            "/a%2Fb;..",
        ] {
            assert!(!has_dot_segment(path), "{path}");
        }
    }

    #[test]
    fn client_is_the_last_address_that_is_not_a_trusted_proxy() {
        let trusted: Vec<IpRange> = vec!["10.0.0.0/8".parse().unwrap(), "fd00::1".parse().unwrap()];
        let resolve = |peer: &str, lines: &[&[u8]]| {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append("x-forwarded-for", HeaderValue::from_bytes(line).unwrap());
            }
            let (ip, xff) = resolve_client(&trusted, peer.parse().unwrap(), &headers);
            (ip.to_string(), xff)
        };
        let cases: [(&str, &[&[u8]], &str, &str); 9] = [
            ("10.0.0.1", &[], "10.0.0.1", "10.0.0.1"),
            ("10.0.0.1", &[b"1.1.1.1"], "1.1.1.1", "1.1.1.1, 10.0.0.1"),
            (
                "10.0.0.1",
                &[b"6.6.6.6, 1.1.1.1, 10.0.0.2"],
                "1.1.1.1",
                "6.6.6.6, 1.1.1.1, 10.0.0.2, 10.0.0.1",
            ),
            (
                "10.0.0.1",
                &[b"6.6.6.6", b"1.1.1.1"],
                "1.1.1.1",
                "6.6.6.6, 1.1.1.1, 10.0.0.1",
            ),
            (
                "10.0.0.1",
                &[b"6.6.6.6, unknown"],
                "10.0.0.1",
                "6.6.6.6, unknown, 10.0.0.1",
            ),
            ("10.0.0.1", &[b"6.6.6.6", b"\xff"], "10.0.0.1", "10.0.0.1"),
            (
                "10.0.0.1",
                &[b"1.1.1.1:4711"],
                "1.1.1.1",
                "1.1.1.1:4711, 10.0.0.1",
            ),
            (
                "fd00::1",
                &[b"[2001:db8::1]:4711"],
                "2001:db8::1",
                "[2001:db8::1]:4711, fd00::1",
            ),
            (
                "::ffff:10.0.0.1",
                &[b"10.0.0.3"],
                "10.0.0.3",
                "10.0.0.3, ::ffff:10.0.0.1",
            ),
        ];
        for (peer, lines, client, xff) in cases {
            assert_eq!(resolve(peer, lines), (client.to_string(), xff.to_string()));
        }
    }
}
