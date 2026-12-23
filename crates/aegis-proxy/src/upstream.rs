use crate::body::{Exchange, ProxyBody, full, recheck_after};
use crate::error::ProxyError;
use crate::spiffe::SpiffeSource;
use crate::tls::build_upstream_client_config;
use aegis_config::{ClusterConfig, HealthCheckConfig};
use aegis_traffic::{
    AdaptiveConcurrencyLimiter, CircuitBreaker, EjectionBudget, EndpointState, LoadBalancer,
};
use bytes::Bytes;
use http::{HeaderMap, Request, Response, Uri, header, response};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper_rustls::{FixedServerNameResolver, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::pki_types::ServerName;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

pub type UpstreamClient = Client<HttpsConnector<HttpConnector>, ProxyBody>;

/// Health check bodies are only read so that the connection can be reused.
const MAX_HEALTH_BODY_BYTES: usize = 64 * 1024;

pub enum FetchError {
    Timeout,
    Send(hyper_util::client::legacy::Error),
}

pub enum BodyError {
    TooLarge,
    Read(String),
}

pub type Fetched = (response::Parts, Result<Bytes, BodyError>);

/// Whether a response belongs to an exchange that may go on for as long as there is
/// something to say. Only the upstream decides this: a client could claim anything.
pub fn is_long_lived(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .is_some_and(|v| v.starts_with("text/event-stream") || v.starts_with("application/grpc"))
}

/// Sends a request and waits for the response header. `timeout` limits the time the
/// upstream takes, not counting any wait for the client's request body.
pub async fn send(
    client: &UpstreamClient,
    req: Request<ProxyBody>,
    exchange: &Exchange,
    timeout: Duration,
) -> Result<Response<Incoming>, FetchError> {
    let response = client.request(req);
    tokio::pin!(response);
    loop {
        let left = timeout.saturating_sub(exchange.upstream_time());
        if left.is_zero() {
            return Err(FetchError::Timeout);
        }
        tokio::select! {
            res = &mut response => return res.map_err(FetchError::Send),
            () = tokio::time::sleep(recheck_after(left)) => {}
        }
    }
}

/// Sends a request and buffers the response body, all within `timeout`. The body of a
/// long-lived response is left out.
pub async fn fetch(
    client: &UpstreamClient,
    req: Request<ProxyBody>,
    timeout: Duration,
    max_body_bytes: usize,
) -> Result<Fetched, FetchError> {
    let exchange = async {
        let (parts, body) = client.request(req).await?.into_parts();
        if is_long_lived(&parts.headers) {
            return Ok((parts, Ok(Bytes::new())));
        }
        let body = match Limited::new(body, max_body_bytes).collect().await {
            Ok(c) => Ok(c.to_bytes()),
            Err(err) if err.is::<LengthLimitError>() => Err(BodyError::TooLarge),
            Err(err) => Err(BodyError::Read(err.to_string())),
        };
        Ok((parts, body))
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(res) => res.map_err(FetchError::Send),
        Err(_) => Err(FetchError::Timeout),
    }
}

pub struct ClusterRuntime {
    pub config: ClusterConfig,
    pub lb: Arc<LoadBalancer>,
    pub concurrency_limiter: Option<Arc<AdaptiveConcurrencyLimiter>>,
    pub client: UpstreamClient,
    /// For WebSocket handshakes, which need a connection of their own that speaks HTTP/1.1.
    pub upgrade_client: UpstreamClient,
}

impl ClusterRuntime {
    pub fn build(
        config: ClusterConfig,
        prev: Option<&ClusterRuntime>,
        spiffe_source: Option<&SpiffeSource>,
    ) -> Result<Self, ProxyError> {
        let decay = Duration::from_millis(config.ewma_decay_ms.max(100));
        let breaker = config.circuit_breaker.as_ref().map(|cb| {
            let budget = EjectionBudget::new(cb.max_ejection_percent, config.endpoints.len());
            if budget.is_zero() {
                warn!(
                    cluster = %config.name,
                    "max_ejection_percent is less than one endpoint; circuit breakers will never open"
                );
            }
            (cb, Arc::new(budget))
        });
        let mut old_endpoints: Vec<&Arc<EndpointState>> =
            prev.map_or_else(Vec::new, |old| old.lb.endpoints().iter().collect());
        let endpoints: Vec<Arc<EndpointState>> = config
            .endpoints
            .iter()
            .map(|ep| {
                let mut state = EndpointState::new(
                    ep.url.clone(),
                    ep.weight,
                    decay,
                    breaker.as_ref().map(|(cb, budget)| {
                        CircuitBreaker::with_budget((*cb).clone(), Arc::clone(budget))
                    }),
                );
                // Requests that began before the reload still occupy the endpoint.
                if let Some(i) = old_endpoints.iter().position(|old| old.url == ep.url) {
                    state.in_flight = Arc::clone(&old_endpoints.remove(i).in_flight);
                }
                Arc::new(state)
            })
            .collect();

        let lb = Arc::new(LoadBalancer::new(config.lb_policy, endpoints));
        let old_limiter = prev.and_then(|old| old.concurrency_limiter.as_ref());
        let concurrency_limiter = config.concurrency_limit.clone().map(|c| {
            Arc::new(match old_limiter {
                Some(old) => AdaptiveConcurrencyLimiter::replacing(c, old),
                None => AdaptiveConcurrencyLimiter::new(c),
            })
        });

        if let Some(old) = prev {
            lb.merge_previous(&old.lb, config.health_check.is_some());
        }

        let (client, upgrade_client) = build_clients(&config, spiffe_source)?;
        Ok(Self {
            config,
            lb,
            concurrency_limiter,
            client,
            upgrade_client,
        })
    }

    /// The same cluster, with its TLS files read again. `None` if it has none.
    pub fn with_renewed_tls(
        &self,
        spiffe_source: Option<&SpiffeSource>,
    ) -> Result<Option<Self>, ProxyError> {
        if tls_files(&self.config).next().is_none() {
            return Ok(None);
        }
        let (client, upgrade_client) = build_clients(&self.config, spiffe_source)?;
        Ok(Some(Self {
            config: self.config.clone(),
            lb: Arc::clone(&self.lb),
            concurrency_limiter: self.concurrency_limiter.clone(),
            client,
            upgrade_client,
        }))
    }

    pub fn spawn_health_checker(&self, cancel: CancellationToken) {
        let Some(hc) = self.config.health_check.clone() else {
            return;
        };
        // One task per endpoint, so a slow endpoint cannot delay checks on the others.
        for ep in self.lb.endpoints() {
            tokio::spawn(check_endpoint(
                hc.clone(),
                Arc::clone(ep),
                self.client.clone(),
                self.config.name.clone(),
                cancel.clone(),
            ));
        }
    }
}

/// The files that a cluster's TLS settings refer to.
pub fn tls_files(config: &ClusterConfig) -> impl Iterator<Item = &PathBuf> {
    config.tls.iter().flat_map(|tls| {
        [&tls.ca_path, &tls.client_cert_path, &tls.client_key_path]
            .into_iter()
            .flatten()
    })
}

/// The clients for requests and for WebSocket handshakes.
fn build_clients(
    config: &ClusterConfig,
    spiffe_source: Option<&SpiffeSource>,
) -> Result<(UpstreamClient, UpstreamClient), ProxyError> {
    let tls_cfg = build_upstream_client_config(config.tls.as_ref(), spiffe_source)?;
    let mut http_connector = HttpConnector::new();
    http_connector.enforce_http(false);
    http_connector.set_connect_timeout(Some(Duration::from_millis(config.connect_timeout_ms)));
    http_connector.set_nodelay(true);

    let sni = match config.tls.as_ref().and_then(|t| t.sni.as_ref()) {
        Some(sni) => Some(ServerName::try_from(sni.clone()).map_err(|e| {
            ProxyError::Tls(format!(
                "cluster '{}' has invalid tls.sni '{sni}': {e}",
                config.name
            ))
        })?),
        None => None,
    };
    let https_builder = || {
        let builder = HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg.clone())
            .https_or_http();
        match &sni {
            Some(name) => {
                builder.with_server_name_resolver(FixedServerNameResolver::new(name.clone()))
            }
            None => builder,
        }
    };
    let https_connector = https_builder()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http_connector.clone());
    let upgrade_connector = https_builder()
        .enable_http1()
        .wrap_connector(http_connector);

    let mut builder = Client::builder(TokioExecutor::new());
    builder.pool_idle_timeout(Duration::from_secs(60));
    if config.http2_prior_knowledge {
        builder.http2_only(true);
    }
    let client = builder.build(https_connector);
    let upgrade_client = Client::builder(TokioExecutor::new()).build(upgrade_connector);

    Ok((client, upgrade_client))
}

async fn check_endpoint(
    hc: HealthCheckConfig,
    ep: Arc<EndpointState>,
    client: UpstreamClient,
    cluster_name: String,
    cancel: CancellationToken,
) {
    let interval = Duration::from_millis(hc.interval_ms.max(200));
    let timeout = Duration::from_millis(hc.timeout_ms.max(100));
    let target = format!(
        "{}/{}",
        ep.url.trim_end_matches('/'),
        hc.path.strip_prefix('/').unwrap_or(&hc.path)
    );
    let Ok(uri) = target.parse::<Uri>() else {
        return;
    };
    let (mut ok_streak, mut fail_streak) = (0u32, 0u32);

    loop {
        let req = Request::builder()
            .method("GET")
            .uri(uri.clone())
            .body(full(Bytes::new()));
        let ok = match req {
            Ok(r) => fetch(&client, r, timeout, MAX_HEALTH_BODY_BYTES)
                .await
                .is_ok_and(|(parts, _)| parts.status.is_success()),
            Err(_) => false,
        };

        if ok {
            ok_streak = ok_streak.saturating_add(1);
            fail_streak = 0;
            if !ep.is_healthy() && ok_streak >= hc.healthy_threshold.max(1) {
                ep.set_healthy(true);
                debug!(cluster = %cluster_name, endpoint = %ep.public_url, "endpoint marked healthy");
            }
        } else {
            fail_streak = fail_streak.saturating_add(1);
            ok_streak = 0;
            if ep.is_healthy() && fail_streak >= hc.unhealthy_threshold.max(1) {
                ep.set_healthy(false);
                warn!(cluster = %cluster_name, endpoint = %ep.public_url, "endpoint marked unhealthy");
            }
        }

        tokio::select! {
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(interval) => {}
        }
    }
}
