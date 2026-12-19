use crate::error::ProxyError;
use crate::tls::build_upstream_client_config;
use aegis_config::ClusterConfig;
use aegis_traffic::{AdaptiveConcurrencyLimiter, EndpointState, LoadBalancer};
use bytes::Bytes;
use http::{Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

pub type UpstreamClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

pub struct ClusterRuntime {
    pub config: ClusterConfig,
    pub lb: Arc<LoadBalancer>,
    pub concurrency_limiter: Option<Arc<AdaptiveConcurrencyLimiter>>,
    pub client: UpstreamClient,
}

impl ClusterRuntime {
    pub fn build(config: ClusterConfig, prev: Option<&ClusterRuntime>) -> Result<Self, ProxyError> {
        let decay = Duration::from_millis(config.ewma_decay_ms.max(100));
        let endpoints: Vec<Arc<EndpointState>> = config
            .endpoints
            .iter()
            .map(|ep| {
                Arc::new(EndpointState::new(
                    ep.url.clone(),
                    ep.weight,
                    decay,
                    config.circuit_breaker.as_ref(),
                ))
            })
            .collect();

        let lb = Arc::new(LoadBalancer::new(config.lb_policy, endpoints));
        let concurrency_limiter = config
            .concurrency_limit
            .clone()
            .map(|c| Arc::new(AdaptiveConcurrencyLimiter::new(c)));

        if let Some(old) = prev {
            lb.merge_previous(&old.lb);
            if let (Some(new_lim), Some(old_lim)) =
                (&concurrency_limiter, &old.concurrency_limiter)
            {
                new_lim.copy_state_from(old_lim);
            }
        }

        let tls_cfg = build_upstream_client_config(config.tls.as_ref())?;
        let mut http_connector = HttpConnector::new();
        http_connector.enforce_http(false);
        http_connector.set_connect_timeout(Some(Duration::from_millis(config.connect_timeout_ms)));
        http_connector.set_nodelay(true);

        let https_connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http_connector);

        let mut builder = Client::builder(TokioExecutor::new());
        builder.pool_idle_timeout(Duration::from_secs(60));
        if config.http2_prior_knowledge {
            builder.http2_only(true);
        }
        let client = builder.build(https_connector);

        Ok(Self {
            config,
            lb,
            concurrency_limiter,
            client,
        })
    }

    pub fn spawn_health_checker(&self, cancel: CancellationToken) {
        let Some(hc) = self.config.health_check.clone() else {
            return;
        };
        let lb = Arc::clone(&self.lb);
        let client = self.client.clone();
        let cluster_name = self.config.name.clone();

        tokio::spawn(async move {
            let interval = Duration::from_millis(hc.interval_ms.max(200));
            let timeout = Duration::from_millis(hc.timeout_ms.max(100));
            let mut streaks: HashMap<String, (u32, u32)> = HashMap::new(); // (ok, fail)

            loop {
                for ep in lb.endpoints() {
                    let target = format!(
                        "{}{}",
                        ep.url.trim_end_matches('/'),
                        if hc.path.starts_with('/') {
                            hc.path.clone()
                        } else {
                            format!("/{}", hc.path)
                        }
                    );
                    let Ok(uri) = target.parse::<Uri>() else {
                        continue;
                    };
                    let req = Request::builder()
                        .method("GET")
                        .uri(uri)
                        .body(Full::new(Bytes::new()));
                    let ok = match req {
                        Ok(r) => match tokio::time::timeout(timeout, client.request(r)).await {
                            Ok(Ok(resp)) => {
                                let healthy = resp.status().is_success();
                                let _ = resp.into_body().collect().await;
                                healthy
                            }
                            _ => false,
                        },
                        Err(_) => false,
                    };

                    let entry = streaks.entry(ep.url.clone()).or_insert((0, 0));
                    if ok {
                        entry.0 += 1;
                        entry.1 = 0;
                        if !ep.is_healthy() && entry.0 >= hc.healthy_threshold.max(1) {
                            ep.set_healthy(true);
                            debug!(cluster = %cluster_name, endpoint = %ep.url, "endpoint marked healthy");
                        }
                    } else {
                        entry.1 += 1;
                        entry.0 = 0;
                        if ep.is_healthy() && entry.1 >= hc.unhealthy_threshold.max(1) {
                            ep.set_healthy(false);
                            warn!(cluster = %cluster_name, endpoint = %ep.url, "endpoint marked unhealthy");
                        }
                    }
                }

                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(interval) => {}
                }
            }
        });
    }
}
