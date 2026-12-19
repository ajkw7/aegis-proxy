use crate::admin::bind_and_serve_admin;
use crate::error::ProxyError;
use crate::pipeline::{ProxyEngine, RuntimeState};
use crate::router::Router;
use crate::server_h3::bind_and_serve_http3;
use crate::server_http::{bind_and_serve_https, bind_and_serve_http};
use crate::tls::{DynamicTlsManager, install_crypto_provider};
use crate::upstream::ClusterRuntime;
use aegis_config::{
    ConfigWatcher, ProxyConfig, RateLimitBackendConfig, ReloadTrigger, load_config_from_path,
};
use aegis_traffic::{
    LocalGcraLimiter, MetricsRegistry, PeerSyncLimiter, RateLimiter, RedisRateLimiter,
};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

#[derive(Debug, Clone, Default)]
pub struct BoundAddrs {
    pub http: Option<SocketAddr>,
    pub https: Option<SocketAddr>,
    pub http3: Option<SocketAddr>,
    pub admin: Option<SocketAddr>,
}

pub struct ProxyRuntime {
    config_path: Option<PathBuf>,
    pub state: Arc<ArcSwap<RuntimeState>>,
    pub metrics: Arc<MetricsRegistry>,
    tls_manager: Option<Arc<DynamicTlsManager>>,
    quic_endpoint: parking_lot::Mutex<Option<quinn::Endpoint>>,
    reload_lock: Mutex<()>,
    pub shutdown: CancellationToken,
    pub bound_addrs: BoundAddrs,
    _watcher: parking_lot::Mutex<Option<ConfigWatcher>>,
}

impl ProxyRuntime {
    pub async fn start(
        config: ProxyConfig,
        config_path: Option<PathBuf>,
    ) -> Result<Arc<Self>, ProxyError> {
        install_crypto_provider();
        config.validate()?;

        let metrics = Arc::new(MetricsRegistry::new());
        let shutdown = CancellationToken::new();

        let tls_manager = match &config.tls {
            Some(tls_cfg) => Some(Arc::new(DynamicTlsManager::from_config(tls_cfg)?)),
            None => None,
        };

        let rate_limiter = build_rate_limiter(&config)?;
        let initial_state = build_runtime_state(
            1,
            config.clone(),
            None,
            rate_limiter,
            tls_manager.as_ref().is_none_or(|m| m.forward_client_cert_headers()),
            config.listeners.alt_svc_port,
        )?;
        let state = Arc::new(ArcSwap::from_pointee(initial_state));
        let engine = Arc::new(ProxyEngine::new(Arc::clone(&state), Arc::clone(&metrics)));

        let max_body_bytes = config.listeners.max_body_bytes;
        let mut bound_addrs = BoundAddrs::default();

        if let Some(http_addr) = &config.listeners.http_addr {
            let addr = bind_and_serve_http(
                http_addr,
                Arc::clone(&engine),
                max_body_bytes,
                shutdown.clone(),
            )
            .await?;
            info!(%addr, "HTTP/1.1 + h2c listener started");
            bound_addrs.http = Some(addr);
        }

        if let Some(https_addr) = &config.listeners.https_addr {
            let tm = tls_manager.as_ref().ok_or_else(|| {
                ProxyError::Tls("TLS config missing for https_addr".to_string())
            })?;
            let addr = bind_and_serve_https(
                https_addr,
                tm.build_tcp_server_config()?,
                Arc::clone(&engine),
                max_body_bytes,
                shutdown.clone(),
            )
            .await?;
            info!(%addr, "HTTPS (HTTP/1.1 + HTTP/2) listener started");
            bound_addrs.https = Some(addr);
        }

        let mut quic_ep = None;
        if let Some(http3_addr) = &config.listeners.http3_addr {
            let tm = tls_manager.as_ref().ok_or_else(|| {
                ProxyError::Tls("TLS config missing for http3_addr".to_string())
            })?;
            let quic_cfg = tm.build_quic_server_config()?;
            let (addr, ep) = bind_and_serve_http3(
                http3_addr,
                quic_cfg,
                Arc::clone(&engine),
                max_body_bytes,
                shutdown.clone(),
            )
            .await?;
            info!(%addr, "HTTP/3 (QUIC) listener started");
            bound_addrs.http3 = Some(addr);
            quic_ep = Some(ep);
        }

        // Update Alt-Svc port automatically to the bound HTTP/3 port if not explicitly overridden.
        if config.listeners.alt_svc_port.is_none()
            && let Some(h3_addr) = bound_addrs.http3
        {
            let cur = state.load_full();
            let mut next_cfg = cur.config.clone();
            next_cfg.listeners.alt_svc_port = Some(h3_addr.port());
            let updated = RuntimeState {
                generation: cur.generation,
                config: next_cfg,
                router: Router::compile(&cur.config.routes, Some(&cur.router))?,
                clusters: cur.clusters.clone(),
                rate_limiter: Arc::clone(&cur.rate_limiter),
                forward_client_cert_headers: cur.forward_client_cert_headers,
                alt_svc_port: Some(h3_addr.port()),
                health_cancel: cur.health_cancel.clone(),
            };
            state.store(Arc::new(updated));
        }

        let runtime = Arc::new(Self {
            config_path: config_path.clone(),
            state,
            metrics,
            tls_manager,
            quic_endpoint: parking_lot::Mutex::new(quic_ep),
            reload_lock: Mutex::new(()),
            shutdown: shutdown.clone(),
            bound_addrs: bound_addrs.clone(),
            _watcher: parking_lot::Mutex::new(None),
        });

        let mut rt_admin_addr = None;
        if let Some(admin_addr) = &config.listeners.admin_addr {
            let addr = bind_and_serve_admin(admin_addr, Arc::clone(&runtime), shutdown.clone())
                .await?;
            info!(%addr, "Admin API listener started");
            rt_admin_addr = Some(addr);
        }

        // Spawn active health checkers for initial clusters.
        {
            let cur = runtime.state.load_full();
            for cluster in cur.clusters.values() {
                cluster.spawn_health_checker(cur.health_cancel.clone());
            }
        }

        // Spawn peer rate-limit sync background loop when PeerSync backend is active.
        spawn_peer_sync_loop(Arc::clone(&runtime), shutdown.clone());

        // Start file watcher for zero-downtime config and TLS hot-reload.
        if let Some(cfg_path) = config_path {
            let mut tls_paths = Vec::new();
            if let Some(t) = &config.tls {
                tls_paths.push(t.cert_path.clone());
                tls_paths.push(t.key_path.clone());
                if let Some(ca) = &t.client_ca_path {
                    tls_paths.push(ca.clone());
                }
            }
            match ConfigWatcher::start(&cfg_path, &tls_paths, Duration::from_millis(120)) {
                Ok((watcher, mut rx)) => {
                    *runtime._watcher.lock() = Some(watcher);
                    let rt_watch = Arc::clone(&runtime);
                    let cancel_watch = shutdown.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                () = cancel_watch.cancelled() => return,
                                trig = rx.recv() => match trig {
                                    Some(ReloadTrigger::ConfigFileChanged) => {
                                        if let Err(err) = rt_watch.reload_from_disk().await {
                                            rt_watch.metrics.config_reload_errors_total.fetch_add(1, Ordering::Relaxed);
                                            warn!(error = %err, "auto-reload of config failed; keeping active config");
                                        }
                                    }
                                    Some(ReloadTrigger::TlsFileChanged) => {
                                        if let Err(err) = rt_watch.reload_tls_only().await {
                                            rt_watch.metrics.config_reload_errors_total.fetch_add(1, Ordering::Relaxed);
                                            warn!(error = %err, "auto-reload of TLS credentials failed; keeping active certs");
                                        }
                                    }
                                    None => return,
                                }
                            }
                        }
                    });
                }
                Err(err) => {
                    warn!(error = %err, "failed to start config file watcher");
                }
            }
        }

        // Return a runtime with final bound admin address if assigned.
        if rt_admin_addr != runtime.bound_addrs.admin {
            let final_rt = Arc::new(Self {
                config_path: runtime.config_path.clone(),
                state: Arc::clone(&runtime.state),
                metrics: Arc::clone(&runtime.metrics),
                tls_manager: runtime.tls_manager.clone(),
                quic_endpoint: parking_lot::Mutex::new(runtime.quic_endpoint.lock().clone()),
                reload_lock: Mutex::new(()),
                shutdown: runtime.shutdown.clone(),
                bound_addrs: BoundAddrs {
                    admin: rt_admin_addr,
                    ..runtime.bound_addrs.clone()
                },
                _watcher: parking_lot::Mutex::new(runtime._watcher.lock().take()),
            });
            return Ok(final_rt);
        }

        Ok(runtime)
    }

    pub async fn reload_from_disk(&self) -> Result<u64, ProxyError> {
        let path = self.config_path.as_ref().ok_or_else(|| {
            ProxyError::Runtime("no config_path configured for disk reload".to_string())
        })?;
        let new_cfg = load_config_from_path(path)?;
        self.reload_config(new_cfg).await
    }

    pub async fn reload_tls_only(&self) -> Result<(), ProxyError> {
        let _guard = self.reload_lock.lock().await;
        let cur = self.state.load_full();
        if let (Some(tm), Some(tls_cfg)) = (&self.tls_manager, &cur.config.tls) {
            let new_quic = tm.reload(tls_cfg)?;
            if let Some(ep) = self.quic_endpoint.lock().as_ref() {
                ep.set_server_config(Some(new_quic));
            }
            self.metrics
                .config_reload_total
                .fetch_add(1, Ordering::Relaxed);
            info!("TLS/mTLS credentials hot-reloaded without downtime");
        }
        Ok(())
    }

    pub async fn reload_config(&self, mut new_config: ProxyConfig) -> Result<u64, ProxyError> {
        let _guard = self.reload_lock.lock().await;
        new_config.validate()?;

        let old = self.state.load_full();
        if new_config.listeners.alt_svc_port.is_none() {
            new_config.listeners.alt_svc_port = old.alt_svc_port;
        }

        // Validate and hot-swap TLS/mTLS credentials before swapping routing state.
        let forward_cert_headers = if let (Some(tm), Some(tls_cfg)) = (&self.tls_manager, &new_config.tls) {
            let new_quic = tm.reload(tls_cfg)?;
            if let Some(ep) = self.quic_endpoint.lock().as_ref() {
                ep.set_server_config(Some(new_quic));
            }
            tls_cfg.forward_client_cert_headers
        } else {
            old.forward_client_cert_headers
        };

        // Preserve existing PeerSyncLimiter when staying on PeerSync so live window counters
        // are not reset during a route/cluster reload.
        let rate_limiter = match (
            &old.config.rate_limit,
            &new_config.rate_limit,
            old.rate_limiter.as_peer_sync(),
        ) {
            (Some(_), Some(new_rl), Some(_))
                if matches!(new_rl.backend, RateLimitBackendConfig::PeerSync { .. }) =>
            {
                Arc::clone(&old.rate_limiter)
            }
            _ => build_rate_limiter(&new_config)?,
        };

        let next_gen = old.generation + 1;
        let new_state = build_runtime_state(
            next_gen,
            new_config,
            Some(&old),
            rate_limiter,
            forward_cert_headers,
            old.alt_svc_port,
        )?;

        for cluster in new_state.clusters.values() {
            cluster.spawn_health_checker(new_state.health_cancel.clone());
        }

        self.state.store(Arc::new(new_state));
        old.health_cancel.cancel();

        self.metrics
            .config_generation
            .store(next_gen, Ordering::Release);
        self.metrics
            .config_reload_total
            .fetch_add(1, Ordering::Relaxed);
        info!(generation = next_gen, "zero-downtime config reload completed");
        Ok(next_gen)
    }

    pub fn trigger_shutdown(&self) {
        self.shutdown.cancel();
        if let Some(ep) = self.quic_endpoint.lock().as_ref() {
            ep.close(0u32.into(), b"shutdown");
        }
    }
}

fn build_rate_limiter(config: &ProxyConfig) -> Result<Arc<dyn RateLimiter>, ProxyError> {
    let Some(rl_cfg) = &config.rate_limit else {
        return Ok(Arc::new(LocalGcraLimiter::new()));
    };
    match &rl_cfg.backend {
        RateLimitBackendConfig::Local => Ok(Arc::new(LocalGcraLimiter::new())),
        RateLimitBackendConfig::PeerSync { window_ms, .. } => {
            Ok(Arc::new(PeerSyncLimiter::new(config.node_id.clone(), *window_ms)))
        }
        RateLimitBackendConfig::Redis {
            url,
            key_prefix,
            fail_open,
        } => {
            let limiter = RedisRateLimiter::new(url, key_prefix.clone(), *fail_open)
                .map_err(|e| ProxyError::Runtime(format!("invalid Redis config: {e}")))?;
            Ok(Arc::new(limiter))
        }
    }
}

fn build_runtime_state(
    generation: u64,
    config: ProxyConfig,
    prev: Option<&RuntimeState>,
    rate_limiter: Arc<dyn RateLimiter>,
    forward_client_cert_headers: bool,
    alt_svc_port: Option<u16>,
) -> Result<RuntimeState, ProxyError> {
    let mut clusters = HashMap::with_capacity(config.clusters.len());
    for cluster_cfg in &config.clusters {
        let prev_cluster = prev.and_then(|p| p.clusters.get(&cluster_cfg.name).map(AsRef::as_ref));
        let runtime = ClusterRuntime::build(cluster_cfg.clone(), prev_cluster)?;
        clusters.insert(cluster_cfg.name.clone(), Arc::new(runtime));
    }
    let router = Router::compile(&config.routes, prev.map(|p| &p.router))?;
    Ok(RuntimeState {
        generation,
        config,
        router,
        clusters,
        rate_limiter,
        forward_client_cert_headers,
        alt_svc_port,
        health_cancel: CancellationToken::new(),
    })
}

fn spawn_peer_sync_loop(runtime: Arc<ProxyRuntime>, cancel: CancellationToken) {
    tokio::spawn(async move {
        let client: Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();

        let mut gc_counter: u64 = 0;
        loop {
            let state = runtime.state.load_full();
            let Some(rl_cfg) = &state.config.rate_limit else {
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(Duration::from_millis(500)) => continue,
                }
            };
            let RateLimitBackendConfig::PeerSync {
                ref peers,
                sync_interval_ms,
                ref auth_token,
                ..
            } = rl_cfg.backend
            else {
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(Duration::from_millis(500)) => continue,
                }
            };

            let Some(peer_limiter) = state.rate_limiter.as_peer_sync() else {
                return;
            };
            let notify = peer_limiter.notify_handle();
            let interval = Duration::from_millis(sync_interval_ms.max(10));

            let payload = if gc_counter.is_multiple_of(10) {
                peer_limiter.export_full_payload()
            } else {
                peer_limiter.export_dirty_payload()
            };
            gc_counter = gc_counter.wrapping_add(1);
            if gc_counter.is_multiple_of(50) {
                peer_limiter.gc_expired();
            }

            if let Some(payload) = payload
                && !peers.is_empty()
                && let Ok(body_vec) = serde_json::to_vec(&payload)
            {
                let body = Bytes::from(body_vec);
                for peer in peers {
                    let url = format!("{}/internal/ratelimit/sync", peer.trim_end_matches('/'));
                    let mut req_b = Request::builder()
                        .method("POST")
                        .uri(&url)
                        .header(header::CONTENT_TYPE, "application/json");
                    if let Some(tok) = auth_token {
                        req_b = req_b.header(header::AUTHORIZATION, format!("Bearer {tok}"));
                    }
                    if let Ok(req) = req_b.body(Full::new(body.clone())) {
                        let client = client.clone();
                        tokio::spawn(async move {
                            if let Ok(Ok(resp)) =
                                tokio::time::timeout(Duration::from_millis(250), client.request(req))
                                    .await
                            {
                                let _ = resp.into_body().collect().await;
                            }
                        });
                    }
                }
            }

            tokio::select! {
                () = cancel.cancelled() => return,
                () = notify.notified() => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                () = tokio::time::sleep(interval) => {}
            }
        }
    });
}
