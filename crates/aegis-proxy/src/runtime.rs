use crate::admin::serve_admin;
use crate::connection::ServerContext;
use crate::error::ProxyError;
use crate::pipeline::{ProxyEngine, RuntimeState};
use crate::router::Router;
use crate::server_h3::bind_and_serve_http3;
use crate::server_http::{bind_and_serve_http, bind_and_serve_https};
use crate::spiffe::SpiffeSource;
use crate::tls::{
    DynamicTlsManager, PreparedTls, build_upstream_client_config, install_crypto_provider,
};
use crate::upstream::{ClusterRuntime, tls_files};
use aegis_config::{
    ConfigError, ConfigWatcher, GatewayControllerConfig, ListenersConfig, ProxyConfig,
    RateLimitBackendConfig, ReloadTrigger, UpstreamTlsConfig, load_config_from_path, redacted_url,
};
use aegis_gateway::{GatewayCertificate, GatewayController, GatewayHooks, GatewayOverlay};
use aegis_traffic::{
    LocalGcraLimiter, MetricsRegistry, PeerSyncLimiter, RateLimiter, RedisRateLimiter,
};
use aegis_wasm::WasmFilterRegistry;
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Full};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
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

/// What the active config is made of, each part as it was last accepted.
struct ConfigSources {
    /// From the config file or the admin API.
    base: ProxyConfig,
    /// From the Kubernetes cluster.
    gateway: GatewayOverlay,
}

pub struct ProxyRuntime {
    config_path: Option<PathBuf>,
    pub state: Arc<ArcSwap<RuntimeState>>,
    pub metrics: Arc<MetricsRegistry>,
    tls_manager: Option<Arc<DynamicTlsManager>>,
    spiffe_source: Option<Arc<SpiffeSource>>,
    quic_endpoint: parking_lot::Mutex<Option<quinn::Endpoint>>,
    /// Held for the whole of a reload, so that there is one at a time.
    sources: Mutex<ConfigSources>,
    /// Cancelled when draining starts.
    pub shutdown: CancellationToken,
    /// Cancelled when draining is over and all listeners are closed.
    stopped: CancellationToken,
    pub bound_addrs: BoundAddrs,
    watcher: parking_lot::Mutex<Option<ConfigWatcher>>,
    server: ServerContext,
    /// As they were at startup, when the listeners were opened.
    listeners: ListenersConfig,
    /// As it was at startup, when the controller was started.
    gateway: Option<GatewayControllerConfig>,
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

        let (spiffe_source, spiffe_gen_rx) = if uses_spiffe(&config) {
            let spiffe_cfg = config.spiffe.as_ref().ok_or_else(|| {
                ProxyError::Tls("[spiffe] section required when spiffe = true".to_string())
            })?;
            let (src, rx) =
                SpiffeSource::connect_and_start(spiffe_cfg, Arc::clone(&metrics), shutdown.clone())
                    .await?;
            (Some(src), Some(rx))
        } else {
            (None, None)
        };
        let spiffe_snap = spiffe_source.as_ref().map(|s| s.snapshot());

        let tls_manager = match &config.tls {
            Some(tls_cfg) => Some(Arc::new(DynamicTlsManager::from_config(
                tls_cfg,
                spiffe_snap.as_deref(),
            )?)),
            None => None,
        };

        let rate_limiter = build_rate_limiter(&config)?;
        let base_dir = config_path.as_deref().and_then(Path::parent);
        let initial_state = build_runtime_state(
            1,
            config.clone(),
            None,
            rate_limiter,
            base_dir,
            tls_manager
                .as_ref()
                .is_none_or(|m| m.forward_client_cert_headers()),
            config.listeners.alt_svc_port,
            spiffe_source.as_deref(),
        )?;
        let state = Arc::new(ArcSwap::from_pointee(initial_state));
        let engine = Arc::new(ProxyEngine::new(Arc::clone(&state), Arc::clone(&metrics)));

        let ctx = ServerContext::new(
            config.listeners.max_body_bytes,
            config.listeners.drain_timeout_ms,
            &config.listeners.limits,
            shutdown.clone(),
        );
        let mut bound_addrs = BoundAddrs::default();

        if let Some(http_addr) = &config.listeners.http_addr {
            let addr = bind_and_serve_http(http_addr, Arc::clone(&engine), ctx.clone()).await?;
            info!(%addr, "HTTP/1.1 + h2c listener started");
            bound_addrs.http = Some(addr);
        }

        if let Some(https_addr) = &config.listeners.https_addr {
            let tm = tls_manager
                .as_ref()
                .ok_or_else(|| ProxyError::Tls("TLS config missing for https_addr".to_string()))?;
            let addr =
                bind_and_serve_https(https_addr, Arc::clone(tm), Arc::clone(&engine), ctx.clone())
                    .await?;
            info!(%addr, "HTTPS (HTTP/1.1 + HTTP/2) listener started");
            bound_addrs.https = Some(addr);
        }

        let mut quic_ep = None;
        if let Some(http3_addr) = &config.listeners.http3_addr {
            let tm = tls_manager
                .as_ref()
                .ok_or_else(|| ProxyError::Tls("TLS config missing for http3_addr".to_string()))?;
            let (addr, ep) =
                bind_and_serve_http3(http3_addr, Arc::clone(tm), Arc::clone(&engine), ctx.clone())
                    .await?;
            info!(%addr, "HTTP/3 (QUIC) listener started");
            bound_addrs.http3 = Some(addr);
            quic_ep = Some(ep);
        }

        // Update Alt-Svc port automatically to the bound HTTP/3 port if not explicitly overridden.
        if config.listeners.alt_svc_port.is_none()
            && let Some(h3_addr) = bound_addrs.http3
        {
            let mut updated = RuntimeState::clone(&state.load());
            updated.config.listeners.alt_svc_port = Some(h3_addr.port());
            updated.alt_svc_port = Some(h3_addr.port());
            state.store(Arc::new(updated));
        }

        let mut admin_listener = None;
        if let Some(admin_addr) = &config.listeners.admin_addr {
            let listener = TcpListener::bind(admin_addr).await?;
            let addr = listener.local_addr()?;
            require_admin_tokens(&config, Some(addr))?;
            bound_addrs.admin = Some(addr);
            admin_listener = Some(listener);
        }

        let runtime = Arc::new(Self {
            config_path: config_path.clone(),
            state,
            metrics,
            tls_manager,
            spiffe_source,
            quic_endpoint: parking_lot::Mutex::new(quic_ep),
            sources: Mutex::new(ConfigSources {
                base: config.clone(),
                gateway: GatewayOverlay::default(),
            }),
            shutdown: shutdown.clone(),
            stopped: CancellationToken::new(),
            bound_addrs,
            watcher: parking_lot::Mutex::new(None),
            server: ctx,
            listeners: config.listeners.clone(),
            gateway: config.gateway.clone(),
        });

        if let Some(listener) = admin_listener {
            // Stays up while draining so that /readyz can report it.
            serve_admin(listener, Arc::clone(&runtime), runtime.stopped.clone());
            info!(addr = ?runtime.bound_addrs.admin, "Admin API listener started");
        }
        tokio::spawn(drain_on_shutdown(Arc::clone(&runtime)));

        // Spawn active health checkers for initial clusters.
        {
            let cur = runtime.state.load_full();
            for cluster in cur.clusters.values() {
                cluster.spawn_health_checker(cur.health_cancel.clone());
            }
        }

        // Spawn peer rate-limit sync background loop when PeerSync backend is active.
        spawn_peer_sync_loop(Arc::clone(&runtime), shutdown.clone())?;

        // Spawn Kubernetes Gateway API v1 controller when [gateway] is enabled.
        if let Some(gateway_cfg) = config.gateway.clone()
            && gateway_cfg.enabled
        {
            let hooks = Arc::new(RuntimeGatewayHooks {
                runtime: Arc::clone(&runtime),
            });
            let controller = GatewayController::new(gateway_cfg, config, hooks, shutdown.clone())?;
            tokio::spawn(controller.run());
            info!("Kubernetes Gateway API v1 controller started");
        }

        // Apply rotated SPIFFE X.509-SVIDs and trust bundles to downstream TCP/QUIC listeners.
        if let Some(mut rx) = spiffe_gen_rx {
            let rt_spiffe = Arc::clone(&runtime);
            let cancel_spiffe = shutdown.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = cancel_spiffe.cancelled() => return,
                        changed = rx.changed() => {
                            if changed.is_err() {
                                return;
                            }
                            if let Err(err) = rt_spiffe.reload_spiffe_downstream().await {
                                rt_spiffe.metrics.spiffe_errors_total.fetch_add(1, Ordering::Relaxed);
                                warn!(error = %err, "failed to apply rotated SPIFFE credentials to downstream TLS");
                            }
                        }
                    }
                }
            });
        }

        // Start file watcher for zero-downtime config and TLS hot-reload.
        if let Some(cfg_path) = config_path {
            // The admin API may have reloaded the config already.
            let _guard = runtime.sources.lock().await;
            let (tls_paths, wasm_paths) =
                referenced_files(&[&runtime.state.load().config], cfg_path.parent());
            match ConfigWatcher::start(
                &cfg_path,
                &tls_paths,
                &wasm_paths,
                Duration::from_millis(120),
            ) {
                Ok((watcher, mut rx)) => {
                    *runtime.watcher.lock() = Some(watcher);
                    let rt_watch = Arc::clone(&runtime);
                    let cancel_watch = shutdown.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                () = cancel_watch.cancelled() => return,
                                trig = rx.recv() => match trig {
                                    Some(ReloadTrigger::ConfigFileChanged | ReloadTrigger::WasmFileChanged) => {
                                        if let Err(err) = rt_watch.reload_from_disk().await {
                                            rt_watch.metrics.config_reload_errors_total.fetch_add(1, Ordering::Relaxed);
                                            warn!(error = %err, "auto-reload of config/WASM failed; keeping active state");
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

        Ok(runtime)
    }

    pub(crate) fn admin_on_loopback(&self) -> bool {
        self.bound_addrs.admin.is_some_and(|a| a.ip().is_loopback())
    }

    pub async fn reload_from_disk(&self) -> Result<u64, ProxyError> {
        let path = self.config_path.as_ref().ok_or_else(|| {
            ProxyError::Runtime("no config_path configured for disk reload".to_string())
        })?;
        let mut sources = self.sources.lock().await;
        // Not before it is this reload's turn, or an older version of the file could win.
        let new_cfg = load_config_from_path(path)?;
        self.replace_base(&mut sources, new_cfg)
    }

    pub async fn reload_spiffe_downstream(&self) -> Result<(), ProxyError> {
        let _guard = self.sources.lock().await;
        let cur = self.state.load_full();
        let (Some(tm), Some(tls_cfg), Some(src)) =
            (&self.tls_manager, &cur.config.tls, &self.spiffe_source)
        else {
            return Ok(());
        };
        if !tls_cfg.spiffe {
            return Ok(());
        }
        let snap = src.snapshot();
        let prepared = tm.prepare(tls_cfg, Some(&snap))?;
        self.commit_tls(tm, prepared);
        info!("SPIFFE downstream TLS credentials rotated without downtime");
        Ok(())
    }

    pub async fn reload_tls_only(&self) -> Result<(), ProxyError> {
        let _guard = self.sources.lock().await;
        let cur = self.state.load_full();
        let spiffe_snap = self.spiffe_source.as_ref().map(|s| s.snapshot());
        let mut prepared_tls = None;
        if let (Some(tm), Some(tls_cfg)) = (&self.tls_manager, &cur.config.tls) {
            prepared_tls = Some((tm, tm.prepare(tls_cfg, spiffe_snap.as_deref())?));
        }
        let mut clusters = cur.clusters.clone();
        let mut renewed = false;
        for cluster in clusters.values_mut() {
            if let Some(new) = cluster.with_renewed_tls(self.spiffe_source.as_deref())? {
                *cluster = Arc::new(new);
                renewed = true;
            }
        }
        if prepared_tls.is_none() && !renewed {
            return Ok(());
        }

        if let Some((tm, prepared)) = prepared_tls {
            self.commit_tls(tm, prepared);
        }
        if renewed {
            self.activate(RuntimeState {
                clusters,
                health_cancel: CancellationToken::new(),
                ..RuntimeState::clone(&cur)
            });
        }
        self.metrics
            .config_reload_total
            .fetch_add(1, Ordering::Relaxed);
        info!("TLS/mTLS credentials hot-reloaded without downtime");
        Ok(())
    }

    fn commit_tls(&self, tm: &DynamicTlsManager, prepared: PreparedTls) {
        if let Some(new_quic) = tm.commit(prepared)
            && let Some(ep) = self.quic_endpoint.lock().as_ref()
        {
            ep.set_server_config(Some(new_quic));
        }
    }

    /// Replaces the state, and the health checkers along with it.
    fn activate(&self, new: RuntimeState) {
        for cluster in new.clusters.values() {
            cluster.spawn_health_checker(new.health_cancel.clone());
        }
        self.state.swap(Arc::new(new)).health_cancel.cancel();
    }

    /// Watches the files that these configs refer to, and no others.
    fn watch_files_of(&self, configs: &[&ProxyConfig]) {
        if let Some(watcher) = self.watcher.lock().as_ref() {
            let base_dir = self.config_path.as_deref().and_then(Path::parent);
            let (tls_paths, wasm_paths) = referenced_files(configs, base_dir);
            watcher.watch_files(&tls_paths, &wasm_paths);
        }
    }

    /// Replaces the config, except for what comes from the Gateway API resources.
    pub async fn reload_config(&self, new_config: ProxyConfig) -> Result<u64, ProxyError> {
        let mut sources = self.sources.lock().await;
        self.replace_base(&mut sources, new_config)
    }

    fn replace_base(
        &self,
        sources: &mut ConfigSources,
        new_config: ProxyConfig,
    ) -> Result<u64, ProxyError> {
        new_config.validate()?;
        let generation = self.apply_sources(&new_config, &sources.gateway)?;
        if new_config.gateway != self.gateway {
            warn!("changes to the gateway section need a restart to apply");
        }
        sources.base = new_config;
        Ok(generation)
    }

    /// Replaces what comes from the Gateway API resources, and nothing else.
    async fn apply_gateway_overlay(&self, overlay: GatewayOverlay) -> Result<u64, ProxyError> {
        let mut sources = self.sources.lock().await;
        let generation = self.apply_sources(&sources.base, &overlay)?;
        sources.gateway = overlay;
        Ok(generation)
    }

    fn apply_sources(
        &self,
        base: &ProxyConfig,
        gateway: &GatewayOverlay,
    ) -> Result<u64, ProxyError> {
        let new_config = gateway.merged_into(base);
        new_config.validate()?;
        // Before the new files are read, so that no later change to them is missed.
        self.watch_files_of(&[&self.state.load().config, &new_config]);
        let res = self.apply_config(new_config, &gateway.certificates);
        self.watch_files_of(&[&self.state.load().config]);
        res
    }

    /// Everything that can fail runs before the first change to live state.
    fn apply_config(
        &self,
        mut new_config: ProxyConfig,
        gateway_certificates: &[GatewayCertificate],
    ) -> Result<u64, ProxyError> {
        // The admin listener keeps its original address, whatever the new config says.
        require_admin_tokens(&new_config, self.bound_addrs.admin)?;

        let old = self.state.load_full();
        // Without a setting of its own it is the port that is really in use.
        let alt_svc_port = new_config
            .listeners
            .alt_svc_port
            .or(self.bound_addrs.http3.map(|addr| addr.port()));
        new_config.listeners.alt_svc_port = alt_svc_port;

        let mut forward_cert_headers = old.forward_client_cert_headers;
        let spiffe_snap = self.spiffe_source.as_ref().map(|s| s.snapshot());
        let mut prepared_tls = None;
        if let (Some(tm), Some(tls_cfg)) = (&self.tls_manager, &new_config.tls) {
            prepared_tls = Some((tm, tm.prepare(tls_cfg, spiffe_snap.as_deref())?));
            forward_cert_headers = tls_cfg.forward_client_cert_headers;
        }

        // Preserve the existing in-memory limiter when the backend stays the same so live
        // counters are not reset during a route/cluster reload. Peer counts belong to
        // numbered windows, whose numbers mean nothing under another window length.
        let rate_limiter = match (
            &old.config.rate_limit,
            &new_config.rate_limit,
            old.rate_limiter.as_peer_sync(),
        ) {
            (Some(_), Some(new_rl), Some(peer_sync))
                if matches!(new_rl.backend, RateLimitBackendConfig::PeerSync { window_ms, .. }
                    if peer_sync.has_window(window_ms)) =>
            {
                Arc::clone(&old.rate_limiter)
            }
            _ if uses_local_limiter(&old.config) && uses_local_limiter(&new_config) => {
                Arc::clone(&old.rate_limiter)
            }
            _ => build_rate_limiter(&new_config)?,
        };

        let next_gen = old.generation + 1;
        let base_dir = self.config_path.as_deref().and_then(Path::parent);
        let new_state = build_runtime_state(
            next_gen,
            new_config,
            Some(&old),
            rate_limiter,
            base_dir,
            forward_cert_headers,
            alt_svc_port,
            self.spiffe_source.as_deref(),
        )?;

        if let Some((tm, prepared)) = prepared_tls {
            self.commit_tls(tm, prepared);
        }
        if let Some(tm) = &self.tls_manager {
            tm.set_gateway_certificates(gateway_certificates);
        }
        if let Some(peer_sync) = new_state.rate_limiter.as_peer_sync() {
            peer_sync.set_node_id(&new_state.config.node_id);
        }
        let listeners = &new_state.config.listeners;
        self.server.set_limits(
            listeners.max_body_bytes,
            listeners.drain_timeout_ms,
            &listeners.limits,
        );
        for name in moved_listeners(&self.listeners, listeners) {
            warn!("listeners.{name} differs from the address in use and needs a restart to apply");
        }
        self.activate(new_state);

        self.metrics
            .config_generation
            .store(next_gen, Ordering::Release);
        self.metrics
            .config_reload_total
            .fetch_add(1, Ordering::Relaxed);
        info!(
            generation = next_gen,
            "zero-downtime config reload completed"
        );
        Ok(next_gen)
    }

    /// Stops accepting connections and starts draining the open ones, for at most
    /// `listeners.drain_timeout_ms`. Returns at once; see [`Self::wait_stopped`].
    pub fn trigger_shutdown(&self) {
        self.shutdown.cancel();
    }

    /// Waits until a shutdown has drained or timed out.
    pub async fn wait_stopped(&self) {
        self.stopped.cancelled().await;
    }
}

/// Names of the listener addresses that are not those the proxy was started with.
fn moved_listeners(
    started: &ListenersConfig,
    new: &ListenersConfig,
) -> impl Iterator<Item = &'static str> {
    [
        ("http_addr", started.http_addr != new.http_addr),
        ("https_addr", started.https_addr != new.https_addr),
        ("http3_addr", started.http3_addr != new.http3_addr),
        ("admin_addr", started.admin_addr != new.admin_addr),
    ]
    .into_iter()
    .filter_map(|(name, moved)| moved.then_some(name))
}

async fn drain_on_shutdown(runtime: Arc<ProxyRuntime>) {
    let ctx = &runtime.server;
    ctx.drain.cancelled().await;
    let limit = Duration::from_millis(runtime.state.load().config.listeners.drain_timeout_ms);
    ctx.tasks.close();
    if tokio::time::timeout(limit, ctx.tasks.wait()).await.is_err() {
        warn!("drain timeout reached; closing the remaining connections");
        ctx.abort.cancel();
    }
    let endpoint = runtime.quic_endpoint.lock().clone();
    if let Some(ep) = endpoint {
        ep.close(0u32.into(), b"shutdown");
        // Give the close frames a moment to leave.
        let _ = tokio::time::timeout(Duration::from_millis(250), ep.wait_idle()).await;
    }
    runtime.stopped.cancel();
}

fn require_admin_tokens(
    config: &ProxyConfig,
    bound_admin: Option<SocketAddr>,
) -> Result<(), ProxyError> {
    match bound_admin {
        Some(addr) if !addr.ip().is_loopback() => match config.missing_admin_tokens() {
            Some(problem) => Err(ConfigError::Validation(vec![problem.to_string()]).into()),
            None => Ok(()),
        },
        _ => Ok(()),
    }
}

fn uses_local_limiter(config: &ProxyConfig) -> bool {
    config
        .rate_limit
        .as_ref()
        .is_none_or(|rl| matches!(rl.backend, RateLimitBackendConfig::Local {}))
}

fn build_rate_limiter(config: &ProxyConfig) -> Result<Arc<dyn RateLimiter>, ProxyError> {
    let Some(rl_cfg) = &config.rate_limit else {
        return Ok(Arc::new(LocalGcraLimiter::new()));
    };
    match &rl_cfg.backend {
        RateLimitBackendConfig::Local {} => Ok(Arc::new(LocalGcraLimiter::new())),
        RateLimitBackendConfig::PeerSync { window_ms, .. } => Ok(Arc::new(PeerSyncLimiter::new(
            config.node_id.clone(),
            *window_ms,
        ))),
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

fn uses_spiffe(config: &ProxyConfig) -> bool {
    config.tls.as_ref().is_some_and(|t| t.spiffe)
        || config
            .clusters
            .iter()
            .any(|c| c.tls.as_ref().is_some_and(|t| t.spiffe))
        || config.rate_limit.as_ref().is_some_and(|rl| {
            matches!(
                rl.backend,
                RateLimitBackendConfig::PeerSync { spiffe: true, .. }
            )
        })
}

/// The TLS and WASM files that the configs refer to.
fn referenced_files(
    configs: &[&ProxyConfig],
    base_dir: Option<&Path>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut tls_paths, mut wasm_paths) = (Vec::new(), Vec::new());
    for config in configs {
        if let Some(t) = &config.tls {
            tls_paths.extend(t.cert_path.clone());
            tls_paths.extend(t.key_path.clone());
            tls_paths.extend(t.client_ca_path.clone());
        }
        tls_paths.extend(config.clusters.iter().flat_map(tls_files).cloned());
        wasm_paths.extend(resolve_wasm_paths(config, base_dir));
    }
    (tls_paths, wasm_paths)
}

fn resolve_wasm_paths(config: &ProxyConfig, base_dir: Option<&Path>) -> Vec<PathBuf> {
    config
        .wasm_filters
        .iter()
        .map(|f| {
            if f.path.is_relative()
                && let Some(dir) = base_dir
            {
                dir.join(&f.path)
            } else {
                f.path.clone()
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_runtime_state(
    generation: u64,
    config: ProxyConfig,
    prev: Option<&RuntimeState>,
    rate_limiter: Arc<dyn RateLimiter>,
    base_dir: Option<&Path>,
    forward_client_cert_headers: bool,
    alt_svc_port: Option<u16>,
    spiffe_source: Option<&SpiffeSource>,
) -> Result<RuntimeState, ProxyError> {
    let mut clusters = HashMap::with_capacity(config.clusters.len());
    for cluster_cfg in &config.clusters {
        let prev_cluster = prev.and_then(|p| p.clusters.get(&cluster_cfg.name).map(AsRef::as_ref));
        let runtime = ClusterRuntime::build(cluster_cfg.clone(), prev_cluster, spiffe_source)?;
        clusters.insert(cluster_cfg.name.clone(), Arc::new(runtime));
    }
    let router = Router::compile(&config.routes, prev.map(|p| &p.router))?;
    let wasm_registry = Arc::new(WasmFilterRegistry::compile(&config.wasm_filters, base_dir)?);
    let trusted_proxies = config
        .listeners
        .trusted_proxies
        .iter()
        .map(|range| range.parse())
        .collect::<Result<_, String>>()
        .map_err(ProxyError::Runtime)?;
    Ok(RuntimeState {
        generation,
        config,
        router,
        clusters,
        rate_limiter,
        wasm_registry,
        trusted_proxies,
        forward_client_cert_headers,
        alt_svc_port,
        health_cancel: CancellationToken::new(),
    })
}

/// How often the log mentions that a peer cannot be reached.
const PEER_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// Whether counts reach a peer, as far as the log knows.
#[derive(Default)]
struct PeerStatus {
    failing: bool,
    last_warning: Option<Instant>,
}

impl PeerStatus {
    /// Whether to log this failure.
    fn failed(&mut self, now: Instant) -> bool {
        let due = self
            .last_warning
            .is_none_or(|last| now.duration_since(last) >= PEER_WARNING_INTERVAL);
        if due {
            self.failing = true;
            self.last_warning = Some(now);
        }
        due
    }

    /// Whether to log that the peer is back.
    fn reached(&mut self) -> bool {
        std::mem::take(&mut self.failing)
    }
}

type PeerSyncClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

fn build_peer_sync_client(
    tls: Option<&UpstreamTlsConfig>,
    spiffe_source: Option<&SpiffeSource>,
) -> Result<PeerSyncClient, ProxyError> {
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(build_upstream_client_config(tls, spiffe_source)?)
        .https_or_http()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(connector))
}

fn spawn_peer_sync_loop(
    runtime: Arc<ProxyRuntime>,
    cancel: CancellationToken,
) -> Result<(), ProxyError> {
    let mut active_spiffe_key: Option<(bool, Vec<String>, Vec<String>)> = None;
    let mut client = build_peer_sync_client(None, None)?;
    let statuses: Arc<parking_lot::Mutex<HashMap<String, PeerStatus>>> = Arc::default();
    tokio::spawn(async move {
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
                spiffe,
                ref allowed_spiffe_ids,
                ref allowed_trust_domains,
                ..
            } = rl_cfg.backend
            else {
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(Duration::from_millis(500)) => continue,
                }
            };

            let spiffe_key = (
                spiffe,
                allowed_spiffe_ids.clone(),
                allowed_trust_domains.clone(),
            );
            if active_spiffe_key.as_ref() != Some(&spiffe_key) {
                let tls_cfg = spiffe.then(|| UpstreamTlsConfig {
                    ca_path: None,
                    client_cert_path: None,
                    client_key_path: None,
                    sni: None,
                    insecure_skip_verify: false,
                    spiffe: true,
                    allowed_spiffe_ids: allowed_spiffe_ids.clone(),
                    allowed_trust_domains: allowed_trust_domains.clone(),
                });
                match build_peer_sync_client(tls_cfg.as_ref(), runtime.spiffe_source.as_deref()) {
                    Ok(new_client) => {
                        client = new_client;
                        active_spiffe_key = Some(spiffe_key);
                    }
                    Err(err) => {
                        warn!(error = %err, "failed to configure peer_sync TLS client");
                    }
                }
            }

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
                        // A TLS handshake takes some more round trips.
                        let limit = Duration::from_millis(match req.uri().scheme_str() {
                            Some("https") => 1_000,
                            _ => 250,
                        });
                        let client = client.clone();
                        let statuses = Arc::clone(&statuses);
                        let peer = peer.clone();
                        tokio::spawn(async move {
                            let res = tokio::time::timeout(limit, client.request(req)).await;
                            let failure = match res {
                                Ok(Ok(resp)) => {
                                    let status = resp.status();
                                    let _ = resp.into_body().collect().await;
                                    (!status.is_success()).then(|| format!("answered {status}"))
                                }
                                Ok(Err(err)) => Some(error_chain(&err)),
                                Err(_) => Some("timed out".to_string()),
                            };
                            let mut statuses = statuses.lock();
                            let status = statuses.entry(peer.clone()).or_default();
                            match failure {
                                Some(err) if status.failed(Instant::now()) => {
                                    warn!(peer = %redacted_url(&peer), error = %err, "rate limit counts cannot be sent to a peer");
                                }
                                None if status.reached() => {
                                    info!(peer = %redacted_url(&peer), "rate limit counts reach the peer again");
                                }
                                _ => {}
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
    Ok(())
}

/// An error along with its causes, which it does not mention itself.
fn error_chain(err: &dyn std::error::Error) -> String {
    let causes = std::iter::successors(Some(err), |err| err.source());
    let causes: Vec<String> = causes.map(ToString::to_string).collect();
    causes.join(": ")
}

struct RuntimeGatewayHooks {
    runtime: Arc<ProxyRuntime>,
}

impl GatewayHooks for RuntimeGatewayHooks {
    fn apply_overlay(
        &self,
        overlay: GatewayOverlay,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async move {
            self.runtime
                .apply_gateway_overlay(overlay)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }

    fn on_reconcile_ok(&self) {
        self.runtime
            .metrics
            .gateway_reconciles_total
            .fetch_add(1, Ordering::Relaxed);
    }

    fn on_reconcile_err(&self) {
        self.runtime
            .metrics
            .gateway_reconcile_errors_total
            .fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn changed_listener_addresses_are_named() {
        let listeners = |toml: &str| {
            aegis_config::parse_config_str(&format!("[listeners]\n{toml}"), false)
                .unwrap()
                .listeners
        };
        let started = listeners("http_addr = \"127.0.0.1:1\"\nadmin_addr = \"127.0.0.1:2\"");
        let moved = |toml: &str| moved_listeners(&started, &listeners(toml)).collect::<Vec<_>>();
        let same = "http_addr = \"127.0.0.1:1\"\nadmin_addr = \"127.0.0.1:2\"\nmax_body_bytes = 5";
        assert!(moved(same).is_empty());
        assert_eq!(
            moved("http_addr = \"127.0.0.1:3\""),
            ["http_addr", "admin_addr"]
        );
    }

    #[test]
    fn unreachable_peers_are_logged_about_once_a_minute() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut status = PeerStatus::default();
        assert!(!status.reached());
        assert!(status.failed(at(0)));
        assert!(!status.failed(at(59)));
        assert!(status.failed(at(60)));
        assert!(status.reached());
        assert!(!status.reached());
        // One that comes and goes does not fill the log either.
        assert!(!status.failed(at(61)));
        assert!(!status.reached());
        assert!(status.failed(at(120)));
    }
}
