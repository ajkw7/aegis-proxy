use crate::error::GatewayError;
use crate::kube_client::{KubeClient, RawWatchEvent, WatchOutcome, extract_resource_version};
use crate::model::{ClusterSnapshot, GATEWAY_API_GROUP, NamespacedName, ObjectMeta, Secret};
use crate::overlay::{GatewayCertificate, GatewayOverlay};
use crate::status_writer::{StatusKind, StatusWriter};
use crate::translator::matchers::is_reference_permitted;
use crate::translator::{TranslationOutput, translate};
use aegis_config::{GatewayControllerConfig, ProxyConfig};
use parking_lot::RwLock;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const MIN_WATCH_BACKOFF: Duration = Duration::from_millis(250);
const MAX_WATCH_BACKOFF: Duration = Duration::from_secs(15);
const MIN_RECONCILE_BACKOFF: Duration = Duration::from_millis(500);
const MAX_RECONCILE_BACKOFF: Duration = Duration::from_secs(30);
const RECONCILE_COALESCE_MS: u64 = 25;

/// Async integration hooks allowing `aegis-gateway` to apply translated configs
/// without depending on `aegis-proxy`.
pub trait GatewayHooks: Send + Sync + 'static {
    /// Replaces the overlay that was applied before. After an error, that one stays in force.
    fn apply_overlay(
        &self,
        overlay: GatewayOverlay,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;

    fn on_reconcile_ok(&self) {}

    fn on_reconcile_err(&self) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResourceKind {
    GatewayClass,
    Gateway,
    HttpRoute,
    ReferenceGrant,
    Service,
    EndpointSlice,
    Namespace,
}

/// A collection of resources to keep a copy of.
struct WatchSpec {
    kind: ResourceKind,
    path: String,
    /// Where else the collection can be, depending on the version of its API.
    fallback_path: Option<String>,
    /// Set if the collection only has the objects of this namespace.
    namespace: Option<String>,
}

#[derive(Clone)]
struct SharedControllerState {
    snapshot: Arc<RwLock<ClusterSnapshot>>,
    reconcile_notify: Arc<Notify>,
    /// Collections that have not been listed yet. Until then, the snapshot is incomplete.
    unlisted: Arc<AtomicUsize>,
}

/// What the proxy runs with, for comparison.
#[derive(PartialEq)]
struct AppliedOverlay {
    config: serde_json::Value,
    certificates: Vec<GatewayCertificate>,
}

#[derive(Default)]
struct ReconcileState {
    applied: Option<AppliedOverlay>,
    /// Already in the log.
    diagnostics: BTreeSet<String>,
}

pub struct GatewayController {
    config: GatewayControllerConfig,
    base_config: ProxyConfig,
    client: Arc<KubeClient>,
    hooks: Arc<dyn GatewayHooks>,
    cancel: CancellationToken,
}

impl GatewayController {
    /// Of `base_config`, only the listeners matter, which have to be those in use.
    pub fn new(
        config: GatewayControllerConfig,
        base_config: ProxyConfig,
        hooks: Arc<dyn GatewayHooks>,
        cancel: CancellationToken,
    ) -> Result<Self, GatewayError> {
        let client = Arc::new(KubeClient::new(&config)?);
        Ok(Self {
            config,
            base_config,
            client,
            hooks,
            cancel,
        })
    }

    pub async fn run(self) {
        let specs = watch_specs(&self.config.watch_namespaces);
        let shared = SharedControllerState {
            snapshot: Arc::new(RwLock::new(ClusterSnapshot::default())),
            reconcile_notify: Arc::new(Notify::new()),
            unlisted: Arc::new(AtomicUsize::new(specs.len())),
        };
        let resync_period = Duration::from_millis(self.config.resync_interval_ms.max(500));
        for spec in specs {
            let watch = ResourceWatch {
                client: Arc::clone(&self.client),
                hooks: Arc::clone(&self.hooks),
                shared: shared.clone(),
                spec,
                resync_period,
                cancel: self.cancel.clone(),
            };
            tokio::spawn(watch.run());
        }

        let mut state = ReconcileState::default();
        let mut backoff = MIN_RECONCILE_BACKOFF;
        let mut retry_at: Option<Instant> = None;
        let mut resync_timer = tokio::time::interval(resync_period);
        resync_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick since nothing is known yet.
        resync_timer.tick().await;

        loop {
            let mut refresh_secrets = false;
            tokio::select! {
                () = self.cancel.cancelled() => {
                    info!("Gateway API controller shutting down");
                    return;
                }
                () = shared.reconcile_notify.notified() => {
                    tokio::select! {
                        () = self.cancel.cancelled() => return,
                        () = tokio::time::sleep(Duration::from_millis(RECONCILE_COALESCE_MS)) => {}
                    }
                }
                _ = resync_timer.tick() => refresh_secrets = true,
                () = sleep_until(retry_at) => {}
            }
            if shared.unlisted.load(Ordering::Acquire) > 0 {
                continue;
            }
            let secrets_ok = self.sync_secrets(&shared, refresh_secrets).await;
            if self.reconcile(&shared, &mut state).await && secrets_ok {
                backoff = MIN_RECONCILE_BACKOFF;
                retry_at = None;
            } else {
                retry_at = Some(Instant::now() + backoff);
                backoff = (backoff * 2).min(MAX_RECONCILE_BACKOFF);
            }
        }
    }

    /// Fetches the Secrets that listeners refer to, all of them or only those that are not
    /// there yet. Returns whether that worked.
    async fn sync_secrets(&self, shared: &SharedControllerState, refresh: bool) -> bool {
        let wanted: Vec<NamespacedName> = {
            let mut snap = shared.snapshot.write();
            let referenced = collect_referenced_secrets(&snap, &self.config.controller_name);
            snap.secrets.retain(|key, _| referenced.contains(key));
            referenced
                .into_iter()
                .filter(|key| refresh || !snap.secrets.contains_key(key))
                .collect()
        };
        let mut ok = true;
        for key in wanted {
            let path = format!("/api/v1/namespaces/{}/secrets/{}", key.namespace, key.name);
            match self.client.get_optional::<Secret>(&path).await {
                Ok(Some(secret)) => {
                    shared.snapshot.write().secrets.insert(key, secret);
                }
                Ok(None) => {
                    shared.snapshot.write().secrets.remove(&key);
                }
                Err(err) => {
                    warn!(secret = %key, error = %err, "failed to fetch a TLS Secret");
                    self.hooks.on_reconcile_err();
                    ok = false;
                }
            }
        }
        ok
    }

    /// Brings the proxy and the published status in line with the snapshot. Returns whether
    /// that worked; otherwise it has to be tried again.
    async fn reconcile(&self, shared: &SharedControllerState, state: &mut ReconcileState) -> bool {
        let snapshot = shared.snapshot.read().clone();
        let mut output = translate(
            &snapshot,
            &self.base_config,
            &self.config.controller_name,
            self.config.status_address.as_deref(),
        );
        let diagnostics: BTreeSet<String> = output.diagnostics.drain(..).collect();
        for diag in diagnostics.difference(&state.diagnostics) {
            warn!(diagnostic = %diag, "Gateway API resources cannot be served as they are");
        }
        state.diagnostics = diagnostics;

        let mut ok = true;
        let wanted = AppliedOverlay {
            config: serde_json::json!({
                "clusters": &output.overlay.clusters,
                "routes": &output.overlay.routes,
            }),
            certificates: output.overlay.certificates.clone(),
        };
        if state.applied.as_ref() != Some(&wanted) {
            match self
                .hooks
                .apply_overlay(std::mem::take(&mut output.overlay))
                .await
            {
                Ok(()) => {
                    state.applied = Some(wanted);
                    self.hooks.on_reconcile_ok();
                }
                Err(err) => {
                    warn!(error = %err, "failed to apply translated Gateway API config");
                    self.hooks.on_reconcile_err();
                    output.status_plan.mark_not_applied();
                    ok = false;
                }
            }
        }

        if self.config.update_status {
            ok &= self.publish_statuses(&snapshot, &output).await;
        }
        ok
    }

    async fn publish_statuses(
        &self,
        snapshot: &ClusterSnapshot,
        output: &TranslationOutput,
    ) -> bool {
        let writer = StatusWriter {
            client: &self.client,
            controller_name: &self.config.controller_name,
        };
        let plan = &output.status_plan;
        let mut ok = true;

        for gc in &plan.gateway_classes {
            let live = snapshot.gateway_classes.get(&gc.name);
            let path = format!("/apis/{GATEWAY_API_GROUP}/v1/gatewayclasses/{}", gc.name);
            let live = live.and_then(|gc| gc.status.as_ref());
            ok &= self
                .publish(&writer, StatusKind::GatewayClass, &path, &gc.status, live)
                .await;
        }
        for gw in &plan.gateways {
            let live = snapshot
                .gateways
                .get(&NamespacedName::new(&gw.namespace, &gw.name));
            let path = object_path("gateways", &gw.namespace, &gw.name);
            let live = live.and_then(|gw| gw.status.as_ref());
            ok &= self
                .publish(&writer, StatusKind::Gateway, &path, &gw.status, live)
                .await;
        }

        let planned: BTreeMap<(&str, &str), _> = plan
            .http_routes
            .iter()
            .map(|r| ((r.namespace.as_str(), r.name.as_str()), &r.status))
            .collect();
        // A route that has left this controller's Gateways has no use for its old entries.
        let none = Default::default();
        for (key, route) in &snapshot.http_routes {
            let status = planned.get(&(key.namespace.as_str(), key.name.as_str()));
            let path = object_path("httproutes", &key.namespace, &key.name);
            ok &= self
                .publish(
                    &writer,
                    StatusKind::HttpRoute,
                    &path,
                    status.copied().unwrap_or(&none),
                    route.status.as_ref(),
                )
                .await;
        }
        ok
    }

    async fn publish(
        &self,
        writer: &StatusWriter<'_>,
        kind: StatusKind,
        path: &str,
        status: &impl Serialize,
        live: Option<&serde_json::Value>,
    ) -> bool {
        let published = match serde_json::to_value(status) {
            Ok(status) => writer.publish(kind, path, &status, live).await,
            Err(err) => Err(err.into()),
        };
        match published {
            Ok(()) => true,
            Err(err) => {
                warn!(path = %path, error = %err, "failed to patch Gateway API status");
                self.hooks.on_reconcile_err();
                false
            }
        }
    }
}

fn object_path(resource: &str, namespace: &str, name: &str) -> String {
    format!("/apis/{GATEWAY_API_GROUP}/v1/namespaces/{namespace}/{resource}/{name}")
}

fn watch_specs(watch_namespaces: &[String]) -> Vec<WatchSpec> {
    let gateway_v1 = format!("/apis/{GATEWAY_API_GROUP}/v1");
    let mut specs: Vec<WatchSpec> = [
        (
            ResourceKind::GatewayClass,
            format!("{gateway_v1}/gatewayclasses"),
        ),
        (ResourceKind::Namespace, "/api/v1/namespaces".to_string()),
    ]
    .into_iter()
    .map(|(kind, path)| WatchSpec {
        kind,
        path,
        fallback_path: None,
        namespace: None,
    })
    .collect();

    for (kind, api, resource) in [
        (ResourceKind::Gateway, gateway_v1.as_str(), "gateways"),
        (ResourceKind::HttpRoute, &gateway_v1, "httproutes"),
        (
            ResourceKind::ReferenceGrant,
            "/apis/gateway.networking.k8s.io/v1beta1",
            "referencegrants",
        ),
        (ResourceKind::Service, "/api/v1", "services"),
        (
            ResourceKind::EndpointSlice,
            "/apis/discovery.k8s.io/v1",
            "endpointslices",
        ),
    ] {
        for (path, namespace) in namespaced_paths(watch_namespaces, api, resource) {
            let fallback_path = (kind == ResourceKind::ReferenceGrant)
                .then(|| path.replacen("/v1beta1/", "/v1/", 1));
            specs.push(WatchSpec {
                kind,
                path,
                fallback_path,
                namespace,
            });
        }
    }
    specs
}

/// Keeps one collection of the snapshot up to date. It is the only one to write to that
/// collection, and it does not watch while it lists, so that a list cannot undo events that
/// are newer than it.
struct ResourceWatch {
    client: Arc<KubeClient>,
    hooks: Arc<dyn GatewayHooks>,
    shared: SharedControllerState,
    spec: WatchSpec,
    resync_period: Duration,
    cancel: CancellationToken,
}

impl ResourceWatch {
    async fn run(mut self) {
        let mut backoff = MIN_WATCH_BACKOFF;
        let mut resource_version: Option<String> = None;
        let mut next_list = Instant::now();
        let mut listed = false;
        let mut on_fallback = false;

        loop {
            if self.cancel.is_cancelled() {
                return;
            }
            if resource_version.is_none() || Instant::now() >= next_list {
                match self.relist().await {
                    Ok(rv) => {
                        resource_version = rv;
                        next_list = Instant::now() + self.resync_period;
                        if !std::mem::replace(&mut listed, true) {
                            self.shared.unlisted.fetch_sub(1, Ordering::AcqRel);
                        }
                        self.shared.reconcile_notify.notify_one();
                    }
                    Err(GatewayError::ApiStatus { status, .. })
                        if self.may_be_absent(status) || status == 404 =>
                    {
                        if status == 404
                            && let Some(other) = &mut self.spec.fallback_path
                        {
                            std::mem::swap(&mut self.spec.path, other);
                            on_fallback = !on_fallback;
                            if on_fallback {
                                continue;
                            }
                        }
                        if self.may_be_absent(status) {
                            debug!(path = %self.spec.path, status, "collection is not available");
                            if !std::mem::replace(&mut listed, true) {
                                self.shared.unlisted.fetch_sub(1, Ordering::AcqRel);
                                self.shared.reconcile_notify.notify_one();
                            }
                        } else {
                            warn!(path = %self.spec.path, "the API server does not know this resource; are the Gateway API CRDs installed?");
                            self.hooks.on_reconcile_err();
                        }
                        resource_version = None;
                        let pause = self.resync_period.max(Duration::from_secs(1));
                        if sleep_or_cancel(pause, &self.cancel).await {
                            return;
                        }
                        continue;
                    }
                    Err(err) => {
                        warn!(path = %self.spec.path, error = %err, "failed to list Kubernetes resources; will retry");
                        self.hooks.on_reconcile_err();
                        if resource_version.is_none() {
                            if sleep_or_cancel(backoff, &self.cancel).await {
                                return;
                            }
                            backoff = (backoff * 2).min(MAX_WATCH_BACKOFF);
                            continue;
                        }
                        // The events go on from where they were.
                        next_list = Instant::now() + self.resync_period;
                    }
                }
            }

            let started = Instant::now();
            let from = resource_version.clone();
            let mut received_any = false;
            let watch =
                self.client
                    .watch_stream(&self.spec.path, from.as_deref(), &self.cancel, |event| {
                        if event.event_type == "ERROR" {
                            return;
                        }
                        received_any = true;
                        if let Some(rv) = extract_resource_version(&event.object) {
                            resource_version = Some(rv);
                        }
                        if apply_watch_event(&self.shared.snapshot, self.spec.kind, event) {
                            self.shared.reconcile_notify.notify_one();
                        }
                    });
            let Ok(outcome) = tokio::time::timeout_at(next_list, watch).await else {
                backoff = MIN_WATCH_BACKOFF;
                continue;
            };
            match outcome {
                Ok(WatchOutcome::Cancelled) => return,
                Ok(WatchOutcome::Closed { .. }) => {}
                Ok(WatchOutcome::Expired) => {
                    debug!(path = %self.spec.path, "watch resourceVersion expired (410 Gone); relisting");
                    resource_version = None;
                }
                Ok(WatchOutcome::NotFound) => resource_version = None,
                Err(err) => {
                    debug!(path = %self.spec.path, error = %err, "watch stream error; reconnecting");
                }
            }
            // Whatever the reason, a server that keeps ending watches is not to be flooded.
            if received_any || started.elapsed() >= MAX_WATCH_BACKOFF {
                backoff = MIN_WATCH_BACKOFF;
            }
            if sleep_or_cancel(backoff, &self.cancel).await {
                return;
            }
            backoff = (backoff * 2).min(MAX_WATCH_BACKOFF);
        }
    }

    /// Whether the controller can do without the collection if the server answers this.
    fn may_be_absent(&self, status: u16) -> bool {
        match self.spec.kind {
            // Only needed for `allowedRoutes` with a selector.
            ResourceKind::Namespace => matches!(status, 403 | 404),
            // Without grants, nothing is granted.
            ResourceKind::ReferenceGrant => status == 404,
            _ => false,
        }
    }

    async fn relist(&self) -> Result<Option<String>, GatewayError> {
        match self.spec.kind {
            ResourceKind::GatewayClass => {
                self.replace(|s| &mut s.gateway_classes, |o| o.metadata.name.clone())
                    .await
            }
            ResourceKind::Namespace => {
                self.replace(|s| &mut s.namespaces, |o| o.metadata.name.clone())
                    .await
            }
            ResourceKind::Gateway => {
                self.replace_namespaced(|s| &mut s.gateways, |o| &o.metadata)
                    .await
            }
            ResourceKind::HttpRoute => {
                self.replace_namespaced(|s| &mut s.http_routes, |o| &o.metadata)
                    .await
            }
            ResourceKind::ReferenceGrant => {
                self.replace_namespaced(|s| &mut s.reference_grants, |o| &o.metadata)
                    .await
            }
            ResourceKind::Service => {
                self.replace_namespaced(|s| &mut s.services, |o| &o.metadata)
                    .await
            }
            ResourceKind::EndpointSlice => {
                self.replace_namespaced(|s| &mut s.endpoint_slices, |o| &o.metadata)
                    .await
            }
        }
    }

    async fn replace<T: DeserializeOwned>(
        &self,
        store: fn(&mut ClusterSnapshot) -> &mut BTreeMap<String, T>,
        key: fn(&T) -> String,
    ) -> Result<Option<String>, GatewayError> {
        let list = self.client.list::<T>(&self.spec.path).await?;
        *store(&mut self.shared.snapshot.write()) = list
            .items
            .into_iter()
            .map(|item| (key(&item), item))
            .collect();
        Ok(list.metadata.resource_version.filter(|rv| !rv.is_empty()))
    }

    async fn replace_namespaced<T: DeserializeOwned>(
        &self,
        store: fn(&mut ClusterSnapshot) -> &mut BTreeMap<NamespacedName, T>,
        meta: fn(&T) -> &ObjectMeta,
    ) -> Result<Option<String>, GatewayError> {
        let list = self.client.list::<T>(&self.spec.path).await?;
        let mut snap = self.shared.snapshot.write();
        let store = store(&mut snap);
        // Other namespaces have a watch of their own.
        store.retain(|key, _| {
            let own = self.spec.namespace.as_ref();
            own.is_some_and(|ns| *ns != key.namespace)
        });
        for item in list.items {
            store.insert(NamespacedName::from_meta(meta(&item)), item);
        }
        Ok(list.metadata.resource_version.filter(|rv| !rv.is_empty()))
    }
}

async fn sleep_or_cancel(dur: Duration, cancel: &CancellationToken) -> bool {
    tokio::select! {
        () = cancel.cancelled() => true,
        () = tokio::time::sleep(dur) => false,
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

fn apply_watch_event(
    snapshot: &RwLock<ClusterSnapshot>,
    kind: ResourceKind,
    event: RawWatchEvent,
) -> bool {
    let is_delete = event.event_type == "DELETED";
    if event.event_type != "ADDED" && event.event_type != "MODIFIED" && !is_delete {
        return false;
    }
    let Some(meta) = event
        .object
        .get("metadata")
        .and_then(|meta| ObjectMeta::deserialize(meta).ok())
    else {
        return false;
    };
    let object = (!is_delete).then_some(event.object);
    let key = NamespacedName::from_meta(&meta);

    let mut snap = snapshot.write();
    match kind {
        ResourceKind::GatewayClass => store_object(&mut snap.gateway_classes, meta.name, object),
        ResourceKind::Namespace => store_object(&mut snap.namespaces, meta.name, object),
        ResourceKind::Gateway => store_object(&mut snap.gateways, key, object),
        ResourceKind::HttpRoute => store_object(&mut snap.http_routes, key, object),
        ResourceKind::ReferenceGrant => store_object(&mut snap.reference_grants, key, object),
        ResourceKind::Service => store_object(&mut snap.services, key, object),
        ResourceKind::EndpointSlice => store_object(&mut snap.endpoint_slices, key, object),
    }
    true
}

/// Without an object, or with one that cannot be read, there is none afterwards.
fn store_object<K: Ord + std::fmt::Debug, T: DeserializeOwned>(
    store: &mut BTreeMap<K, T>,
    key: K,
    object: Option<serde_json::Value>,
) {
    match object.map(serde_json::from_value) {
        Some(Ok(object)) => {
            store.insert(key, object);
        }
        Some(Err(err)) => {
            warn!(object = ?key, error = %err, "ignoring an object that cannot be read");
            store.remove(&key);
        }
        None => {
            store.remove(&key);
        }
    }
}

/// The paths of a resource, with the namespace that each is limited to.
fn namespaced_paths(
    watch_namespaces: &[String],
    api_prefix: &str,
    resource: &str,
) -> Vec<(String, Option<String>)> {
    if watch_namespaces.is_empty() {
        return vec![(format!("{api_prefix}/{resource}"), None)];
    }
    watch_namespaces
        .iter()
        .map(|ns| {
            let path = format!("{api_prefix}/namespaces/{ns}/{resource}");
            (path, Some(ns.clone()))
        })
        .collect()
}

/// The Secrets that this controller's listeners refer to and may use.
fn collect_referenced_secrets(
    snapshot: &ClusterSnapshot,
    controller_name: &str,
) -> BTreeSet<NamespacedName> {
    let mut keys = BTreeSet::new();
    for (gw_key, gw) in &snapshot.gateways {
        let class = snapshot.gateway_classes.get(&gw.spec.gateway_class_name);
        if class.is_none_or(|gc| gc.spec.controller_name != controller_name) {
            continue;
        }
        let tls = gw.spec.listeners.iter().filter_map(|l| l.tls.as_ref());
        for cert_ref in tls.flat_map(|tls| &tls.certificate_refs) {
            let target_ns = cert_ref
                .namespace
                .as_deref()
                .unwrap_or(gw_key.namespace.as_str());
            if is_reference_permitted(
                &snapshot.reference_grants,
                GATEWAY_API_GROUP,
                "Gateway",
                &gw_key.namespace,
                "",
                "Secret",
                target_ns,
                &cert_ref.name,
            ) {
                keys.insert(NamespacedName::new(target_ns, &cert_ref.name));
            }
        }
    }
    keys
}
