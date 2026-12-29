use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    pub listeners: ListenersConfig,
    #[serde(default)]
    pub tls: Option<DownstreamTlsConfig>,
    #[serde(default)]
    pub spiffe: Option<SpiffeConfig>,
    #[serde(default)]
    pub rate_limit: Option<GlobalRateLimitConfig>,
    #[serde(default)]
    pub gateway: Option<GatewayControllerConfig>,
    #[serde(default)]
    pub clusters: Vec<ClusterConfig>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    #[serde(default)]
    pub wasm_filters: Vec<WasmFilterConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayControllerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_gateway_controller_name")]
    pub controller_name: String,
    #[serde(default)]
    pub api_server_url: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub bearer_token_path: Option<PathBuf>,
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub insecure_skip_tls_verify: bool,
    #[serde(default)]
    pub watch_namespaces: Vec<String>,
    #[serde(default = "default_gateway_resync_interval_ms")]
    pub resync_interval_ms: u64,
    #[serde(default = "default_gateway_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_true")]
    pub update_status: bool,
    #[serde(default)]
    pub status_address: Option<String>,
}

impl Default for GatewayControllerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            controller_name: default_gateway_controller_name(),
            api_server_url: None,
            bearer_token: None,
            bearer_token_path: None,
            ca_cert_path: None,
            insecure_skip_tls_verify: false,
            watch_namespaces: Vec::new(),
            resync_interval_ms: default_gateway_resync_interval_ms(),
            connect_timeout_ms: default_gateway_connect_timeout_ms(),
            update_status: true,
            status_address: None,
        }
    }
}

fn default_gateway_controller_name() -> String {
    "aegis.io/gateway-controller".to_string()
}

fn default_gateway_resync_interval_ms() -> u64 {
    30_000
}

fn default_gateway_connect_timeout_ms() -> u64 {
    5_000
}

fn default_node_id() -> String {
    "aegis-node-1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenersConfig {
    #[serde(default)]
    pub http_addr: Option<String>,
    #[serde(default)]
    pub https_addr: Option<String>,
    #[serde(default)]
    pub http3_addr: Option<String>,
    #[serde(default)]
    pub admin_addr: Option<String>,
    /// Bearer token for the admin API. Optional on loopback, required on any other bind.
    #[serde(default)]
    pub admin_token: Option<String>,
    #[serde(default)]
    pub alt_svc_port: Option<u16>,
    #[serde(default = "default_drain_timeout_ms")]
    pub drain_timeout_ms: u64,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub limits: ConnectionLimitsConfig,
    /// Addresses or CIDR ranges of the proxies in front of this one. Client addresses
    /// in forwarding headers are only believed when they come from one of these.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

/// Protection against slow or excessive clients. A reload applies to new connections and
/// requests; only the listener addresses need a restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionLimitsConfig {
    /// Open client connections across the HTTP, HTTPS and HTTP/3 listeners together.
    pub max_connections: usize,
    /// How long a connection may wait for its client to send a complete request
    /// header, or to accept more response data. Also closes idle keep-alive connections.
    pub header_read_timeout_ms: u64,
    /// Time a client may take in total to send a request body.
    pub body_read_timeout_ms: u64,
    pub tls_handshake_timeout_ms: u64,
    /// How long event streams, gRPC calls and WebSockets may stay silent in both
    /// directions. Unlike other exchanges they have no limit on their total duration.
    pub stream_idle_timeout_ms: u64,
}

impl Default for ConnectionLimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: 10_000,
            header_read_timeout_ms: 30_000,
            body_read_timeout_ms: 60_000,
            tls_handshake_timeout_ms: 10_000,
            stream_idle_timeout_ms: 300_000,
        }
    }
}

fn default_drain_timeout_ms() -> u64 {
    15_000
}

fn default_max_body_bytes() -> usize {
    10 * 1024 * 1024
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMode {
    #[default]
    Off,
    Optional,
    Required,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpiffeConfig {
    /// Endpoint URI for the SPIFFE Workload API (`unix:///...` on Unix, or `tcp://host:port`).
    /// Falls back to the `SPIFFE_ENDPOINT_SOCKET` environment variable when omitted.
    #[serde(default)]
    pub workload_api_socket: Option<String>,
    /// Optional hint or SPIFFE ID to select when the Workload API returns multiple SVIDs.
    #[serde(default)]
    pub svid_hint: Option<String>,
    #[serde(default = "default_spiffe_startup_timeout_ms")]
    pub startup_timeout_ms: u64,
    #[serde(default = "default_spiffe_reconnect_backoff_ms")]
    pub reconnect_backoff_ms: u64,
}

fn default_spiffe_startup_timeout_ms() -> u64 {
    10_000
}

fn default_spiffe_reconnect_backoff_ms() -> u64 {
    500
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DownstreamTlsConfig {
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    #[serde(default)]
    pub client_auth: ClientAuthMode,
    #[serde(default)]
    pub client_ca_path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub forward_client_cert_headers: bool,
    /// Load server SVID and client trust bundles from the SPIFFE Workload API.
    #[serde(default)]
    pub spiffe: bool,
    #[serde(default)]
    pub allowed_spiffe_ids: Vec<String>,
    #[serde(default)]
    pub allowed_trust_domains: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalRateLimitConfig {
    pub backend: RateLimitBackendConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RateLimitBackendConfig {
    // Not a unit variant: serde accepts any extra field next to those.
    Local {},
    PeerSync {
        #[serde(default)]
        peers: Vec<String>,
        #[serde(default = "default_sync_interval_ms")]
        sync_interval_ms: u64,
        #[serde(default)]
        auth_token: Option<String>,
        #[serde(default = "default_peer_window_ms")]
        window_ms: u64,
        /// Use the node's SPIFFE X.509-SVID and trust bundles when syncing over `https://`.
        #[serde(default)]
        spiffe: bool,
        #[serde(default)]
        allowed_spiffe_ids: Vec<String>,
        #[serde(default)]
        allowed_trust_domains: Vec<String>,
    },
    Redis {
        url: String,
        #[serde(default = "default_redis_prefix")]
        key_prefix: String,
        #[serde(default = "default_true")]
        fail_open: bool,
    },
}

fn default_sync_interval_ms() -> u64 {
    25
}

fn default_peer_window_ms() -> u64 {
    1_000
}

fn default_redis_prefix() -> String {
    "aegis:rl:".to_string()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancerPolicy {
    #[default]
    PeakEwma,
    Ewma,
    RoundRobin,
    WeightedRandom,
    LeastConnections,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointConfig {
    pub url: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

fn default_weight() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTlsConfig {
    #[serde(default)]
    pub ca_path: Option<PathBuf>,
    #[serde(default)]
    pub client_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub client_key_path: Option<PathBuf>,
    /// Name sent as SNI and expected in the upstream certificate, instead of the
    /// host in the endpoint URL.
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: bool,
    /// Present the node's SVID and verify upstream certificates with SPIFFE trust bundles.
    #[serde(default)]
    pub spiffe: bool,
    #[serde(default)]
    pub allowed_spiffe_ids: Vec<String>,
    #[serde(default)]
    pub allowed_trust_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    pub path: String,
    #[serde(default = "default_hc_interval_ms")]
    pub interval_ms: u64,
    #[serde(default = "default_hc_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_hc_healthy")]
    pub healthy_threshold: u32,
    #[serde(default = "default_hc_unhealthy")]
    pub unhealthy_threshold: u32,
}

fn default_hc_interval_ms() -> u64 {
    5_000
}
fn default_hc_timeout_ms() -> u64 {
    2_000
}
fn default_hc_healthy() -> u32 {
    2
}
fn default_hc_unhealthy() -> u32 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerConfig {
    #[serde(default = "default_cb_failure_rate")]
    pub failure_rate_threshold: f64,
    #[serde(default = "default_cb_consecutive")]
    pub consecutive_failures: u32,
    #[serde(default = "default_cb_min_requests")]
    pub min_requests: u32,
    #[serde(default = "default_cb_window_secs")]
    pub window_secs: u64,
    #[serde(default = "default_cb_open_ms")]
    pub open_duration_ms: u64,
    #[serde(default = "default_cb_probes")]
    pub half_open_max_probes: u32,
    #[serde(default = "default_cb_success_threshold")]
    pub half_open_success_threshold: u32,
    /// Largest share of the cluster's endpoints, rounded down, that may be cut off by
    /// their circuit breakers at the same time.
    #[serde(default = "default_cb_max_ejection")]
    pub max_ejection_percent: u8,
}

fn default_cb_failure_rate() -> f64 {
    0.5
}
fn default_cb_consecutive() -> u32 {
    5
}
fn default_cb_min_requests() -> u32 {
    10
}
fn default_cb_window_secs() -> u64 {
    30
}
fn default_cb_open_ms() -> u64 {
    10_000
}
fn default_cb_probes() -> u32 {
    3
}
fn default_cb_success_threshold() -> u32 {
    2
}
fn default_cb_max_ejection() -> u8 {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdaptiveConcurrencyConfig {
    #[serde(default = "default_ac_initial")]
    pub initial_limit: usize,
    #[serde(default = "default_ac_min")]
    pub min_limit: usize,
    #[serde(default = "default_ac_max")]
    pub max_limit: usize,
    #[serde(default = "default_ac_window_ms")]
    pub window_ms: u64,
    #[serde(default = "default_ac_reset_windows")]
    pub min_rtt_reset_windows: u32,
    #[serde(default = "default_ac_smoothing")]
    pub smoothing: f64,
    #[serde(default = "default_ac_tolerance")]
    pub tolerance: f64,
    #[serde(default = "default_ac_backoff")]
    pub backoff_ratio: f64,
}

fn default_ac_initial() -> usize {
    32
}
fn default_ac_min() -> usize {
    4
}
fn default_ac_max() -> usize {
    1024
}
fn default_ac_window_ms() -> u64 {
    500
}
fn default_ac_reset_windows() -> u32 {
    20
}
fn default_ac_smoothing() -> f64 {
    0.35
}
fn default_ac_tolerance() -> f64 {
    2.0
}
fn default_ac_backoff() -> f64 {
    0.8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub name: String,
    #[serde(default)]
    pub lb_policy: LoadBalancerPolicy,
    #[serde(default = "default_ewma_decay_ms")]
    pub ewma_decay_ms: u64,
    pub endpoints: Vec<EndpointConfig>,
    #[serde(default)]
    pub http2_prior_knowledge: bool,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_request_timeout_ms")]
    /// Time one attempt may spend waiting for the upstream, from sending the request to the
    /// last response body byte. Waiting for the client does not count.
    pub request_timeout_ms: u64,
    /// Largest response body accepted from this cluster, except for event streams and gRPC.
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default)]
    pub tls: Option<UpstreamTlsConfig>,
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    #[serde(default)]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    #[serde(default)]
    pub concurrency_limit: Option<AdaptiveConcurrencyConfig>,
}

fn default_ewma_decay_ms() -> u64 {
    10_000
}
fn default_connect_timeout_ms() -> u64 {
    3_000
}
fn default_request_timeout_ms() -> u64 {
    15_000
}

fn default_max_response_bytes() -> usize {
    64 * 1024 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum PathMatchConfig {
    Prefix(String),
    Exact(String),
    Regex(String),
}

impl Default for PathMatchConfig {
    fn default() -> Self {
        Self::Prefix("/".to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightedBackend {
    pub cluster: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryConfig {
    #[serde(default = "default_retry_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_retry_statuses")]
    pub retry_on_statuses: Vec<u16>,
    #[serde(default = "default_true")]
    pub idempotent_only: bool,
    #[serde(default = "default_retry_backoff_ms")]
    pub backoff_ms: u64,
}

fn default_retry_attempts() -> u32 {
    2
}
fn default_retry_statuses() -> Vec<u16> {
    vec![502, 503, 504]
}
fn default_retry_backoff_ms() -> u64 {
    25
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RateLimitKeyBy {
    ClientIp,
    Header(String),
    ClientCertFingerprint,
    SpiffeId,
    Route,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRateLimitConfig {
    pub requests_per_second: f64,
    pub burst: u32,
    #[serde(default = "default_rl_key_by")]
    pub key_by: RateLimitKeyBy,
}

fn default_rl_key_by() -> RateLimitKeyBy {
    RateLimitKeyBy::ClientIp
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowConfig {
    pub cluster: String,
    pub percentage: f64,
    #[serde(default = "default_shadow_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_shadow_max_body")]
    pub max_body_bytes: usize,
    #[serde(default = "default_shadow_max_in_flight")]
    pub max_in_flight: usize,
    #[serde(default)]
    pub sample_header: Option<String>,
    #[serde(default)]
    pub headers_add: HashMap<String, String>,
}

fn default_shadow_timeout_ms() -> u64 {
    2_000
}
fn default_shadow_max_body() -> usize {
    1024 * 1024
}
fn default_shadow_max_in_flight() -> usize {
    64
}

/// A share of a route's requests that the proxy answers itself, with an error status.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusBackend {
    pub status: u16,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

/// Condition on a header or query parameter.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueMatchConfig {
    pub name: String,
    pub value: String,
    /// Take `value` as a regular expression that the whole value has to match.
    #[serde(default)]
    pub regex: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderEntry {
    pub name: String,
    pub value: String,
}

/// Answers with a redirect. What is left out stays as the client requested it, except that
/// a new scheme comes with its default port. The path is that of the route's rewrite rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default = "default_redirect_status")]
    pub status: u16,
}

fn default_redirect_status() -> u16 {
    302
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub name: String,
    /// Only serve clients that are connected over TLS (`true`) or over plain HTTP (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_tls: Option<bool>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub path_match: PathMatchConfig,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Further conditions on headers, all of which have to hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_matches: Vec<ValueMatchConfig>,
    /// Conditions on query parameters, all of which have to hold. The first value counts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query_matches: Vec<ValueMatchConfig>,
    #[serde(default)]
    pub strip_prefix: Option<String>,
    #[serde(default)]
    pub rewrite_prefix: Option<String>,
    /// Replaces the whole path. The query stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite_path: Option<String>,
    /// Headers of the client that are not passed on. Applied before the additions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_headers_remove: Vec<String>,
    /// Sets headers, replacing any values they have.
    #[serde(default)]
    pub request_headers_add: HashMap<String, String>,
    /// Adds values next to those that the headers already have.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_headers_append: Vec<HeaderEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_headers_remove: Vec<String>,
    #[serde(default)]
    pub response_headers_add: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_headers_append: Vec<HeaderEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<RedirectConfig>,
    #[serde(default)]
    pub backends: Vec<WeightedBackend>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub status_backends: Vec<StatusBackend>,
    /// Overrides the cluster's `request_timeout_ms`, which limits each attempt.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Limits all attempts together, along with the pauses between them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_timeout_ms: Option<u64>,
    #[serde(default)]
    pub retries: Option<RetryConfig>,
    #[serde(default)]
    pub rate_limit: Option<RouteRateLimitConfig>,
    #[serde(default)]
    pub concurrency_limit: Option<AdaptiveConcurrencyConfig>,
    #[serde(default)]
    pub shadow: Option<ShadowConfig>,
    #[serde(default)]
    pub wasm_filters: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmFilterConfig {
    pub name: String,
    pub path: PathBuf,
    #[serde(default)]
    pub fail_open: bool,
    #[serde(default = "default_wasm_max_fuel")]
    pub max_fuel: u64,
    #[serde(default = "default_wasm_max_memory_bytes")]
    pub max_memory_bytes: usize,
    #[serde(default)]
    pub config: HashMap<String, String>,
}

fn default_wasm_max_fuel() -> u64 {
    1_000_000
}

fn default_wasm_max_memory_bytes() -> usize {
    4 * 1024 * 1024
}
