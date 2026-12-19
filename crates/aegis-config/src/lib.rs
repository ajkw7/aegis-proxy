pub mod schema;
pub mod validate;
pub mod watcher;

pub use schema::*;
pub use validate::ConfigError;
pub use watcher::{ConfigWatcher, ReloadTrigger, load_config_from_path, parse_config_str};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn sample_toml() -> &'static str {
        r#"
node_id = "edge-1"

[listeners]
http_addr = "127.0.0.1:8080"
admin_addr = "127.0.0.1:9090"

[[clusters]]
name = "api"
lb_policy = "peak_ewma"
ewma_decay_ms = 5000
endpoints = [
    { url = "http://127.0.0.1:3001", weight = 2 },
    { url = "http://127.0.0.1:3002", weight = 1 },
]

[clusters.circuit_breaker]
failure_rate_threshold = 0.5
consecutive_failures = 3
min_requests = 5
window_secs = 15
open_duration_ms = 5000
half_open_max_probes = 2
half_open_success_threshold = 2
max_ejection_percent = 100

[clusters.concurrency_limit]
initial_limit = 16
min_limit = 2
max_limit = 64
window_ms = 200
smoothing = 0.3
tolerance = 2.0
backoff_ratio = 0.8

[[routes]]
name = "api-route"
path_match = { type = "prefix", value = "/api" }
backends = [{ cluster = "api", weight = 1 }]

[routes.rate_limit]
requests_per_second = 50.0
burst = 10
key_by = { type = "header", value = "x-api-key" }
"#
    }

    #[test]
    fn parse_and_validate_toml_round_trip() {
        let cfg = parse_config_str(sample_toml(), false).unwrap();
        assert_eq!(cfg.node_id, "edge-1");
        assert_eq!(cfg.clusters.len(), 1);
        assert_eq!(cfg.routes.len(), 1);

        let json = serde_json::to_string(&cfg).unwrap();
        let cfg2 = parse_config_str(&json, true).unwrap();
        assert_eq!(cfg2.node_id, cfg.node_id);
        assert_eq!(cfg2.clusters[0].name, "api");
    }

    #[test]
    fn reject_missing_listeners() {
        let toml = r#"
[listeners]
"#;
        let err = parse_config_str(toml, false).unwrap_err();
        assert!(err.to_string().contains("at least one listener"));
    }

    #[test]
    fn reject_tls_without_client_ca_when_mtls_required() {
        let toml = r#"
[listeners]
https_addr = "127.0.0.1:8443"

[tls]
cert_path = "server.pem"
key_path = "server.key"
client_auth = "required"
"#;
        let err = parse_config_str(toml, false).unwrap_err();
        assert!(err.to_string().contains("client_ca_path"));
    }

    #[test]
    fn reject_unknown_backend_cluster_and_bad_shadow() {
        let toml = r#"
[listeners]
http_addr = "127.0.0.1:8080"

[[clusters]]
name = "ok"
endpoints = [{ url = "http://127.0.0.1:3001" }]

[[routes]]
name = "r1"
backends = [{ cluster = "missing", weight = 1 }]
[routes.shadow]
cluster = "missing-shadow"
percentage = 150.0
max_in_flight = 0
"#;
        let err = parse_config_str(toml, false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unknown cluster 'missing'"));
        assert!(msg.contains("unknown cluster 'missing-shadow'"));
        assert!(msg.contains("shadow.percentage"));
        assert!(msg.contains("shadow.max_in_flight"));
    }

    #[test]
    fn reject_bad_concurrency_and_circuit_breaker() {
        let toml = r#"
[listeners]
http_addr = "127.0.0.1:8080"

[[clusters]]
name = "api"
endpoints = [{ url = "http://127.0.0.1:3001" }]

[clusters.circuit_breaker]
failure_rate_threshold = 0.0
half_open_max_probes = 0
half_open_success_threshold = 0
max_ejection_percent = 120

[clusters.concurrency_limit]
initial_limit = 100
min_limit = 10
max_limit = 20
smoothing = 1.5
tolerance = 0.5
backoff_ratio = 1.0
"#;
        let err = parse_config_str(toml, false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("failure_rate_threshold"));
        assert!(msg.contains("max_ejection_percent"));
        assert!(msg.contains("min_limit <= initial_limit <= max_limit"));
        assert!(msg.contains("smoothing"));
        assert!(msg.contains("tolerance"));
        assert!(msg.contains("backoff_ratio"));
    }
}
