pub mod ip_range;
pub mod redact;
pub mod schema;
pub mod validate;
pub mod watcher;

pub use ip_range::IpRange;
pub use redact::{REDACTED, redacted_url};
pub use schema::*;
pub use validate::{
    ConfigError, full_match_regex, is_header_name, is_header_value, is_managed_request_header,
    is_managed_response_header, validate_spiffe_id, validate_trust_domain,
};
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
    fn shipped_example_is_valid() {
        parse_config_str(include_str!("../../../examples/aegis.toml"), false).unwrap();
    }

    #[test]
    fn reject_unknown_fields() {
        let base = "[listeners]\nhttp_addr = \"127.0.0.1:0\"\n";
        let cluster = "[[clusters]]\nname = \"c\"\nendpoints = [{ url = \"http://h\" }]\n";
        let route = "[[routes]]\nname = \"r\"\nbackends = [{ cluster = \"c\" }]\n";
        let full = format!("{base}{cluster}{route}");
        parse_config_str(&full, false).unwrap();
        for bad in [
            format!("typo = 1\n{full}"),
            format!("{base}typo = 1\n"),
            format!("{base}[listeners.limits]\ntypo = 1\n"),
            format!("{base}[tls]\ncert_path = \"c\"\nkey_path = \"k\"\ntypo = 1\n"),
            format!("{base}[rate_limit]\ntypo = 1\nbackend = {{ type = \"local\" }}\n"),
            format!("{base}[rate_limit.backend]\ntype = \"local\"\ntypo = 1\n"),
            format!("{base}[rate_limit.backend]\ntype = \"peer_sync\"\ntypo = 1\n"),
            format!("{base}{cluster}typo = 1\n"),
            format!("{base}{}", cluster.replace("\" }]", "\", typo = 1 }]")),
            format!("{base}{cluster}tls = {{ typo = 1 }}\n"),
            format!("{base}{cluster}health_check = {{ path = \"/\", typo = 1 }}\n"),
            format!("{base}{cluster}circuit_breaker = {{ typo = 1 }}\n"),
            format!("{base}{cluster}concurrency_limit = {{ typo = 1 }}\n"),
            format!("{full}typo = 1\n"),
            format!(
                "{base}{cluster}{}",
                route.replace("\" }]", "\", typo = 1 }]")
            ),
            format!("{full}path_match = {{ type = \"prefix\", value = \"/\", typo = 1 }}\n"),
            format!("{full}retries = {{ typo = 1 }}\n"),
            format!("{full}shadow = {{ cluster = \"c\", percentage = 1.0, typo = 1 }}\n"),
            format!("{full}[routes.rate_limit]\nrequests_per_second = 1.0\nburst = 1\ntypo = 1\n"),
        ] {
            let err = parse_config_str(&bad, false).unwrap_err().to_string();
            assert!(err.contains("typo"), "{bad}\n{err}");
        }
    }

    #[test]
    fn trusted_proxies_are_addresses_or_ranges() {
        let toml = |v: &str| {
            format!("[listeners]\nhttp_addr = \"127.0.0.1:0\"\ntrusted_proxies = [\"{v}\"]\n")
        };
        for good in ["10.0.0.1", "10.0.0.0/8", "0.0.0.0/0", "::1", "fd00::/8"] {
            parse_config_str(&toml(good), false).unwrap();
        }
        for bad in [
            "",
            "proxy.internal",
            "10.0.0.0/33",
            "fd00::/129",
            "10.0.0.0/",
            "10.0.0.0/-1",
        ] {
            let err = parse_config_str(&toml(bad), false).unwrap_err();
            assert!(err.to_string().contains("trusted_proxies"), "{bad}: {err}");
        }

        let contains = |range: &str, ip: &str| {
            range
                .parse::<IpRange>()
                .unwrap()
                .contains(ip.parse().unwrap())
        };
        assert!(contains("10.1.2.3", "10.1.2.3"));
        assert!(!contains("10.1.2.3", "10.1.2.4"));
        assert!(contains("10.1.2.3/8", "10.200.0.1"));
        assert!(contains("10.0.0.0/8", "::ffff:10.0.0.1"));
        assert!(!contains("10.0.0.0/8", "11.0.0.1"));
        assert!(contains("0.0.0.0/0", "8.8.8.8"));
        assert!(!contains("0.0.0.0/0", "2001:db8::1"));
        assert!(contains("fd00::/8", "fd12::1"));
        assert!(!contains("fd00::/8", "fe80::1"));
    }

    #[test]
    fn reject_missing_listeners() {
        let toml = r#"
[listeners]
"#;
        let err = parse_config_str(toml, false).unwrap_err();
        assert!(err.to_string().contains("at least one listener"));
    }

    fn admin_toml(addr: &str, extra: &str) -> String {
        format!("[listeners]\nhttp_addr = \"127.0.0.1:8080\"\nadmin_addr = \"{addr}\"\n{extra}")
    }

    #[test]
    fn non_loopback_admin_bind_requires_tokens() {
        for addr in ["127.0.0.1:9090", "[::1]:9090", "localhost:9090"] {
            parse_config_str(&admin_toml(addr, ""), false).unwrap();
        }
        for addr in [
            "0.0.0.0:9090",
            "[::]:9090",
            "10.0.0.2:9090",
            "admin.internal:9090",
        ] {
            let err = parse_config_str(&admin_toml(addr, ""), false).unwrap_err();
            assert!(
                err.to_string().contains("admin_token is required"),
                "{addr}: {err}"
            );
            parse_config_str(&admin_toml(addr, "admin_token = \"a\""), false).unwrap();
        }
        let blank = parse_config_str(&admin_toml("0.0.0.0:9090", "admin_token = \" \""), false);
        assert!(blank.unwrap_err().to_string().contains("must not be empty"));

        let peer = "admin_token = \"a\"\n[rate_limit.backend]\ntype = \"peer_sync\"\n";
        let err = parse_config_str(&admin_toml("0.0.0.0:9090", peer), false).unwrap_err();
        assert!(err.to_string().contains("auth_token is required"));
        let same = format!("{peer}auth_token = \"a\"\n");
        let err = parse_config_str(&admin_toml("0.0.0.0:9090", &same), false).unwrap_err();
        assert!(err.to_string().contains("must differ"));
        let own = format!("{peer}auth_token = \"b\"\n");
        parse_config_str(&admin_toml("0.0.0.0:9090", &own), false).unwrap();
    }

    #[test]
    fn redacted_config_hides_secrets_and_cannot_be_loaded_back() {
        let toml = r#"
[listeners]
http_addr = "127.0.0.1:8080"
admin_token = "s3cret-admin"
[rate_limit.backend]
type = "redis"
url = "redis://user:s3cret-redis@127.0.0.1:6379/0"
[[clusters]]
name = "c"
endpoints = [{ url = "http://u:s3cret-ep@127.0.0.1:3001" }, { url = "http://127.0.0.1:3002" }]
[[routes]]
name = "r"
request_headers_add = { authorization = "Bearer s3cret-hdr" }
request_headers_append = [{ name = "x-key", value = "s3cret-append" }]
header_matches = [{ name = "x-key", value = "s3cret-match", regex = true }]
query_matches = [{ name = "key", value = "s3cret-query" }]
backends = [{ cluster = "c" }]
[routes.shadow]
cluster = "c"
percentage = 1.0
headers_add = { x-key = "s3cret-shadow" }
"#;
        let cfg = parse_config_str(toml, false).unwrap();
        let json = serde_json::to_string(&cfg.redacted()).unwrap();
        assert!(!json.contains("s3cret"), "{json}");
        assert!(json.contains("127.0.0.1:6379"));
        assert!(json.contains("http://127.0.0.1:3002\""));
        let err = parse_config_str(&json, true).unwrap_err();
        assert!(err.to_string().contains("redacted"), "{err}");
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
    fn reject_invalid_methods() {
        let toml = |methods: &str| {
            format!(
                r#"
[listeners]
http_addr = "127.0.0.1:8080"
[[clusters]]
name = "ok"
endpoints = [{{ url = "http://127.0.0.1:3001" }}]
[[routes]]
name = "r1"
methods = {methods}
backends = [{{ cluster = "ok" }}]
"#
            )
        };
        parse_config_str(&toml(r#"["GET", " post ", "M-SEARCH"]"#), false).unwrap();
        for bad in [r#"["GET POST"]"#, r#"["GET,POST"]"#, r#"[""]"#] {
            let err = parse_config_str(&toml(bad), false).unwrap_err();
            assert!(err.to_string().contains("invalid method"), "{bad}: {err}");
        }
    }

    #[test]
    fn route_actions_are_checked() {
        let toml = |route: &str| {
            format!(
                r#"
[listeners]
http_addr = "127.0.0.1:8080"
[[clusters]]
name = "c"
endpoints = [{{ url = "http://127.0.0.1:3001" }}]
[[routes]]
name = "r"
{route}
"#
            )
        };
        for good in [
            "status_backends = [{ status = 503, weight = 1 }]",
            "redirect = { scheme = \"https\", status = 308 }",
            "backends = [{ cluster = \"c\" }]\nresponse_headers_remove = [\"server\"]",
        ] {
            parse_config_str(&toml(good), false).unwrap();
        }
        for (bad, problem) in [
            ("", "at least one backend"),
            (
                "status_backends = [{ status = 200, weight = 1 }]",
                "400..=599",
            ),
            ("status_backends = [{ status = 500, weight = 0 }]", "weight"),
            ("redirect = { status = 200 }", "redirect.status"),
            (
                "redirect = {}\nbackends = [{ cluster = \"c\" }]",
                "both redirect and backends",
            ),
            (
                "backends = [{ cluster = \"c\" }]\nrequest_headers_remove = [\"X-Forwarded-For\"]",
                "cannot change",
            ),
            (
                "backends = [{ cluster = \"c\" }]\nresponse_headers_remove = [\"content-length\"]",
                "cannot change",
            ),
            (
                "backends = [{ cluster = \"c\" }]\nrewrite_path = \"x\"",
                "rewrite_path",
            ),
            // Would match more than intended if it was only checked as part of a group.
            (
                "backends = [{ cluster = \"c\" }]\nheader_matches = [{ name = \"a\", value = \"b)|(c\", regex = true }]",
                "header_matches",
            ),
        ] {
            let err = parse_config_str(&toml(bad), false).unwrap_err().to_string();
            assert!(err.contains(problem), "{bad}: {err}");
        }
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

    #[test]
    fn validate_spiffe_identifiers() {
        assert_eq!(
            validate_spiffe_id("spiffe://example.org/ns/default/sa/web").unwrap(),
            ("example.org", "/ns/default/sa/web")
        );
        assert_eq!(
            validate_spiffe_id("spiffe://prod-1.internal").unwrap(),
            ("prod-1.internal", "")
        );
        for bad in [
            "https://example.org/a",
            "spiffe://Example.ORG/a",
            "spiffe:///a",
            "spiffe://example.org/",
            "spiffe://example.org/a//b",
            "spiffe://example.org/./a",
            "spiffe://example.org/../a",
            "spiffe://example.org/a?foo=bar",
            "spiffe://example.org/a#frag",
        ] {
            assert!(validate_spiffe_id(bad).is_err(), "expected error for {bad}");
        }
        let too_long = format!("spiffe://example.org/{}", "a".repeat(2040));
        assert!(validate_spiffe_id(&too_long).is_err());
        assert!(validate_trust_domain("example.org").is_ok());
        assert!(validate_trust_domain("").is_err());
        assert!(validate_trust_domain("UPPER.org").is_err());
    }

    #[test]
    fn validate_spiffe_config_rules() {
        let valid = r#"
[spiffe]
workload_api_socket = "tcp://127.0.0.1:8081"

[listeners]
https_addr = "127.0.0.1:8443"

[tls]
spiffe = true
client_auth = "required"
allowed_trust_domains = ["example.org"]

[[clusters]]
name = "api"
endpoints = [{ url = "https://127.0.0.1:3001" }]
[clusters.tls]
spiffe = true
allowed_spiffe_ids = ["spiffe://example.org/ns/default/sa/api"]

[[routes]]
name = "r1"
backends = [{ cluster = "api" }]
[routes.rate_limit]
requests_per_second = 10.0
burst = 5
key_by = { type = "spiffe_id" }
"#;
        parse_config_str(valid, false).unwrap();

        let conflict = r#"
[spiffe]
workload_api_socket = "tcp://127.0.0.1:8081"

[listeners]
https_addr = "127.0.0.1:8443"

[tls]
spiffe = true
cert_path = "server.pem"
client_auth = "off"
allowed_trust_domains = ["example.org"]
"#;
        let err = parse_config_str(conflict, false).unwrap_err().to_string();
        assert!(
            err.contains("cannot be set when tls.spiffe = true"),
            "{err}"
        );
        assert!(err.contains("require tls.client_auth"), "{err}");

        let missing_section = r#"
[listeners]
https_addr = "127.0.0.1:8443"

[tls]
spiffe = true
client_auth = "required"
"#;
        let err = parse_config_str(missing_section, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("[spiffe] section is required"), "{err}");

        let peer_sync_spiffe = r#"
[spiffe]
workload_api_socket = "tcp://127.0.0.1:8081"

[listeners]
http_addr = "127.0.0.1:8080"

[rate_limit.backend]
type = "peer_sync"
peers = ["https://127.0.0.1:9090"]
spiffe = true
allowed_spiffe_ids = ["spiffe://example.org/ns/edge/sa/aegis"]
"#;
        parse_config_str(peer_sync_spiffe, false).unwrap();

        let peer_sync_bad = r#"
[listeners]
http_addr = "127.0.0.1:8080"

[rate_limit.backend]
type = "peer_sync"
peers = ["https://127.0.0.1:9090"]
allowed_trust_domains = ["example.org"]
"#;
        let err = parse_config_str(peer_sync_bad, false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("require rate_limit.backend.spiffe = true"),
            "{err}"
        );
    }

    #[test]
    fn validate_and_redact_gateway_config() {
        let valid = r#"
[listeners]
http_addr = "127.0.0.1:8080"

[gateway]
api_server_url = "https://10.96.0.1:443"
bearer_token = "k8s-sa-s3cret"
ca_cert_path = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
watch_namespaces = ["default", "payments"]
resync_interval_ms = 15000
connect_timeout_ms = 3000
status_address = "203.0.113.10"
"#;
        let cfg = parse_config_str(valid, false).unwrap();
        let gw = cfg.gateway.as_ref().unwrap();
        assert!(gw.enabled);
        assert_eq!(gw.controller_name, "aegis.io/gateway-controller");
        assert!(gw.update_status);

        let redacted_json = serde_json::to_string(&cfg.redacted()).unwrap();
        assert!(!redacted_json.contains("k8s-sa-s3cret"), "{redacted_json}");
        let err = parse_config_str(&redacted_json, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("redacted"), "{err}");

        let unknown = r#"
[listeners]
http_addr = "127.0.0.1:8080"
[gateway]
typo = true
"#;
        let err = parse_config_str(unknown, false).unwrap_err().to_string();
        assert!(err.contains("typo"), "{err}");

        let invalid = r#"
[listeners]
http_addr = "127.0.0.1:8080"
[gateway]
controller_name = "  "
api_server_url = "ftp://bad.local"
bearer_token = " "
ca_cert_path = "ca.pem"
insecure_skip_tls_verify = true
watch_namespaces = [""]
resync_interval_ms = 0
connect_timeout_ms = 0
status_address = " "
"#;
        let err = parse_config_str(invalid, false).unwrap_err().to_string();
        assert!(err.contains("gateway.controller_name"), "{err}");
        assert!(err.contains("gateway.api_server_url"), "{err}");
        assert!(err.contains("gateway.bearer_token"), "{err}");
        assert!(err.contains("gateway.insecure_skip_tls_verify"), "{err}");
        assert!(err.contains("gateway.watch_namespaces"), "{err}");
        assert!(err.contains("gateway.resync_interval_ms"), "{err}");
        assert!(err.contains("gateway.connect_timeout_ms"), "{err}");
        assert!(err.contains("gateway.status_address"), "{err}");
    }
}
