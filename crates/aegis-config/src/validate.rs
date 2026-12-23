use crate::ip_range::IpRange;
use crate::redact::REDACTED;
use crate::schema::{
    AdaptiveConcurrencyConfig, CircuitBreakerConfig, ClientAuthMode, PathMatchConfig, ProxyConfig,
    RateLimitBackendConfig, WasmFilterConfig,
};
use regex::Regex;
use std::collections::HashSet;
use std::net::SocketAddr;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("failed to parse JSON config: {0}")]
    Json(#[from] serde_json::Error),
    #[error("configuration validation failed:\n  - {}", .0.join("\n  - "))]
    Validation(Vec<String>),
}

impl ProxyConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut errors = Vec::new();

        if self.node_id.trim().is_empty() {
            errors.push("node_id must not be empty".to_string());
        }

        if self.listeners.http_addr.is_none()
            && self.listeners.https_addr.is_none()
            && self.listeners.http3_addr.is_none()
        {
            errors.push(
                "at least one listener (http_addr, https_addr, or http3_addr) must be configured"
                    .to_string(),
            );
        }

        let limits = &self.listeners.limits;
        for (name, zero) in [
            ("max_connections", limits.max_connections == 0),
            ("header_read_timeout_ms", limits.header_read_timeout_ms == 0),
            ("body_read_timeout_ms", limits.body_read_timeout_ms == 0),
            (
                "tls_handshake_timeout_ms",
                limits.tls_handshake_timeout_ms == 0,
            ),
            ("stream_idle_timeout_ms", limits.stream_idle_timeout_ms == 0),
        ] {
            if zero {
                errors.push(format!("listeners.limits.{name} must be > 0"));
            }
        }

        for range in &self.listeners.trusted_proxies {
            if let Err(err) = range.parse::<IpRange>() {
                errors.push(format!("listeners.trusted_proxies: {err}"));
            }
        }

        self.validate_admin_auth(&mut errors);

        let needs_tls = self.listeners.https_addr.is_some() || self.listeners.http3_addr.is_some();
        if needs_tls {
            match &self.tls {
                None => {
                    errors.push(
                        "tls section is required when https_addr or http3_addr is set".to_string(),
                    );
                }
                Some(tls) => {
                    if tls.client_auth != ClientAuthMode::Off && tls.client_ca_path.is_none() {
                        errors.push(
                            "tls.client_ca_path is required when tls.client_auth is optional or required"
                                .to_string(),
                        );
                    }
                }
            }
        }

        if let Some(rl) = &self.rate_limit
            && let RateLimitBackendConfig::PeerSync {
                sync_interval_ms,
                window_ms,
                ..
            } = &rl.backend
        {
            if *sync_interval_ms == 0 {
                errors.push("rate_limit.backend.sync_interval_ms must be > 0".to_string());
            }
            if *window_ms == 0 {
                errors.push("rate_limit.backend.window_ms must be > 0".to_string());
            }
        }

        let mut cluster_names = HashSet::new();
        for cluster in &self.clusters {
            if cluster.name.trim().is_empty() {
                errors.push("cluster name must not be empty".to_string());
            } else if !cluster_names.insert(cluster.name.as_str()) {
                errors.push(format!("duplicate cluster name '{}'", cluster.name));
            }

            if cluster.endpoints.is_empty() {
                errors.push(format!(
                    "cluster '{}' must have at least one endpoint",
                    cluster.name
                ));
            }

            for ep in &cluster.endpoints {
                if ep.weight == 0 {
                    errors.push(format!(
                        "cluster '{}' endpoint '{}' weight must be > 0",
                        cluster.name,
                        crate::redacted_url(&ep.url)
                    ));
                }
                match Url::parse(&ep.url) {
                    Ok(u) if u.scheme() == "http" || u.scheme() == "https" => {}
                    Ok(u) => errors.push(format!(
                        "cluster '{}' endpoint '{}' has unsupported scheme '{}'",
                        cluster.name,
                        crate::redacted_url(&ep.url),
                        u.scheme()
                    )),
                    Err(e) => errors.push(format!(
                        "cluster '{}' endpoint '{}' is not a valid URL: {e}",
                        cluster.name,
                        crate::redacted_url(&ep.url)
                    )),
                }
            }

            if let Some(tls) = &cluster.tls
                && tls.client_cert_path.is_some() != tls.client_key_path.is_some()
            {
                errors.push(format!(
                    "cluster '{}' tls requires both client_cert_path and client_key_path",
                    cluster.name
                ));
            }

            if let Some(cb) = &cluster.circuit_breaker {
                validate_circuit_breaker(&cluster.name, cb, &mut errors);
            }

            if let Some(ac) = &cluster.concurrency_limit {
                validate_concurrency(&format!("cluster '{}'", cluster.name), ac, &mut errors);
            }
        }

        let wasm_names = validate_wasm_filters(&self.wasm_filters, &mut errors);

        let mut route_names = HashSet::new();
        for route in &self.routes {
            if route.name.trim().is_empty() {
                errors.push("route name must not be empty".to_string());
            } else if !route_names.insert(route.name.as_str()) {
                errors.push(format!("duplicate route name '{}'", route.name));
            }

            if let PathMatchConfig::Regex(pat) = &route.path_match
                && let Err(e) = Regex::new(pat)
            {
                errors.push(format!(
                    "route '{}' has invalid regex '{}': {e}",
                    route.name, pat
                ));
            }

            for method in &route.methods {
                if !is_http_token(method.trim()) {
                    errors.push(format!(
                        "route '{}' has invalid method '{method}'",
                        route.name
                    ));
                }
            }

            if route.backends.is_empty() {
                errors.push(format!(
                    "route '{}' must define at least one backend",
                    route.name
                ));
            }

            for backend in &route.backends {
                if backend.weight == 0 {
                    errors.push(format!(
                        "route '{}' backend '{}' weight must be > 0",
                        route.name, backend.cluster
                    ));
                }
                if !cluster_names.contains(backend.cluster.as_str()) {
                    errors.push(format!(
                        "route '{}' references unknown cluster '{}'",
                        route.name, backend.cluster
                    ));
                }
            }

            if let Some(rl) = &route.rate_limit {
                if !(rl.requests_per_second.is_finite() && rl.requests_per_second > 0.0) {
                    errors.push(format!(
                        "route '{}' rate_limit.requests_per_second must be > 0",
                        route.name
                    ));
                }
                if rl.burst == 0 {
                    errors.push(format!(
                        "route '{}' rate_limit.burst must be >= 1",
                        route.name
                    ));
                }
            }

            if let Some(ac) = &route.concurrency_limit {
                validate_concurrency(&format!("route '{}'", route.name), ac, &mut errors);
            }

            if let Some(shadow) = &route.shadow {
                if !cluster_names.contains(shadow.cluster.as_str()) {
                    errors.push(format!(
                        "route '{}' shadow references unknown cluster '{}'",
                        route.name, shadow.cluster
                    ));
                }
                if !(shadow.percentage.is_finite() && (0.0..=100.0).contains(&shadow.percentage)) {
                    errors.push(format!(
                        "route '{}' shadow.percentage must be within 0.0..=100.0",
                        route.name
                    ));
                }
                if shadow.max_in_flight == 0 {
                    errors.push(format!(
                        "route '{}' shadow.max_in_flight must be >= 1",
                        route.name
                    ));
                }
            }

            for filter_name in &route.wasm_filters {
                if !wasm_names.contains(filter_name.as_str()) {
                    errors.push(format!(
                        "route '{}' references unknown wasm filter '{}'",
                        route.name, filter_name
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(errors))
        }
    }

    /// Token of the peer-sync backend, if that backend is configured with one.
    pub fn peer_sync_token(&self) -> Option<&str> {
        match self.rate_limit.as_ref().map(|rl| &rl.backend) {
            Some(RateLimitBackendConfig::PeerSync { auth_token, .. }) => auth_token.as_deref(),
            _ => None,
        }
    }

    /// Tokens an admin listener reachable from other machines cannot run without.
    pub fn missing_admin_tokens(&self) -> Option<&'static str> {
        if self.listeners.admin_token.is_none() {
            return Some("listeners.admin_token is required when the admin API is not on loopback");
        }
        let peer_sync = matches!(
            self.rate_limit.as_ref().map(|rl| &rl.backend),
            Some(RateLimitBackendConfig::PeerSync { .. })
        );
        if peer_sync && self.peer_sync_token().is_none() {
            return Some(
                "rate_limit.backend.auth_token is required when the admin API is not on loopback",
            );
        }
        None
    }

    fn validate_admin_auth(&self, errors: &mut Vec<String>) {
        let admin_token = self.listeners.admin_token.as_deref();
        let peer_token = self.peer_sync_token();
        for (name, token) in [
            ("listeners.admin_token", admin_token),
            ("rate_limit.backend.auth_token", peer_token),
        ] {
            if token.is_some_and(|t| t.trim().is_empty()) {
                errors.push(format!("{name} must not be empty"));
            }
            if token == Some(REDACTED) {
                errors.push(format!("{name} is a redacted placeholder, not a token"));
            }
        }
        if admin_token.is_some() && admin_token == peer_token {
            errors.push(
                "rate_limit.backend.auth_token must differ from listeners.admin_token".to_string(),
            );
        }
        let redacted_url = match self.rate_limit.as_ref().map(|rl| &rl.backend) {
            Some(RateLimitBackendConfig::Redis { url, .. }) => is_redacted_url(url),
            Some(RateLimitBackendConfig::PeerSync { peers, .. }) => {
                peers.iter().any(|p| is_redacted_url(p))
            }
            _ => false,
        } || self
            .clusters
            .iter()
            .flat_map(|c| &c.endpoints)
            .any(|e| is_redacted_url(&e.url));
        let redacted_header = self.routes.iter().any(|r| {
            r.headers
                .values()
                .chain(r.request_headers_add.values())
                .chain(r.response_headers_add.values())
                .chain(r.shadow.iter().flat_map(|s| s.headers_add.values()))
                .any(|v| v == REDACTED)
        }) || self
            .wasm_filters
            .iter()
            .flat_map(|f| f.config.values())
            .any(|v| v == REDACTED);
        if redacted_url || redacted_header {
            errors
                .push("config contains redacted placeholders in place of real values".to_string());
        }

        if let Some(addr) = &self.listeners.admin_addr
            && !is_loopback_addr(addr)
            && let Some(problem) = self.missing_admin_tokens()
        {
            errors.push(problem.to_string());
        }
    }
}

fn validate_wasm_filters<'a>(
    filters: &'a [WasmFilterConfig],
    errors: &mut Vec<String>,
) -> HashSet<&'a str> {
    const MIN_MEMORY_BYTES: usize = 65_536;
    const MAX_MEMORY_BYTES: usize = 256 * 1024 * 1024;

    let mut names = HashSet::new();
    for filter in filters {
        if filter.name.trim().is_empty() {
            errors.push("wasm_filters name must not be empty".to_string());
        } else if !names.insert(filter.name.as_str()) {
            errors.push(format!("duplicate wasm filter name '{}'", filter.name));
        }

        if filter.path.as_os_str().is_empty() {
            errors.push(format!(
                "wasm filter '{}' path must not be empty",
                filter.name
            ));
        }
        if filter.max_fuel == 0 {
            errors.push(format!(
                "wasm filter '{}' max_fuel must be > 0",
                filter.name
            ));
        }
        if !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&filter.max_memory_bytes) {
            errors.push(format!(
                "wasm filter '{}' max_memory_bytes must be within {MIN_MEMORY_BYTES}..={MAX_MEMORY_BYTES}",
                filter.name
            ));
        }
    }
    names
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_redacted_url(raw: &str) -> bool {
    raw == REDACTED || Url::parse(raw).is_ok_and(|u| u.password() == Some("%5Bredacted%5D"))
}

/// Host names other than `localhost` count as non-loopback because they can resolve anywhere.
fn is_loopback_addr(addr: &str) -> bool {
    match addr.parse::<SocketAddr>() {
        Ok(a) => a.ip().is_loopback(),
        Err(_) => addr
            .rsplit_once(':')
            .is_some_and(|(host, _)| host.eq_ignore_ascii_case("localhost")),
    }
}

fn validate_circuit_breaker(name: &str, cb: &CircuitBreakerConfig, errors: &mut Vec<String>) {
    if !(cb.failure_rate_threshold.is_finite()
        && cb.failure_rate_threshold > 0.0
        && cb.failure_rate_threshold <= 1.0)
    {
        errors.push(format!(
            "cluster '{name}' circuit_breaker.failure_rate_threshold must be in (0.0, 1.0]"
        ));
    }
    if cb.half_open_max_probes == 0 {
        errors.push(format!(
            "cluster '{name}' circuit_breaker.half_open_max_probes must be >= 1"
        ));
    }
    if cb.half_open_success_threshold == 0 {
        errors.push(format!(
            "cluster '{name}' circuit_breaker.half_open_success_threshold must be >= 1"
        ));
    }
    if cb.max_ejection_percent > 100 {
        errors.push(format!(
            "cluster '{name}' circuit_breaker.max_ejection_percent must be <= 100"
        ));
    }
}

fn validate_concurrency(owner: &str, ac: &AdaptiveConcurrencyConfig, errors: &mut Vec<String>) {
    if ac.min_limit == 0 {
        errors.push(format!("{owner} concurrency_limit.min_limit must be >= 1"));
    }
    if ac.initial_limit < ac.min_limit || ac.initial_limit > ac.max_limit {
        errors.push(format!(
            "{owner} concurrency_limit must satisfy min_limit <= initial_limit <= max_limit"
        ));
    }
    if !(ac.smoothing.is_finite() && ac.smoothing > 0.0 && ac.smoothing <= 1.0) {
        errors.push(format!(
            "{owner} concurrency_limit.smoothing must be in (0.0, 1.0]"
        ));
    }
    if !(ac.tolerance.is_finite() && ac.tolerance >= 1.0) {
        errors.push(format!(
            "{owner} concurrency_limit.tolerance must be >= 1.0"
        ));
    }
    if !(ac.backoff_ratio.is_finite() && ac.backoff_ratio > 0.0 && ac.backoff_ratio < 1.0) {
        errors.push(format!(
            "{owner} concurrency_limit.backoff_ratio must be in (0.0, 1.0)"
        ));
    }
}
