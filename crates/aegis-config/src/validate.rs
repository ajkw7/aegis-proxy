use crate::schema::{
    AdaptiveConcurrencyConfig, CircuitBreakerConfig, ClientAuthMode, PathMatchConfig, ProxyConfig,
    RateLimitBackendConfig,
};
use regex::Regex;
use std::collections::HashSet;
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

        let needs_tls = self.listeners.https_addr.is_some() || self.listeners.http3_addr.is_some();
        if needs_tls {
            match &self.tls {
                None => {
                    errors.push("tls section is required when https_addr or http3_addr is set".to_string());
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
                        cluster.name, ep.url
                    ));
                }
                match Url::parse(&ep.url) {
                    Ok(u) if u.scheme() == "http" || u.scheme() == "https" => {}
                    Ok(u) => errors.push(format!(
                        "cluster '{}' endpoint '{}' has unsupported scheme '{}'",
                        cluster.name,
                        ep.url,
                        u.scheme()
                    )),
                    Err(e) => errors.push(format!(
                        "cluster '{}' endpoint '{}' is not a valid URL: {e}",
                        cluster.name, ep.url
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
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(errors))
        }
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
