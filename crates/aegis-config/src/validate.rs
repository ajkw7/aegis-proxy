use crate::ip_range::IpRange;
use crate::redact::REDACTED;
use crate::schema::{
    AdaptiveConcurrencyConfig, CircuitBreakerConfig, ClientAuthMode, DownstreamTlsConfig,
    GatewayControllerConfig, PathMatchConfig, ProxyConfig, RateLimitBackendConfig, RouteConfig,
    SpiffeConfig, UpstreamTlsConfig, ValueMatchConfig, WasmFilterConfig,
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

        if let Some(spiffe) = &self.spiffe {
            validate_spiffe_config(spiffe, &mut errors);
        }

        if let Some(gateway) = &self.gateway {
            validate_gateway_config(gateway, &mut errors);
        }

        let needs_tls = self.listeners.https_addr.is_some() || self.listeners.http3_addr.is_some();
        if needs_tls {
            match &self.tls {
                None => {
                    errors.push(
                        "tls section is required when https_addr or http3_addr is set".to_string(),
                    );
                }
                Some(tls) => {
                    validate_downstream_tls(tls, self.spiffe.is_some(), &mut errors);
                }
            }
        } else if let Some(tls) = &self.tls {
            validate_downstream_tls(tls, self.spiffe.is_some(), &mut errors);
        }

        if let Some(rl) = &self.rate_limit
            && let RateLimitBackendConfig::PeerSync {
                sync_interval_ms,
                window_ms,
                spiffe,
                allowed_spiffe_ids,
                allowed_trust_domains,
                ..
            } = &rl.backend
        {
            if *sync_interval_ms == 0 {
                errors.push("rate_limit.backend.sync_interval_ms must be > 0".to_string());
            }
            if *window_ms == 0 {
                errors.push("rate_limit.backend.window_ms must be > 0".to_string());
            }
            validate_spiffe_allowlists(
                "rate_limit.backend",
                allowed_spiffe_ids,
                allowed_trust_domains,
                &mut errors,
            );
            if *spiffe && self.spiffe.is_none() {
                errors.push(
                    "[spiffe] section is required when rate_limit.backend.spiffe = true"
                        .to_string(),
                );
            }
            if !*spiffe && (!allowed_spiffe_ids.is_empty() || !allowed_trust_domains.is_empty()) {
                errors.push(
                    "rate_limit.backend.allowed_spiffe_ids / allowed_trust_domains require rate_limit.backend.spiffe = true"
                        .to_string(),
                );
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

            if let Some(tls) = &cluster.tls {
                validate_upstream_tls(&cluster.name, tls, self.spiffe.is_some(), &mut errors);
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

            if route.backends.is_empty()
                && route.status_backends.is_empty()
                && route.redirect.is_none()
            {
                errors.push(format!(
                    "route '{}' must define at least one backend",
                    route.name
                ));
            }

            validate_route_actions(route, &mut errors);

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
                .chain(r.header_matches.iter().map(|m| &m.value))
                .chain(r.query_matches.iter().map(|m| &m.value))
                .chain(r.request_headers_append.iter().map(|h| &h.value))
                .chain(r.response_headers_append.iter().map(|h| &h.value))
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

/// Validates a SPIFFE trust domain per the SPIFFE ID specification.
pub fn validate_trust_domain(td: &str) -> Result<(), String> {
    if td.is_empty() || td.len() > 255 {
        return Err(format!(
            "invalid trust domain '{td}': length must be between 1 and 255 bytes"
        ));
    }
    if !td
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid trust domain '{td}': only [a-z0-9._-] are allowed"
        ));
    }
    Ok(())
}

/// Validates a SPIFFE ID URI and returns `(trust_domain, path)`.
pub fn validate_spiffe_id(id: &str) -> Result<(&str, &str), String> {
    if id.len() > 2048 {
        return Err("invalid SPIFFE ID: exceeds maximum length of 2048 bytes".to_string());
    }
    let Some(rest) = id.strip_prefix("spiffe://") else {
        return Err(format!(
            "invalid SPIFFE ID '{id}': must start with 'spiffe://'"
        ));
    };
    if rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "invalid SPIFFE ID '{id}': query strings and fragments are not allowed"
        ));
    }
    let (trust_domain, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    validate_trust_domain(trust_domain)?;
    if !path.is_empty() {
        if path.ends_with('/') {
            return Err(format!(
                "invalid SPIFFE ID '{id}': path must not have a trailing '/'"
            ));
        }
        for segment in path[1..].split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(format!(
                    "invalid SPIFFE ID '{id}': path must not contain empty, '.', or '..' segments"
                ));
            }
            if !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(format!(
                    "invalid SPIFFE ID '{id}': path contains invalid characters"
                ));
            }
        }
    }
    Ok((trust_domain, path))
}

fn validate_gateway_config(cfg: &GatewayControllerConfig, errors: &mut Vec<String>) {
    if cfg.controller_name.trim().is_empty() {
        errors.push("gateway.controller_name must not be empty".to_string());
    }
    if let Some(raw_url) = &cfg.api_server_url {
        if is_redacted_url(raw_url) {
            errors.push(
                "gateway.api_server_url contains a redacted placeholder in place of a real URL"
                    .to_string(),
            );
        } else {
            match Url::parse(raw_url) {
                Ok(u) if (u.scheme() == "http" || u.scheme() == "https") && u.has_host() => {}
                Ok(u) => errors.push(format!(
                    "gateway.api_server_url '{}' must use http or https with a host (got scheme '{}')",
                    crate::redacted_url(raw_url),
                    u.scheme()
                )),
                Err(e) => errors.push(format!(
                    "gateway.api_server_url '{}' is not a valid URL: {e}",
                    crate::redacted_url(raw_url)
                )),
            }
        }
    }
    if let Some(tok) = cfg.bearer_token.as_deref() {
        if tok.trim().is_empty() {
            errors.push("gateway.bearer_token must not be empty".to_string());
        }
        if tok == REDACTED {
            errors.push("gateway.bearer_token is a redacted placeholder, not a token".to_string());
        }
    }
    if let Some(path) = &cfg.bearer_token_path
        && path.as_os_str().is_empty()
    {
        errors.push("gateway.bearer_token_path must not be empty".to_string());
    }
    if let Some(path) = &cfg.ca_cert_path
        && path.as_os_str().is_empty()
    {
        errors.push("gateway.ca_cert_path must not be empty".to_string());
    }
    if cfg.insecure_skip_tls_verify && cfg.ca_cert_path.is_some() {
        errors.push(
            "gateway.insecure_skip_tls_verify cannot be combined with gateway.ca_cert_path"
                .to_string(),
        );
    }
    for ns in &cfg.watch_namespaces {
        if ns.trim().is_empty() {
            errors.push("gateway.watch_namespaces entries must not be empty".to_string());
        }
    }
    if cfg.resync_interval_ms == 0 {
        errors.push("gateway.resync_interval_ms must be > 0".to_string());
    }
    if cfg.connect_timeout_ms == 0 {
        errors.push("gateway.connect_timeout_ms must be > 0".to_string());
    }
    if let Some(addr) = &cfg.status_address
        && addr.trim().is_empty()
    {
        errors.push("gateway.status_address must not be empty".to_string());
    }
}

fn validate_spiffe_config(cfg: &SpiffeConfig, errors: &mut Vec<String>) {
    if cfg.startup_timeout_ms == 0 {
        errors.push("spiffe.startup_timeout_ms must be > 0".to_string());
    }
    if cfg.reconnect_backoff_ms == 0 {
        errors.push("spiffe.reconnect_backoff_ms must be > 0".to_string());
    }
    if let Some(socket) = &cfg.workload_api_socket {
        let valid_unix = socket
            .strip_prefix("unix://")
            .is_some_and(|s| !s.is_empty());
        let valid_tcp = socket.strip_prefix("tcp://").is_some_and(|s| !s.is_empty());
        if !valid_unix && !valid_tcp {
            errors.push(
                "spiffe.workload_api_socket must start with 'unix://' or 'tcp://' and be non-empty"
                    .to_string(),
            );
        }
    }
}

fn validate_spiffe_allowlists(
    owner: &str,
    ids: &[String],
    trust_domains: &[String],
    errors: &mut Vec<String>,
) {
    for id in ids {
        if let Err(err) = validate_spiffe_id(id) {
            errors.push(format!("{owner}.allowed_spiffe_ids: {err}"));
        }
    }
    for td in trust_domains {
        if let Err(err) = validate_trust_domain(td) {
            errors.push(format!("{owner}.allowed_trust_domains: {err}"));
        }
    }
}

fn validate_downstream_tls(
    tls: &DownstreamTlsConfig,
    has_spiffe_cfg: bool,
    errors: &mut Vec<String>,
) {
    let has_policy = !tls.allowed_spiffe_ids.is_empty() || !tls.allowed_trust_domains.is_empty();
    validate_spiffe_allowlists(
        "tls",
        &tls.allowed_spiffe_ids,
        &tls.allowed_trust_domains,
        errors,
    );
    if has_policy && tls.client_auth == ClientAuthMode::Off {
        errors.push(
            "tls.allowed_spiffe_ids / tls.allowed_trust_domains require tls.client_auth to be optional or required"
                .to_string(),
        );
    }

    if tls.spiffe {
        if !has_spiffe_cfg {
            errors.push("[spiffe] section is required when tls.spiffe = true".to_string());
        }
        if tls.cert_path.is_some() || tls.key_path.is_some() || tls.client_ca_path.is_some() {
            errors.push(
                "tls.cert_path, tls.key_path, and tls.client_ca_path cannot be set when tls.spiffe = true"
                    .to_string(),
            );
        }
        return;
    }

    if tls.cert_path.is_none() || tls.key_path.is_none() {
        errors.push(
            "tls.cert_path and tls.key_path are required when tls.spiffe = false".to_string(),
        );
    }
    if tls.client_auth != ClientAuthMode::Off && tls.client_ca_path.is_none() {
        errors.push(
            "tls.client_ca_path is required when tls.client_auth is optional or required"
                .to_string(),
        );
    }
}

fn validate_upstream_tls(
    cluster_name: &str,
    tls: &UpstreamTlsConfig,
    has_spiffe_cfg: bool,
    errors: &mut Vec<String>,
) {
    let owner = format!("cluster '{cluster_name}' tls");
    let has_policy = !tls.allowed_spiffe_ids.is_empty() || !tls.allowed_trust_domains.is_empty();
    validate_spiffe_allowlists(
        &owner,
        &tls.allowed_spiffe_ids,
        &tls.allowed_trust_domains,
        errors,
    );
    if has_policy && tls.insecure_skip_verify {
        errors.push(format!(
            "{owner}.allowed_spiffe_ids / allowed_trust_domains cannot be used with insecure_skip_verify = true"
        ));
    }

    if tls.spiffe {
        if !has_spiffe_cfg {
            errors.push(format!(
                "[spiffe] section is required when {owner}.spiffe = true"
            ));
        }
        if tls.insecure_skip_verify {
            errors.push(format!(
                "{owner}.insecure_skip_verify cannot be true when spiffe = true"
            ));
        }
        if tls.ca_path.is_some() || tls.client_cert_path.is_some() || tls.client_key_path.is_some()
        {
            errors.push(format!(
                "{owner}.ca_path, client_cert_path, and client_key_path cannot be set when spiffe = true"
            ));
        }
        return;
    }

    if tls.client_cert_path.is_some() != tls.client_key_path.is_some() {
        errors.push(format!(
            "{owner} requires both client_cert_path and client_key_path"
        ));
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

fn validate_route_actions(route: &RouteConfig, errors: &mut Vec<String>) {
    let mut fail = |problem: String| errors.push(format!("route '{}' {problem}", route.name));

    for (field, matches) in [
        ("header_matches", &route.header_matches),
        ("query_matches", &route.query_matches),
    ] {
        for ValueMatchConfig { name, value, regex } in matches {
            if name.is_empty() || (field == "header_matches" && !is_header_name(name)) {
                fail(format!("{field} has invalid name '{name}'"));
            }
            if *regex && let Err(e) = full_match_regex(value) {
                fail(format!("{field} '{name}' has invalid regex: {e}"));
            }
        }
    }

    for (field, names, managed) in [
        (
            "request_headers_remove",
            &route.request_headers_remove,
            is_managed_request_header as fn(&str) -> bool,
        ),
        (
            "response_headers_remove",
            &route.response_headers_remove,
            is_managed_response_header,
        ),
    ] {
        for name in names {
            if !is_header_name(name) {
                fail(format!("{field} has invalid name '{name}'"));
            } else if managed(name) {
                fail(format!("{field} cannot change '{name}'"));
            }
        }
    }
    for (field, entries, managed) in [
        (
            "request_headers_append",
            &route.request_headers_append,
            is_managed_request_header as fn(&str) -> bool,
        ),
        (
            "response_headers_append",
            &route.response_headers_append,
            is_managed_response_header,
        ),
    ] {
        for h in entries {
            if !is_header_name(&h.name) || !is_header_value(&h.value) {
                fail(format!("{field} has invalid header '{}'", h.name));
            } else if managed(&h.name) {
                fail(format!("{field} cannot change '{}'", h.name));
            }
        }
    }

    if let Some(path) = &route.rewrite_path {
        if !path.starts_with('/') || path.contains(['?', '#']) || !is_header_value(path) {
            fail("rewrite_path must be a path that starts with '/'".to_string());
        }
        if route.strip_prefix.is_some() || route.rewrite_prefix.is_some() {
            fail("rewrite_path cannot be combined with strip_prefix or rewrite_prefix".to_string());
        }
    }

    if let Some(redirect) = &route.redirect {
        if !route.backends.is_empty() || !route.status_backends.is_empty() {
            fail("cannot have both redirect and backends".to_string());
        }
        if !matches!(redirect.status, 301 | 302 | 303 | 307 | 308) {
            fail("redirect.status must be 301, 302, 303, 307 or 308".to_string());
        }
        if let Some(scheme) = &redirect.scheme
            && !matches!(scheme.as_str(), "http" | "https")
        {
            fail("redirect.scheme must be http or https".to_string());
        }
        if let Some(host) = &redirect.hostname
            && (host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
        {
            fail(format!("redirect.hostname '{host}' is not a host name"));
        }
        if redirect.port == Some(0) {
            fail("redirect.port must be > 0".to_string());
        }
    }

    for backend in &route.status_backends {
        if !(400..=599).contains(&backend.status) {
            fail("status_backends status must be within 400..=599".to_string());
        }
        if backend.weight == 0 {
            fail("status_backends weight must be > 0".to_string());
        }
    }

    if route.total_timeout_ms == Some(0) {
        fail("total_timeout_ms must be > 0".to_string());
    }
}

/// Compiles a pattern that has to match a value from start to end.
pub fn full_match_regex(pattern: &str) -> Result<Regex, regex::Error> {
    // On its own as well, because `a)|(b` would only be valid, and match more, inside the group.
    Regex::new(pattern)?;
    Regex::new(&format!("^(?:{pattern})$"))
}

pub fn is_header_name(name: &str) -> bool {
    is_http_token(name)
}

pub fn is_header_value(value: &str) -> bool {
    value.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~'))
}

/// Headers that describe the connection or the framing of the message.
const CONNECTION_HEADERS: [&str; 10] = [
    "connection",
    "content-length",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Request headers whose content upstreams have to be able to rely on.
const CLIENT_HEADERS: [&str; 10] = [
    "forwarded",
    "host",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "x-client-cert-subject",
    "x-client-cert-cn",
    "x-client-cert-fingerprint",
    "x-client-cert-spiffe-id",
];

/// Whether a request header is the proxy's own business, which routes cannot take over by
/// removing or appending to it.
pub fn is_managed_request_header(name: &str) -> bool {
    is_managed_response_header(name) || CLIENT_HEADERS.iter().any(|h| h.eq_ignore_ascii_case(name))
}

/// Like [`is_managed_request_header`], for responses.
pub fn is_managed_response_header(name: &str) -> bool {
    CONNECTION_HEADERS
        .iter()
        .any(|h| h.eq_ignore_ascii_case(name))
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
