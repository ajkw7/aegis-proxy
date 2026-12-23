use crate::error::ProxyError;
use aegis_config::{PathMatchConfig, RouteConfig, WeightedBackend};
use aegis_traffic::{AdaptiveConcurrencyLimiter, ShadowDispatcher};
use http::{HeaderMap, Method};
use regex::Regex;
use std::collections::HashMap;
use std::sync::Arc;

enum CompiledPathMatch {
    Prefix(String),
    Exact(String),
    Regex(Regex),
}

pub struct CompiledRoute {
    pub config: RouteConfig,
    hosts: Vec<String>,
    path_match: CompiledPathMatch,
    methods: Vec<Method>,
    headers: Vec<(String, String)>,
    total_backend_weight: u64,
    pub concurrency_limiter: Option<Arc<AdaptiveConcurrencyLimiter>>,
    pub shadow_dispatcher: Option<Arc<ShadowDispatcher>>,
}

impl CompiledRoute {
    fn compile(config: RouteConfig) -> Result<Self, ProxyError> {
        let path_match = match &config.path_match {
            PathMatchConfig::Prefix(p) => CompiledPathMatch::Prefix(p.clone()),
            PathMatchConfig::Exact(e) => CompiledPathMatch::Exact(e.clone()),
            PathMatchConfig::Regex(r) => {
                let re = Regex::new(r)
                    .map_err(|e| ProxyError::Runtime(format!("invalid route regex '{r}': {e}")))?;
                CompiledPathMatch::Regex(re)
            }
        };

        let hosts = config
            .hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();

        let methods = config
            .methods
            .iter()
            .map(|m| {
                Method::from_bytes(m.trim().to_ascii_uppercase().as_bytes()).map_err(|e| {
                    ProxyError::Runtime(format!(
                        "route '{}' has invalid method '{m}': {e}",
                        config.name
                    ))
                })
            })
            .collect::<Result<_, _>>()?;

        let headers = config
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();

        let total_backend_weight: u64 = config.backends.iter().map(|b| u64::from(b.weight)).sum();
        let concurrency_limiter = config
            .concurrency_limit
            .clone()
            .map(|c| Arc::new(AdaptiveConcurrencyLimiter::new(c)));
        let shadow_dispatcher = config
            .shadow
            .clone()
            .map(|s| Arc::new(ShadowDispatcher::new(s)));

        Ok(Self {
            config,
            hosts,
            path_match,
            methods,
            headers,
            total_backend_weight,
            concurrency_limiter,
            shadow_dispatcher,
        })
    }

    pub fn matches(&self, host: &str, path: &str, method: &Method, headers: &HeaderMap) -> bool {
        if !self.hosts.is_empty() {
            let host_no_port = strip_port(host);
            let matched = self.hosts.iter().any(|pattern| {
                if let Some(domain) = pattern.strip_prefix("*.") {
                    host_no_port
                        .strip_suffix(domain)
                        .and_then(|sub| sub.strip_suffix('.'))
                        .is_some_and(|sub| !sub.is_empty())
                } else {
                    host_no_port == *pattern
                }
            });
            if !matched {
                return false;
            }
        }

        if !self.methods.is_empty() && !self.methods.contains(method) {
            return false;
        }

        let path_ok = match &self.path_match {
            CompiledPathMatch::Prefix(p) => strip_path_prefix(path, p).is_some(),
            CompiledPathMatch::Exact(e) => path == e,
            CompiledPathMatch::Regex(re) => re.is_match(path),
        };
        if !path_ok {
            return false;
        }

        for (k, expected) in &self.headers {
            match headers.get(k.as_str()).and_then(|v| v.to_str().ok()) {
                Some(actual) if actual == expected => {}
                _ => return false,
            }
        }

        true
    }

    pub fn pick_backend(&self) -> Option<&WeightedBackend> {
        if self.config.backends.is_empty() {
            return None;
        }
        if self.config.backends.len() == 1 || self.total_backend_weight == 0 {
            return self.config.backends.first();
        }
        let mut roll = fastrand::u64(..self.total_backend_weight);
        for b in &self.config.backends {
            let w = u64::from(b.weight);
            if roll < w {
                return Some(b);
            }
            roll -= w;
        }
        self.config.backends.last()
    }

    pub fn rewrite_path_and_query(&self, path_and_query: &str) -> String {
        let (orig_path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };

        let mut new_path = if let Some(strip) = &self.config.strip_prefix {
            let stripped = strip_path_prefix(orig_path, strip).unwrap_or(orig_path);
            if stripped.is_empty() {
                "/".to_string()
            } else if !stripped.starts_with('/') {
                format!("/{stripped}")
            } else {
                stripped.to_string()
            }
        } else {
            orig_path.to_string()
        };

        if let Some(prefix) = &self.config.rewrite_prefix {
            if new_path == "/" {
                new_path = prefix.clone();
            } else {
                new_path = format!("{}{}", prefix.trim_end_matches('/'), new_path);
            }
        }

        match query {
            Some(q) => format!("{new_path}?{q}"),
            None => new_path,
        }
    }
}

/// Like `str::strip_prefix`, but `/api` does not match `/api-internal`.
fn strip_path_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(prefix)?;
    let at_boundary =
        rest.is_empty() || rest.starts_with('/') || prefix.is_empty() || prefix.ends_with('/');
    at_boundary.then_some(rest)
}

fn strip_port(host: &str) -> String {
    let lower = host.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('[') {
        // IPv6 literal
        if let Some(end) = rest.find(']') {
            return lower[..=end + 1].to_string();
        }
        return lower;
    }
    match lower.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => lower,
    }
}

#[derive(Clone)]
pub struct Router {
    pub routes: Vec<Arc<CompiledRoute>>,
}

impl Router {
    pub fn compile(configs: &[RouteConfig], prev: Option<&Router>) -> Result<Self, ProxyError> {
        let prev_by_name: HashMap<&str, &Arc<CompiledRoute>> = prev
            .map(|r| {
                r.routes
                    .iter()
                    .map(|cr| (cr.config.name.as_str(), cr))
                    .collect()
            })
            .unwrap_or_default();

        let mut routes = Vec::with_capacity(configs.len());
        for cfg in configs {
            let mut compiled = CompiledRoute::compile(cfg.clone())?;
            if let (Some(new_cfg), Some(old_route)) =
                (&cfg.concurrency_limit, prev_by_name.get(cfg.name.as_str()))
                && let Some(old_lim) = &old_route.concurrency_limiter
            {
                compiled.concurrency_limiter = Some(Arc::new(
                    AdaptiveConcurrencyLimiter::replacing(new_cfg.clone(), old_lim),
                ));
            }
            routes.push(Arc::new(compiled));
        }
        Ok(Self { routes })
    }

    pub fn match_request(
        &self,
        host: &str,
        path: &str,
        method: &Method,
        headers: &HeaderMap,
    ) -> Option<&Arc<CompiledRoute>> {
        self.routes
            .iter()
            .find(|r| r.matches(host, path, method, headers))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn route(fields: serde_json::Value) -> Result<CompiledRoute, ProxyError> {
        let mut route = serde_json::json!({ "name": "r", "backends": [] });
        for (k, v) in fields.as_object().unwrap() {
            route[k] = v.clone();
        }
        CompiledRoute::compile(serde_json::from_value(route).unwrap())
    }

    fn matches(r: &CompiledRoute, host: &str, path: &str) -> bool {
        r.matches(host, path, &Method::GET, &HeaderMap::new())
    }

    #[test]
    fn wildcard_host_only_matches_subdomains() {
        let r = route(serde_json::json!({ "hosts": ["*.example.com"] })).unwrap();
        assert!(matches(&r, "a.example.com:8443", "/"));
        assert!(matches(&r, "a.b.example.com", "/"));
        for host in [
            "evilexample.com",
            "example.com",
            ".example.com",
            "example.com.evil.net",
        ] {
            assert!(!matches(&r, host, "/"), "{host}");
        }
    }

    #[test]
    fn prefixes_end_at_a_path_segment() {
        let prefix = |p: &str| {
            route(serde_json::json!({
                "path_match": { "type": "prefix", "value": p },
                "strip_prefix": p,
            }))
            .unwrap()
        };
        let api = prefix("/api");
        assert!(matches(&api, "", "/api") && matches(&api, "", "/api/x"));
        assert!(!matches(&api, "", "/api-internal") && !matches(&api, "", "/apix"));
        assert_eq!(api.rewrite_path_and_query("/api?q=1"), "/?q=1");
        assert_eq!(api.rewrite_path_and_query("/api/x"), "/x");
        assert_eq!(
            api.rewrite_path_and_query("/api-internal/x"),
            "/api-internal/x"
        );

        let slash = prefix("/api/");
        assert!(matches(&slash, "", "/api/x") && !matches(&slash, "", "/api"));
        assert_eq!(slash.rewrite_path_and_query("/api/x"), "/x");
        assert!(matches(&prefix("/"), "", "/anything"));
    }

    #[test]
    fn invalid_method_is_an_error_instead_of_matching_everything() {
        assert!(route(serde_json::json!({ "methods": ["GET POST"] })).is_err());
        let r = route(serde_json::json!({ "methods": ["post"] })).unwrap();
        assert!(!matches(&r, "", "/"));
    }
}
