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
                let re = Regex::new(r).map_err(|e| {
                    ProxyError::Runtime(format!("invalid route regex '{r}': {e}"))
                })?;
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
            .filter_map(|m| Method::from_bytes(m.trim().to_ascii_uppercase().as_bytes()).ok())
            .collect();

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
                if let Some(suffix) = pattern.strip_prefix("*.") {
                    host_no_port.ends_with(suffix) && host_no_port.len() > suffix.len()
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
            CompiledPathMatch::Prefix(p) => path.starts_with(p),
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
            let stripped = orig_path.strip_prefix(strip).unwrap_or(orig_path);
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

pub struct Router {
    pub routes: Vec<Arc<CompiledRoute>>,
}

impl Router {
    pub fn compile(configs: &[RouteConfig], prev: Option<&Router>) -> Result<Self, ProxyError> {
        let prev_by_name: HashMap<&str, &Arc<CompiledRoute>> = prev
            .map(|r| r.routes.iter().map(|cr| (cr.config.name.as_str(), cr)).collect())
            .unwrap_or_default();

        let mut routes = Vec::with_capacity(configs.len());
        for cfg in configs {
            let compiled = CompiledRoute::compile(cfg.clone())?;
            if let (Some(new_lim), Some(old_route)) =
                (&compiled.concurrency_limiter, prev_by_name.get(cfg.name.as_str()))
                && let Some(old_lim) = &old_route.concurrency_limiter
            {
                new_lim.copy_state_from(old_lim);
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
