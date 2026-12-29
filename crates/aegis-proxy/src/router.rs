use crate::error::ProxyError;
use aegis_config::{
    PathMatchConfig, RouteConfig, ValueMatchConfig, WeightedBackend, full_match_regex,
};
use aegis_traffic::{AdaptiveConcurrencyLimiter, ShadowDispatcher};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use regex::Regex;
use std::collections::HashMap;
use std::sync::Arc;

enum CompiledPathMatch {
    Prefix(String),
    Exact(String),
    Regex(Regex),
}

enum ValuePattern {
    Exact(String),
    Regex(Regex),
}

struct CompiledValueMatch {
    name: String,
    pattern: ValuePattern,
}

impl CompiledValueMatch {
    fn compile(configs: &[ValueMatchConfig]) -> Result<Vec<Self>, ProxyError> {
        configs
            .iter()
            .map(|m| {
                let pattern = if m.regex {
                    ValuePattern::Regex(full_match_regex(&m.value).map_err(|e| {
                        ProxyError::Runtime(format!("invalid regex for '{}': {e}", m.name))
                    })?)
                } else {
                    ValuePattern::Exact(m.value.clone())
                };
                Ok(Self {
                    name: m.name.clone(),
                    pattern,
                })
            })
            .collect()
    }

    fn accepts(&self, value: Option<&str>) -> bool {
        value.is_some_and(|value| match &self.pattern {
            ValuePattern::Exact(expected) => value == expected,
            ValuePattern::Regex(re) => re.is_match(value),
        })
    }
}

/// Changes to the headers of a request or response, in this order.
pub struct HeaderEdits {
    remove: Vec<HeaderName>,
    set: Vec<(HeaderName, HeaderValue)>,
    append: Vec<(HeaderName, HeaderValue)>,
}

impl HeaderEdits {
    fn compile<'a>(
        remove: &[String],
        set: impl IntoIterator<Item = (&'a String, &'a String)>,
        append: &[aegis_config::HeaderEntry],
    ) -> Self {
        let entry = |name: &str, value: &str| {
            Some((
                HeaderName::from_bytes(name.as_bytes()).ok()?,
                HeaderValue::from_str(value).ok()?,
            ))
        };
        Self {
            remove: remove
                .iter()
                .filter_map(|name| HeaderName::from_bytes(name.as_bytes()).ok())
                .collect(),
            set: set.into_iter().filter_map(|(k, v)| entry(k, v)).collect(),
            append: append
                .iter()
                .filter_map(|h| entry(&h.name, &h.value))
                .collect(),
        }
    }

    pub fn apply(&self, headers: &mut HeaderMap) {
        for name in &self.remove {
            headers.remove(name);
        }
        for (name, value) in &self.set {
            headers.insert(name.clone(), value.clone());
        }
        for (name, value) in &self.append {
            headers.append(name.clone(), value.clone());
        }
    }
}

/// Who answers a request that a route has matched.
pub enum BackendChoice<'a> {
    Cluster(&'a WeightedBackend),
    /// The proxy itself, with an error.
    Status(StatusCode),
}

/// What routes are selected by.
pub struct RequestLine<'a> {
    pub host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub method: &'a Method,
    /// Whether the client is connected over TLS.
    pub tls: bool,
}

pub struct CompiledRoute {
    pub config: RouteConfig,
    hosts: Vec<String>,
    path_match: CompiledPathMatch,
    methods: Vec<Method>,
    headers: Vec<(String, String)>,
    header_matches: Vec<CompiledValueMatch>,
    query_matches: Vec<CompiledValueMatch>,
    pub request_headers: HeaderEdits,
    pub response_headers: HeaderEdits,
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

        let header_matches = CompiledValueMatch::compile(&config.header_matches)?;
        let query_matches = CompiledValueMatch::compile(&config.query_matches)?;
        let request_headers = HeaderEdits::compile(
            &config.request_headers_remove,
            &config.request_headers_add,
            &config.request_headers_append,
        );
        let response_headers = HeaderEdits::compile(
            &config.response_headers_remove,
            &config.response_headers_add,
            &config.response_headers_append,
        );

        let clusters = config.backends.iter().map(|b| b.weight);
        let statuses = config.status_backends.iter().map(|b| b.weight);
        let total_backend_weight: u64 = clusters.chain(statuses).map(u64::from).sum();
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
            header_matches,
            query_matches,
            request_headers,
            response_headers,
            total_backend_weight,
            concurrency_limiter,
            shadow_dispatcher,
        })
    }

    pub fn matches(&self, req: &RequestLine<'_>, headers: &HeaderMap) -> bool {
        if self.config.client_tls.is_some_and(|tls| tls != req.tls) {
            return false;
        }

        if !self.hosts.is_empty() {
            let host_no_port = strip_port(req.host);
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

        if !self.methods.is_empty() && !self.methods.contains(req.method) {
            return false;
        }

        let path_ok = match &self.path_match {
            CompiledPathMatch::Prefix(p) => strip_path_prefix(req.path, p).is_some(),
            CompiledPathMatch::Exact(e) => req.path == e,
            CompiledPathMatch::Regex(re) => re.is_match(req.path),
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

        let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        if !self
            .header_matches
            .iter()
            .all(|m| m.accepts(header(m.name.as_str())))
        {
            return false;
        }

        self.query_matches.iter().all(|m| {
            let value = url::form_urlencoded::parse(req.query.unwrap_or_default().as_bytes())
                .find(|(name, _)| *name == m.name);
            m.accepts(value.as_ref().map(|(_, value)| &**value))
        })
    }

    pub fn pick_backend(&self) -> Option<BackendChoice<'_>> {
        let clusters = &self.config.backends;
        if self.config.status_backends.is_empty()
            && (clusters.len() <= 1 || self.total_backend_weight == 0)
        {
            return clusters.first().map(BackendChoice::Cluster);
        }
        let mut roll = fastrand::u64(..self.total_backend_weight);
        for b in clusters {
            let w = u64::from(b.weight);
            if roll < w {
                return Some(BackendChoice::Cluster(b));
            }
            roll -= w;
        }
        for b in &self.config.status_backends {
            let w = u64::from(b.weight);
            if roll < w {
                return StatusCode::from_u16(b.status)
                    .ok()
                    .map(BackendChoice::Status);
            }
            roll -= w;
        }
        None
    }

    pub fn rewrite_path_and_query(&self, path_and_query: &str) -> String {
        let (orig_path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };

        let mut new_path = if let Some(path) = &self.config.rewrite_path {
            path.clone()
        } else if let Some(strip) = &self.config.strip_prefix {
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
        req: &RequestLine<'_>,
        headers: &HeaderMap,
    ) -> Option<&Arc<CompiledRoute>> {
        self.routes.iter().find(|r| r.matches(req, headers))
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
        let req = RequestLine {
            host,
            path,
            query: None,
            method: &Method::GET,
            tls: false,
        };
        r.matches(&req, &HeaderMap::new())
    }

    #[test]
    fn header_and_query_conditions_all_have_to_hold() {
        let r = route(serde_json::json!({
            "header_matches": [{ "name": "x-version", "value": "v[12]", "regex": true }],
            "query_matches": [
                { "name": "user id", "value": "a&b" },
                { "name": "page", "value": "[0-9]+", "regex": true },
            ],
        }))
        .unwrap();
        let matches = |version: Option<&'static str>, query: Option<&str>| {
            let mut headers = HeaderMap::new();
            if let Some(v) = version {
                headers.insert("x-version", HeaderValue::from_static(v));
            }
            let req = RequestLine {
                host: "",
                path: "/",
                query,
                method: &Method::GET,
                tls: false,
            };
            r.matches(&req, &headers)
        };
        let good = Some("page=12&user+id=a%26b&page=x");
        assert!(matches(Some("v1"), good));
        // A pattern describes the whole value.
        for version in [None, Some("v3"), Some("v10"), Some("xv1")] {
            assert!(!matches(version, good), "{version:?}");
        }
        for query in [None, Some("page=12"), Some("page=x&page=12&user+id=a%26b")] {
            assert!(!matches(Some("v1"), query), "{query:?}");
        }
    }

    #[test]
    fn requests_are_shared_between_clusters_and_errors_by_weight() {
        let r = route(serde_json::json!({
            "backends": [{ "cluster": "c", "weight": 1 }],
            "status_backends": [{ "status": 500, "weight": 1 }, { "status": 503, "weight": 2 }],
        }))
        .unwrap();
        let mut seen = [0u32; 3];
        for _ in 0..4_000 {
            match r.pick_backend().unwrap() {
                BackendChoice::Cluster(b) => {
                    assert_eq!(b.cluster, "c");
                    seen[0] += 1;
                }
                BackendChoice::Status(StatusCode::INTERNAL_SERVER_ERROR) => seen[1] += 1,
                BackendChoice::Status(status) => {
                    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                    seen[2] += 1;
                }
            }
        }
        for (n, expected) in seen.into_iter().zip([1_000, 1_000, 2_000]) {
            assert!(n.abs_diff(expected) < 250, "{seen:?}");
        }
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
