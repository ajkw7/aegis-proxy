use crate::schema::{ProxyConfig, RateLimitBackendConfig};
use std::collections::HashMap;
use url::Url;

/// Written in place of secrets by [`ProxyConfig::redacted`]. Validation refuses it
/// so that a redacted dump cannot be loaded back as if it were a real config.
pub const REDACTED: &str = "[redacted]";

impl ProxyConfig {
    /// Copy of the config that is safe to show: tokens, URL credentials and
    /// configured header values are replaced with [`REDACTED`].
    pub fn redacted(&self) -> Self {
        let mut cfg = self.clone();
        redact_option(&mut cfg.listeners.admin_token);
        if let Some(rl) = &mut cfg.rate_limit {
            match &mut rl.backend {
                RateLimitBackendConfig::Local {} => {}
                RateLimitBackendConfig::PeerSync {
                    peers, auth_token, ..
                } => {
                    redact_option(auth_token);
                    peers.iter_mut().for_each(redact_url);
                }
                RateLimitBackendConfig::Redis { url, .. } => redact_url(url),
            }
        }
        if let Some(gw) = &mut cfg.gateway {
            redact_option(&mut gw.bearer_token);
            if let Some(url) = &mut gw.api_server_url {
                redact_url(url);
            }
        }
        for cluster in &mut cfg.clusters {
            for ep in &mut cluster.endpoints {
                redact_url(&mut ep.url);
            }
        }
        for route in &mut cfg.routes {
            redact_values(&mut route.headers);
            redact_values(&mut route.request_headers_add);
            redact_values(&mut route.response_headers_add);
            for m in route
                .header_matches
                .iter_mut()
                .chain(&mut route.query_matches)
            {
                m.value = REDACTED.to_string();
            }
            for h in route
                .request_headers_append
                .iter_mut()
                .chain(&mut route.response_headers_append)
            {
                h.value = REDACTED.to_string();
            }
            if let Some(shadow) = &mut route.shadow {
                redact_values(&mut shadow.headers_add);
            }
        }
        for filter in &mut cfg.wasm_filters {
            redact_values(&mut filter.config);
        }
        cfg
    }
}

fn redact_option(secret: &mut Option<String>) {
    if let Some(s) = secret {
        *s = REDACTED.to_string();
    }
}

fn redact_values(headers: &mut HashMap<String, String>) {
    for v in headers.values_mut() {
        *v = REDACTED.to_string();
    }
}

/// Copy of a URL without its credentials, for responses and logs.
pub fn redacted_url(raw: &str) -> String {
    let mut url = raw.to_string();
    redact_url(&mut url);
    url
}

/// Drops credentials from a URL, leaving credential-free URLs untouched.
fn redact_url(raw: &mut String) {
    let Ok(mut url) = Url::parse(raw) else {
        *raw = REDACTED.to_string();
        return;
    };
    if url.username().is_empty() && url.password().is_none() && url.query().is_none() {
        return;
    }
    url.set_query(None);
    if url.set_username("").is_err() || url.set_password(Some(REDACTED)).is_err() {
        *raw = REDACTED.to_string();
        return;
    }
    *raw = url.to_string();
}
