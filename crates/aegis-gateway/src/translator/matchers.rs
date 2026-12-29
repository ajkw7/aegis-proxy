use crate::model::{
    ClusterSnapshot, EndpointSlice, LabelSelector, NamespacedName, ReferenceGrant, Service,
    ServicePort,
};
use aegis_config::{ClusterConfig, EndpointConfig, LoadBalancerPolicy};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Evaluates a Kubernetes [`LabelSelector`] iteratively against a resource's labels.
pub fn matches_label_selector(selector: &LabelSelector, labels: &BTreeMap<String, String>) -> bool {
    for (key, expected) in &selector.match_labels {
        if labels.get(key) != Some(expected) {
            return false;
        }
    }
    for req in &selector.match_expressions {
        let actual = labels.get(&req.key);
        let matched = match req.operator.as_str() {
            "In" => actual.is_some_and(|v| req.values.iter().any(|cand| cand == v)),
            "NotIn" => actual.is_none_or(|v| !req.values.iter().any(|cand| cand == v)),
            "Exists" => actual.is_some(),
            "DoesNotExist" => actual.is_none(),
            _ => false,
        };
        if !matched {
            return false;
        }
    }
    true
}

/// Checks whether a cross-namespace reference is allowed by any [`ReferenceGrant`] in `to_ns`.
#[allow(clippy::too_many_arguments)]
pub fn is_reference_permitted(
    grants: &BTreeMap<NamespacedName, ReferenceGrant>,
    from_group: &str,
    from_kind: &str,
    from_ns: &str,
    to_group: &str,
    to_kind: &str,
    to_ns: &str,
    to_name: &str,
) -> bool {
    if from_ns == to_ns {
        return true;
    }
    for (key, grant) in grants {
        if key.namespace != to_ns {
            continue;
        }
        let from_ok = grant
            .spec
            .from
            .iter()
            .any(|f| f.group == from_group && f.kind == from_kind && f.namespace == from_ns);
        if !from_ok {
            continue;
        }
        let to_ok = grant.spec.to.iter().any(|t| {
            let name_ok = match t.name.as_deref() {
                None | Some("") => true,
                Some(allowed) => allowed == to_name,
            };
            t.group == to_group && t.kind == to_kind && name_ok
        });
        if to_ok {
            return true;
        }
    }
    false
}

/// Normalizes a hostname for comparison (lowercase, trimmed, no trailing dot).
pub fn normalize_hostname(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Computes the Gateway API intersection between a listener hostname and a route hostname.
///
/// Returns `None` when the two patterns cannot match any common host.
/// Returns `Some("")` only when both listener and route accept all hostnames.
pub fn intersect_hostname(listener_host: Option<&str>, route_host: Option<&str>) -> Option<String> {
    let lh = listener_host
        .map(normalize_hostname)
        .filter(|s| !s.is_empty());
    let rh = route_host.map(normalize_hostname).filter(|s| !s.is_empty());

    match (lh, rh) {
        (None, None) => Some(String::new()),
        (Some(l), None) => Some(l),
        (None, Some(r)) => Some(r),
        (Some(l), Some(r)) => intersect_non_empty(&l, &r),
    }
}

fn intersect_non_empty(a: &str, b: &str) -> Option<String> {
    if a == b {
        return Some(a.to_string());
    }
    match (a.strip_prefix("*."), b.strip_prefix("*.")) {
        (Some(a_dom), None) => exact_matches_wildcard(b, a_dom).then(|| b.to_string()),
        (None, Some(b_dom)) => exact_matches_wildcard(a, b_dom).then(|| a.to_string()),
        (Some(a_dom), Some(b_dom)) => {
            if exact_matches_wildcard(b_dom, a_dom) {
                Some(b.to_string())
            } else if exact_matches_wildcard(a_dom, b_dom) {
                Some(a.to_string())
            } else {
                None
            }
        }
        (None, None) => None,
    }
}

fn exact_matches_wildcard(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .is_some_and(|sub| !sub.is_empty())
}

/// Parses Gateway API duration strings (GEP-2257), e.g., `"500ms"`, `"5s"`, `"1m30s"`, `"1h"`.
pub fn parse_gateway_duration_ms(input: &str) -> Option<u64> {
    let s = input.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut total_ms: u64 = 0;

    while idx < bytes.len() {
        let num_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == num_start {
            return None;
        }
        let value: u64 = s[num_start..idx].parse().ok()?;

        let unit_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
            idx += 1;
        }
        let multiplier: u64 = match &s[unit_start..idx] {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            _ => return None,
        };
        let part = value.checked_mul(multiplier)?;
        total_ms = total_ms.checked_add(part)?;
    }

    Some(total_ms)
}

pub enum ServiceResolution {
    Resolved(Box<ClusterConfig>),
    NotFound(String),
    NoReadyEndpoints(String),
}

/// Resolves a Kubernetes Service and its EndpointSlices into an Aegis [`ClusterConfig`].
pub fn resolve_service_cluster(
    snapshot: &ClusterSnapshot,
    ns: &str,
    svc_name: &str,
    requested_port: Option<u16>,
) -> ServiceResolution {
    let key = NamespacedName::new(ns, svc_name);
    let Some(svc) = snapshot.services.get(&key) else {
        return ServiceResolution::NotFound(format!("service {ns}/{svc_name} not found"));
    };

    let Some((service_port, svc_port_def)) = select_service_port(svc, requested_port) else {
        return ServiceResolution::NotFound(format!(
            "service {ns}/{svc_name} has no matching port {:?}",
            requested_port
        ));
    };

    let slices: Vec<&EndpointSlice> = snapshot
        .endpoint_slices
        .iter()
        .filter(|(k, es)| {
            k.namespace == ns
                && es
                    .metadata
                    .labels
                    .get("kubernetes.io/service-name")
                    .is_some_and(|v| v == svc_name)
        })
        .map(|(_, es)| es)
        .collect();

    let (endpoints, http2_prior_knowledge) = if !slices.is_empty() {
        resolve_from_slices(&slices, service_port, svc_port_def)
    } else {
        resolve_from_cluster_ip(svc, service_port, svc_port_def)
    };

    if endpoints.is_empty() {
        return ServiceResolution::NoReadyEndpoints(format!(
            "service {ns}/{svc_name}:{service_port} has no ready endpoints"
        ));
    }

    let cluster_name = format!("gw/{ns}/{svc_name}:{service_port}");
    ServiceResolution::Resolved(Box::new(ClusterConfig {
        name: cluster_name,
        lb_policy: LoadBalancerPolicy::PeakEwma,
        ewma_decay_ms: 10_000,
        endpoints,
        http2_prior_knowledge,
        connect_timeout_ms: 3_000,
        request_timeout_ms: 15_000,
        max_response_bytes: 64 * 1024 * 1024,
        tls: None,
        health_check: None,
        circuit_breaker: None,
        concurrency_limit: None,
    }))
}

fn select_service_port(
    svc: &Service,
    requested: Option<u16>,
) -> Option<(u16, Option<&ServicePort>)> {
    if let Some(port) = requested {
        if svc.spec.ports.is_empty() {
            return Some((port, None));
        }
        let found = svc.spec.ports.iter().find(|p| p.port == port)?;
        return Some((port, Some(found)));
    }
    if svc.spec.ports.len() == 1 {
        let only = &svc.spec.ports[0];
        return Some((only.port, Some(only)));
    }
    None
}

fn resolve_from_slices(
    slices: &[&EndpointSlice],
    service_port: u16,
    svc_port_def: Option<&ServicePort>,
) -> (Vec<EndpointConfig>, bool) {
    let mut urls = BTreeSet::new();
    let mut h2c = false;
    let svc_port_name = svc_port_def.and_then(|p| p.name.as_deref());
    let svc_app_proto = svc_port_def.and_then(|p| p.app_protocol.as_deref());

    for slice in slices {
        let matched_port = slice.ports.iter().find(|ep| match svc_port_name {
            Some(name) if !name.is_empty() => ep.name.as_deref() == Some(name),
            _ => ep.port == Some(service_port) || slice.ports.len() == 1,
        });

        let target_port = matched_port
            .and_then(|ep| ep.port)
            .or_else(|| target_port_number(svc_port_def))
            .unwrap_or(service_port);

        let app_proto = matched_port
            .and_then(|ep| ep.app_protocol.as_deref())
            .or(svc_app_proto);
        let (scheme, is_h2c) = protocol_from_app_protocol(app_proto);
        if is_h2c {
            h2c = true;
        }

        for endpoint in &slice.endpoints {
            if !is_endpoint_ready(endpoint) {
                continue;
            }
            for addr in &endpoint.addresses {
                let trimmed = addr.trim();
                if trimmed.is_empty() {
                    continue;
                }
                urls.insert(format!(
                    "{scheme}://{}:{target_port}",
                    format_host_addr(trimmed)
                ));
            }
        }
    }

    let endpoints = urls
        .into_iter()
        .map(|url| EndpointConfig { url, weight: 1 })
        .collect();
    (endpoints, h2c)
}

fn resolve_from_cluster_ip(
    svc: &Service,
    service_port: u16,
    svc_port_def: Option<&ServicePort>,
) -> (Vec<EndpointConfig>, bool) {
    let Some(ip) = svc.spec.cluster_ip.as_deref() else {
        return (Vec::new(), false);
    };
    let trimmed = ip.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("None") {
        return (Vec::new(), false);
    }
    let (scheme, h2c) =
        protocol_from_app_protocol(svc_port_def.and_then(|p| p.app_protocol.as_deref()));
    let url = format!("{scheme}://{}:{service_port}", format_host_addr(trimmed));
    (vec![EndpointConfig { url, weight: 1 }], h2c)
}

fn target_port_number(svc_port_def: Option<&ServicePort>) -> Option<u16> {
    let val = svc_port_def?.target_port.as_ref()?;
    val.as_u64().and_then(|n| u16::try_from(n).ok())
}

fn is_endpoint_ready(ep: &crate::model::Endpoint) -> bool {
    let Some(cond) = &ep.conditions else {
        return true;
    };
    let ready = cond.ready.unwrap_or(true);
    let terminating = cond.terminating.unwrap_or(false);
    ready && !terminating
}

fn protocol_from_app_protocol(app_protocol: Option<&str>) -> (&'static str, bool) {
    let Some(proto) = app_protocol else {
        return ("http", false);
    };
    if proto.eq_ignore_ascii_case("https") {
        ("https", false)
    } else if proto.eq_ignore_ascii_case("kubernetes.io/h2c") {
        ("http", true)
    } else {
        ("http", false)
    }
}

pub fn format_host_addr(addr: &str) -> String {
    if addr.starts_with('[') && addr.ends_with(']') {
        return addr.to_string();
    }
    if addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) || addr.contains(':') {
        format!("[{addr}]")
    } else {
        addr.to_string()
    }
}
