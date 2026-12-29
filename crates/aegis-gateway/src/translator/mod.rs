pub mod matchers;
pub mod precedence;
pub mod status;

use crate::model::{
    ClusterSnapshot, GATEWAY_API_GROUP, Gateway, GatewayClassStatus, GatewayStatus, HttpBackendRef,
    HttpHeaderFilter, HttpRoute, HttpRouteFilter, HttpRouteMatch, HttpRouteRule, HttpRouteStatus,
    Listener, ListenerStatus, NamespacedName, ParentReference, RouteParentStatus,
};
use crate::overlay::{GatewayCertificate, GatewayOverlay, load_certified_key};
use aegis_config::{
    ClusterConfig, ConfigError, HeaderEntry, ListenersConfig, PathMatchConfig, ProxyConfig,
    RedirectConfig, RetryConfig, RouteConfig, ShadowConfig, StatusBackend, ValueMatchConfig,
    WeightedBackend, is_header_name, is_header_value, is_managed_request_header,
    is_managed_response_header,
};
use matchers::{
    ServiceResolution, intersect_hostname, is_reference_permitted, matches_label_selector,
    normalize_hostname, parse_gateway_duration_ms, resolve_service_cluster,
};
use precedence::{RankedRoute, build_precedence_key, group_hostnames_by_tier};
use rustls::sign::CertifiedKey;
use status::{build_status_addresses, http_route_group_kind, make_condition};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

pub use status::{GatewayClassStatusPatch, GatewayStatusPatch, HttpRouteStatusPatch, StatusPlan};

#[derive(Debug, Clone)]
pub struct TranslationOutput {
    /// The base config with the overlay applied to it.
    pub proxy_config: ProxyConfig,
    pub overlay: GatewayOverlay,
    pub status_plan: StatusPlan,
    pub diagnostics: Vec<String>,
}

struct EvaluatedListener {
    listener: Listener,
    accepted: bool,
    accepted_reason: &'static str,
    accepted_msg: String,
    resolved_refs: bool,
    resolved_reason: &'static str,
    resolved_msg: String,
    attached_routes: i32,
    keys: Vec<Arc<CertifiedKey>>,
}

impl EvaluatedListener {
    fn programmed(&self) -> bool {
        self.accepted && self.resolved_refs
    }

    fn is_tls(&self) -> bool {
        self.listener.protocol == "HTTPS"
    }

    fn refuse(&mut self, reason: &'static str, msg: String) {
        self.accepted = false;
        self.accepted_reason = reason;
        self.accepted_msg = msg;
    }
}

struct EvaluatedGateway {
    key: NamespacedName,
    generation: Option<i64>,
    listeners: Vec<EvaluatedListener>,
}

/// Pure, deterministic, iterative Gateway API v1 -> Aegis [`ProxyConfig`] translator.
///
/// What cannot be translated is never served without the condition or filter in question:
/// such a match is left out, and the requests of such a rule are answered with an error.
pub fn translate(
    snapshot: &ClusterSnapshot,
    base_config: &ProxyConfig,
    controller_name: &str,
    status_address: Option<&str>,
) -> TranslationOutput {
    let mut diagnostics = Vec::new();
    let mut status_plan = StatusPlan::default();

    let claimed_classes = claim_gateway_classes(snapshot, controller_name, &mut status_plan);
    let mut gateways = evaluate_gateways(
        snapshot,
        &claimed_classes,
        &base_config.listeners,
        &mut diagnostics,
    );

    let mut clusters: BTreeMap<String, ClusterConfig> = BTreeMap::new();
    let mut ranked_routes: Vec<RankedRoute> = Vec::new();
    let mut probe = ProxyConfig {
        clusters: Vec::new(),
        routes: Vec::new(),
        ..base_config.clone()
    };

    for (route_key, route) in &snapshot.http_routes {
        translate_http_route(
            snapshot,
            route_key,
            route,
            controller_name,
            &mut gateways,
            &mut probe,
            &mut clusters,
            &mut ranked_routes,
            &mut status_plan,
            &mut diagnostics,
        );
    }

    finalize_gateway_statuses(&gateways, status_address, &mut status_plan);
    ranked_routes.sort_by(|a, b| a.key.cmp(&b.key));

    let overlay = GatewayOverlay {
        clusters: clusters.into_values().collect(),
        routes: ranked_routes.into_iter().map(|r| r.route).collect(),
        certificates: collect_certificates(&gateways),
    };

    TranslationOutput {
        proxy_config: overlay.merged_into(base_config),
        overlay,
        status_plan,
        diagnostics,
    }
}

fn claim_gateway_classes(
    snapshot: &ClusterSnapshot,
    controller_name: &str,
    status_plan: &mut StatusPlan,
) -> BTreeSet<String> {
    let mut claimed = BTreeSet::new();
    for (name, gc) in &snapshot.gateway_classes {
        if gc.spec.controller_name == controller_name {
            claimed.insert(name.clone());
            status_plan.gateway_classes.push(GatewayClassStatusPatch {
                name: name.clone(),
                status: GatewayClassStatus {
                    conditions: vec![make_condition(
                        "Accepted",
                        true,
                        gc.metadata.generation,
                        "Accepted",
                        "GatewayClass accepted by controller",
                    )],
                },
            });
        }
    }
    claimed
}

/// The certificates of the listeners that are served, in the order of the listeners.
fn collect_certificates(
    gateways: &BTreeMap<NamespacedName, EvaluatedGateway>,
) -> Vec<GatewayCertificate> {
    let listeners = gateways.values().flat_map(|gw| &gw.listeners);
    listeners
        .filter(|l| l.is_tls() && l.programmed())
        .flat_map(|l| {
            let hostname = listener_hostname(&l.listener);
            l.keys.iter().map(move |key| GatewayCertificate {
                hostname: hostname.clone(),
                key: Arc::clone(key),
            })
        })
        .collect()
}

fn listener_hostname(listener: &Listener) -> Option<String> {
    let hostname = listener.hostname.as_deref().map(normalize_hostname);
    hostname.filter(|h| !h.is_empty())
}

fn evaluate_gateways(
    snapshot: &ClusterSnapshot,
    claimed_classes: &BTreeSet<String>,
    proxy_listeners: &ListenersConfig,
    diagnostics: &mut Vec<String>,
) -> BTreeMap<NamespacedName, EvaluatedGateway> {
    let mut gateways = BTreeMap::new();
    let mut ports: BTreeMap<_, BTreeSet<u16>> = BTreeMap::new();
    for (gw_key, gw) in &snapshot.gateways {
        if !claimed_classes.contains(&gw.spec.gateway_class_name) {
            continue;
        }
        let listeners = gw
            .spec
            .listeners
            .iter()
            .map(|l| evaluate_listener(snapshot, gw_key, gw, l, proxy_listeners, diagnostics))
            .collect();
        for l in &gw.spec.listeners {
            let place = (l.protocol.clone(), listener_hostname(l));
            ports.entry(place).or_default().insert(l.port);
        }
        gateways.insert(
            gw_key.clone(),
            EvaluatedGateway {
                key: gw_key.clone(),
                generation: gw.metadata.generation,
                listeners,
            },
        );
    }
    for ((protocol, hostname), ports) in ports {
        if ports.len() > 1 {
            diagnostics.push(format!(
                "{protocol} listeners for host '{}' on ports {ports:?} are served as one: the \
                 proxy has a single {protocol} address",
                hostname.as_deref().unwrap_or("*")
            ));
        }
    }
    gateways
}

fn evaluate_listener(
    snapshot: &ClusterSnapshot,
    gw_key: &NamespacedName,
    gw: &Gateway,
    listener: &Listener,
    proxy_listeners: &ListenersConfig,
    diagnostics: &mut Vec<String>,
) -> EvaluatedListener {
    let mut eval = EvaluatedListener {
        listener: listener.clone(),
        accepted: true,
        accepted_reason: "Accepted",
        accepted_msg: "listener accepted".to_string(),
        resolved_refs: true,
        resolved_reason: "ResolvedRefs",
        resolved_msg: "references resolved".to_string(),
        attached_routes: 0,
        keys: Vec::new(),
    };

    let (available, address) = match listener.protocol.as_str() {
        "HTTP" => (proxy_listeners.http_addr.is_some(), "http_addr"),
        "HTTPS" => (
            proxy_listeners.https_addr.is_some() || proxy_listeners.http3_addr.is_some(),
            "https_addr or http3_addr",
        ),
        other => {
            eval.refuse(
                "UnsupportedProtocol",
                format!("unsupported listener protocol '{other}'"),
            );
            (true, "")
        }
    };
    if !available {
        eval.refuse(
            "PortUnavailable",
            format!("the proxy has no {address} configured"),
        );
    }
    let frontend = gw.spec.tls.as_ref().and_then(|tls| tls.frontend.as_ref());
    if listener.protocol == "HTTPS" && frontend.is_some() {
        eval.refuse(
            "UnsupportedValue",
            "validation of client certificates (tls.frontend) is not supported".to_string(),
        );
    }
    if !eval.accepted {
        diagnostics.push(format!(
            "gateway {gw_key} listener '{}': {}",
            listener.name, eval.accepted_msg
        ));
        return eval;
    }

    if !listener_allows_http_route_kind(listener) {
        eval.resolved_refs = false;
        eval.resolved_reason = "InvalidRouteKinds";
        eval.resolved_msg = "listener allowedRoutes.kinds does not allow HTTPRoute".to_string();
    }

    if listener.protocol == "HTTPS" {
        validate_https_listener_tls(snapshot, gw_key, listener, &mut eval, diagnostics);
    }

    eval
}

fn validate_https_listener_tls(
    snapshot: &ClusterSnapshot,
    gw_key: &NamespacedName,
    listener: &Listener,
    eval: &mut EvaluatedListener,
    diagnostics: &mut Vec<String>,
) {
    let Some(tls) = &listener.tls else {
        eval.resolved_refs = false;
        eval.resolved_reason = "InvalidCertificateRef";
        eval.resolved_msg = "HTTPS listener requires tls.certificateRefs".to_string();
        return;
    };
    if let Some(mode) = tls.mode.as_deref()
        && mode != "Terminate"
    {
        eval.refuse("UnsupportedValue", format!("unsupported TLS mode '{mode}'"));
        return;
    }
    if tls.frontend_validation.is_some() {
        eval.refuse(
            "UnsupportedValue",
            "validation of client certificates (tls.frontendValidation) is not supported"
                .to_string(),
        );
        return;
    }
    if tls.certificate_refs.is_empty() {
        eval.resolved_refs = false;
        eval.resolved_reason = "InvalidCertificateRef";
        eval.resolved_msg = "HTTPS listener has empty certificateRefs".to_string();
        return;
    }

    for cert_ref in &tls.certificate_refs {
        let group = cert_ref.group.as_deref().unwrap_or("");
        let kind = cert_ref.kind.as_deref().unwrap_or("Secret");
        if !group.is_empty() || kind != "Secret" {
            eval.resolved_refs = false;
            eval.resolved_reason = "InvalidCertificateRef";
            eval.resolved_msg = format!("unsupported certificateRef kind '{group}/{kind}'");
            return;
        }
        let target_ns = cert_ref
            .namespace
            .as_deref()
            .unwrap_or(gw_key.namespace.as_str());
        if !is_reference_permitted(
            &snapshot.reference_grants,
            GATEWAY_API_GROUP,
            "Gateway",
            &gw_key.namespace,
            "",
            "Secret",
            target_ns,
            &cert_ref.name,
        ) {
            eval.resolved_refs = false;
            eval.resolved_reason = "RefNotPermitted";
            eval.resolved_msg = format!(
                "cross-namespace Secret {target_ns}/{} is not permitted by ReferenceGrant",
                cert_ref.name
            );
            diagnostics.push(format!(
                "gateway {gw_key} listener '{}': {}",
                listener.name, eval.resolved_msg
            ));
            return;
        }

        let sec_key = NamespacedName::new(target_ns, &cert_ref.name);
        match snapshot.secrets.get(&sec_key) {
            None => {
                eval.resolved_refs = false;
                eval.resolved_reason = "InvalidCertificateRef";
                eval.resolved_msg = format!("Secret {sec_key} not found");
                diagnostics.push(format!(
                    "gateway {gw_key} listener '{}': {}",
                    listener.name, eval.resolved_msg
                ));
                return;
            }
            Some(secret) => match load_certified_key(secret) {
                Ok(key) => eval.keys.push(key),
                Err(err) => {
                    eval.resolved_refs = false;
                    eval.resolved_reason = "InvalidCertificateRef";
                    eval.resolved_msg = format!("Secret {sec_key} invalid TLS data: {err}");
                    diagnostics.push(format!(
                        "gateway {gw_key} listener '{}': {}",
                        listener.name, eval.resolved_msg
                    ));
                    return;
                }
            },
        }
    }
}

fn finalize_gateway_statuses(
    gateways: &BTreeMap<NamespacedName, EvaluatedGateway>,
    status_address: Option<&str>,
    status_plan: &mut StatusPlan,
) {
    let addresses = build_status_addresses(status_address);
    for gw in gateways.values() {
        let mut listener_statuses = Vec::with_capacity(gw.listeners.len());
        let mut any_accepted = false;
        let mut any_programmed = false;

        for l in &gw.listeners {
            let programmed = l.programmed();
            any_accepted |= l.accepted;
            any_programmed |= programmed;

            listener_statuses.push(ListenerStatus {
                name: l.listener.name.clone(),
                supported_kinds: if l.accepted {
                    vec![http_route_group_kind()]
                } else {
                    Vec::new()
                },
                attached_routes: l.attached_routes,
                conditions: vec![
                    make_condition(
                        "Accepted",
                        l.accepted,
                        gw.generation,
                        l.accepted_reason,
                        l.accepted_msg.clone(),
                    ),
                    make_condition(
                        "ResolvedRefs",
                        l.resolved_refs,
                        gw.generation,
                        l.resolved_reason,
                        l.resolved_msg.clone(),
                    ),
                    make_condition(
                        "Programmed",
                        programmed,
                        gw.generation,
                        if programmed { "Programmed" } else { "Invalid" },
                        if programmed {
                            "listener programmed"
                        } else {
                            "listener not programmed"
                        },
                    ),
                ],
            });
        }

        status_plan.gateways.push(GatewayStatusPatch {
            namespace: gw.key.namespace.clone(),
            name: gw.key.name.clone(),
            status: GatewayStatus {
                addresses: addresses.clone(),
                conditions: vec![
                    make_condition(
                        "Accepted",
                        any_accepted,
                        gw.generation,
                        if any_accepted {
                            "Accepted"
                        } else {
                            "ListenersNotValid"
                        },
                        if any_accepted {
                            "Gateway accepted"
                        } else {
                            "no valid listeners on Gateway"
                        },
                    ),
                    make_condition(
                        "Programmed",
                        any_programmed,
                        gw.generation,
                        if any_programmed {
                            "Programmed"
                        } else {
                            "Invalid"
                        },
                        if any_programmed {
                            "Gateway programmed"
                        } else {
                            "no listeners programmed"
                        },
                    ),
                ],
                listeners: listener_statuses,
            },
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn translate_http_route(
    snapshot: &ClusterSnapshot,
    route_key: &NamespacedName,
    route: &HttpRoute,
    controller_name: &str,
    gateways: &mut BTreeMap<NamespacedName, EvaluatedGateway>,
    probe: &mut ProxyConfig,
    clusters: &mut BTreeMap<String, ClusterConfig>,
    ranked_routes: &mut Vec<RankedRoute>,
    status_plan: &mut StatusPlan,
    diagnostics: &mut Vec<String>,
) {
    let mut parent_results: Vec<(ParentReference, bool, &'static str, String)> = Vec::new();
    let mut effective_hosts: BTreeMap<bool, BTreeSet<String>> = BTreeMap::new();
    let mut any_parent_accepted = false;

    for parent_ref in &route.spec.parent_refs {
        if !is_gateway_parent_ref(parent_ref) {
            continue;
        }
        let gw_ns = parent_ref
            .namespace
            .as_deref()
            .unwrap_or(route_key.namespace.as_str());
        let gw_key = NamespacedName::new(gw_ns, &parent_ref.name);
        let Some(gw) = gateways.get_mut(&gw_key) else {
            continue;
        };

        let outcome = attach_route_to_gateway(snapshot, route_key, route, parent_ref, gw);
        if outcome.accepted {
            any_parent_accepted = true;
            for (tls, host) in outcome.hostnames {
                effective_hosts.entry(tls).or_default().insert(host);
            }
        }
        parent_results.push((
            parent_ref.clone(),
            outcome.accepted,
            outcome.reason,
            outcome.message,
        ));
    }

    if parent_results.is_empty() {
        return;
    }

    let mut ref_status = RefResolutionState::ok();
    let mut support = SupportState::default();
    if any_parent_accepted {
        emit_route_rules(
            snapshot,
            route_key,
            route,
            &effective_hosts,
            probe,
            clusters,
            ranked_routes,
            &mut ref_status,
            &mut support,
            diagnostics,
        );
    }
    let unsupported = (!support.problems.is_empty()).then(|| support.problems.join("; "));
    if let Some(problems) = &unsupported
        && !support.any_served
    {
        for (_, accepted, reason, message) in &mut parent_results {
            if *accepted {
                *accepted = false;
                *reason = "UnsupportedValue";
                message.clone_from(problems);
            }
        }
    }

    let parents = parent_results
        .into_iter()
        .map(|(parent_ref, accepted, reason, message)| {
            let mut conditions = vec![
                make_condition(
                    "Accepted",
                    accepted,
                    route.metadata.generation,
                    reason,
                    message,
                ),
                make_condition(
                    "ResolvedRefs",
                    ref_status.ok,
                    route.metadata.generation,
                    ref_status.reason,
                    ref_status.message.clone(),
                ),
            ];
            if accepted && let Some(problems) = &unsupported {
                conditions.push(make_condition(
                    "PartiallyInvalid",
                    true,
                    route.metadata.generation,
                    "UnsupportedValue",
                    problems.clone(),
                ));
            }
            RouteParentStatus {
                parent_ref,
                controller_name: controller_name.to_string(),
                conditions,
            }
        })
        .collect();

    status_plan.http_routes.push(HttpRouteStatusPatch {
        namespace: route_key.namespace.clone(),
        name: route_key.name.clone(),
        status: HttpRouteStatus { parents },
    });
}

struct AttachmentOutcome {
    accepted: bool,
    reason: &'static str,
    message: String,
    /// Hosts to serve the route on, with whether that is over TLS.
    hostnames: Vec<(bool, String)>,
}

fn attach_route_to_gateway(
    snapshot: &ClusterSnapshot,
    route_key: &NamespacedName,
    route: &HttpRoute,
    parent_ref: &ParentReference,
    gw: &mut EvaluatedGateway,
) -> AttachmentOutcome {
    let mut matched_any_listener = false;
    let mut allowed_any_listener = false;
    let mut hostnames = Vec::new();
    let mut attached_any = false;

    for eval_listener in &mut gw.listeners {
        if !eval_listener.accepted {
            continue;
        }
        if let Some(sec) = &parent_ref.section_name
            && eval_listener.listener.name != *sec
        {
            continue;
        }
        if let Some(port) = parent_ref.port
            && eval_listener.listener.port != port
        {
            continue;
        }
        matched_any_listener = true;

        if !listener_allows_route_namespace(snapshot, &gw.key, &eval_listener.listener, route_key)
            || !listener_allows_http_route_kind(&eval_listener.listener)
        {
            continue;
        }
        allowed_any_listener = true;

        let intersected = intersect_route_hostnames(
            eval_listener.listener.hostname.as_deref(),
            &route.spec.hostnames,
        );
        if intersected.is_empty() {
            continue;
        }
        eval_listener.attached_routes += 1;
        attached_any = true;
        if eval_listener.programmed() {
            let tls = eval_listener.is_tls();
            hostnames.extend(intersected.into_iter().map(|host| (tls, host)));
        }
    }

    if attached_any {
        AttachmentOutcome {
            accepted: true,
            reason: "Accepted",
            message: "HTTPRoute accepted".to_string(),
            hostnames,
        }
    } else if !matched_any_listener {
        AttachmentOutcome {
            accepted: false,
            reason: "NoMatchingParent",
            message: "no matching listener found on parent Gateway".to_string(),
            hostnames,
        }
    } else if !allowed_any_listener {
        AttachmentOutcome {
            accepted: false,
            reason: "NotAllowedByListeners",
            message: "route namespace or kind is not allowed by Gateway listener".to_string(),
            hostnames,
        }
    } else {
        AttachmentOutcome {
            accepted: false,
            reason: "NoMatchingListenerHostname",
            message: "no hostname intersection with parent Gateway listeners".to_string(),
            hostnames,
        }
    }
}

fn intersect_route_hostnames(listener_host: Option<&str>, route_hosts: &[String]) -> Vec<String> {
    if route_hosts.is_empty() {
        return intersect_hostname(listener_host, None)
            .into_iter()
            .collect();
    }
    let mut out = Vec::new();
    for rh in route_hosts {
        if let Some(h) = intersect_hostname(listener_host, Some(rh.as_str())) {
            out.push(h);
        }
    }
    out
}

fn listener_allows_route_namespace(
    snapshot: &ClusterSnapshot,
    gw_key: &NamespacedName,
    listener: &Listener,
    route_key: &NamespacedName,
) -> bool {
    let from = listener
        .allowed_routes
        .as_ref()
        .and_then(|ar| ar.namespaces.as_ref())
        .and_then(|ns| ns.from.as_deref())
        .unwrap_or("Same");

    match from {
        "All" => true,
        "Same" => route_key.namespace == gw_key.namespace,
        "Selector" => {
            let Some(selector) = listener
                .allowed_routes
                .as_ref()
                .and_then(|ar| ar.namespaces.as_ref())
                .and_then(|ns| ns.selector.as_ref())
            else {
                return false;
            };
            snapshot
                .namespaces
                .get(&route_key.namespace)
                .is_some_and(|ns| matches_label_selector(selector, &ns.metadata.labels))
        }
        _ => false,
    }
}

fn listener_allows_http_route_kind(listener: &Listener) -> bool {
    let Some(allowed) = &listener.allowed_routes else {
        return true;
    };
    if allowed.kinds.is_empty() {
        return true;
    }
    allowed.kinds.iter().any(|k| {
        let group_ok = matches!(
            k.group.as_deref(),
            None | Some("") | Some(GATEWAY_API_GROUP)
        );
        group_ok && k.kind == "HTTPRoute"
    })
}

fn is_gateway_parent_ref(parent_ref: &ParentReference) -> bool {
    let group = parent_ref.group.as_deref().unwrap_or(GATEWAY_API_GROUP);
    let kind = parent_ref.kind.as_deref().unwrap_or("Gateway");
    (group.is_empty() || group == GATEWAY_API_GROUP) && kind == "Gateway"
}

struct RefResolutionState {
    ok: bool,
    reason: &'static str,
    message: String,
}

impl RefResolutionState {
    fn ok() -> Self {
        Self {
            ok: true,
            reason: "ResolvedRefs",
            message: "all references resolved".to_string(),
        }
    }

    fn record_failure(&mut self, reason: &'static str, message: String) {
        if self.ok {
            self.ok = false;
            self.reason = reason;
            self.message = message;
        }
    }
}

/// Which rules and matches of a route could be translated.
#[derive(Default)]
struct SupportState {
    any_served: bool,
    problems: Vec<String>,
}

impl SupportState {
    fn record(&mut self, problem: String, route_key: &NamespacedName, diags: &mut Vec<String>) {
        diags.push(format!("httproute {route_key}: {problem}"));
        self.problems.push(problem);
    }
}

/// Translates what the route asks for on `listeners`: the hosts of the plain listeners and
/// of the TLS ones that it is served on.
#[allow(clippy::too_many_arguments)]
fn emit_route_rules(
    snapshot: &ClusterSnapshot,
    route_key: &NamespacedName,
    route: &HttpRoute,
    hosts: &BTreeMap<bool, BTreeSet<String>>,
    probe: &mut ProxyConfig,
    clusters: &mut BTreeMap<String, ClusterConfig>,
    ranked_routes: &mut Vec<RankedRoute>,
    ref_status: &mut RefResolutionState,
    support: &mut SupportState,
    diagnostics: &mut Vec<String>,
) {
    let mut scopes = Vec::new();
    for (&tls, hosts) in hosts {
        for (tier_idx, (key, tier_hosts)) in group_hostnames_by_tier(hosts).into_iter().enumerate()
        {
            scopes.push((tls, tier_idx, key, tier_hosts));
        }
    }
    let both = hosts.len() > 1;
    let tiered = scopes.iter().any(|(_, tier_idx, ..)| *tier_idx > 0);
    let route_ns_name = route_key.to_string();

    for (rule_idx, rule) in route.spec.rules.iter().enumerate() {
        // Only added to the others once something is known to use them.
        let mut rule_clusters = BTreeMap::new();
        let action = translate_rule(
            snapshot,
            route_key,
            rule,
            &mut rule_clusters,
            ref_status,
            support,
            diagnostics,
        );
        let default_matches = [HttpRouteMatch::default()];
        let matches: &[HttpRouteMatch] = if rule.matches.is_empty() {
            &default_matches
        } else {
            &rule.matches
        };

        for (match_idx, m) in matches.iter().enumerate() {
            let place = format!("rule {rule_idx} match {match_idx}");
            // Has to answer the requests that the match selects, whatever becomes of the rest.
            let refusal = match translate_match(m).and_then(|refusal| {
                check_route(probe, &refusal, &rule_clusters)?;
                Ok(refusal)
            }) {
                Ok(refusal) => refusal,
                Err(err) => {
                    let problem = format!("dropped {place}: {err}");
                    support.record(problem, route_key, diagnostics);
                    continue;
                }
            };

            let served = action.as_ref().ok().map(|action| {
                let mut config = RouteConfig {
                    status_backends: Vec::new(),
                    ..refusal.clone()
                };
                action.apply_to(&mut config);
                translate_filters(rule, &mut config)?;
                check_route(probe, &config, &rule_clusters)?;
                Ok::<_, String>(config)
            });
            let config = match served {
                Some(Ok(config)) => {
                    support.any_served = true;
                    for name in used_clusters(&config).filter(|_| !scopes.is_empty()) {
                        if let Some(cluster) = rule_clusters.get(name) {
                            clusters
                                .entry(name.to_string())
                                .or_insert_with(|| cluster.clone());
                        }
                    }
                    config
                }
                Some(Err(err)) => {
                    let problem = format!("{place} is answered with 500: {err}");
                    support.record(problem, route_key, diagnostics);
                    refusal
                }
                None => refusal,
            };

            let header_count = config.headers.len() + config.header_matches.len();
            for (tls, tier_idx, tier_key, tier_hosts) in &scopes {
                let mut name = format!("gw/{route_ns_name}/r{rule_idx}/m{match_idx}");
                if tiered {
                    name.push_str(&format!("/h{tier_idx}"));
                }
                if both && *tls {
                    name.push_str("/tls");
                }
                ranked_routes.push(RankedRoute {
                    key: build_precedence_key(
                        tier_key.clone(),
                        &config.path_match,
                        !config.methods.is_empty(),
                        (header_count, config.query_matches.len()),
                        route.metadata.creation_timestamp.as_deref(),
                        &route_ns_name,
                        (rule_idx, match_idx, *tier_idx),
                    ),
                    route: RouteConfig {
                        name,
                        client_tls: Some(*tls),
                        hosts: tier_hosts.clone(),
                        ..config.clone()
                    },
                });
            }
        }
    }
}

fn used_clusters(route: &RouteConfig) -> impl Iterator<Item = &str> {
    let backends = route.backends.iter().map(|b| b.cluster.as_str());
    backends.chain(route.shadow.iter().map(|s| s.cluster.as_str()))
}

/// Whether the proxy would accept a config with this route. A single one that it does not
/// like would otherwise keep all the others from being applied.
fn check_route(
    probe: &mut ProxyConfig,
    route: &RouteConfig,
    clusters: &BTreeMap<String, ClusterConfig>,
) -> Result<(), String> {
    let used: BTreeSet<&str> = used_clusters(route).collect();
    probe.clusters = used
        .into_iter()
        .filter_map(|name| clusters.get(name).cloned())
        .collect();
    probe.routes = vec![RouteConfig {
        name: "rule".to_string(),
        ..route.clone()
    }];
    probe.validate().map_err(|err| match err {
        ConfigError::Validation(problems) => problems.join("; "),
        err => err.to_string(),
    })
}

/// What a rule does with its requests, apart from filters that depend on the match.
struct RuleAction {
    backends: Vec<WeightedBackend>,
    status_backends: Vec<StatusBackend>,
    shadow: Option<ShadowConfig>,
    timeout_ms: Option<u64>,
    total_timeout_ms: Option<u64>,
    retries: Option<RetryConfig>,
}

impl RuleAction {
    fn apply_to(&self, route: &mut RouteConfig) {
        route.backends.clone_from(&self.backends);
        route.status_backends.clone_from(&self.status_backends);
        route.shadow.clone_from(&self.shadow);
        route.timeout_ms = self.timeout_ms;
        route.total_timeout_ms = self.total_timeout_ms;
        route.retries.clone_from(&self.retries);
    }
}

fn translate_rule(
    snapshot: &ClusterSnapshot,
    route_key: &NamespacedName,
    rule: &HttpRouteRule,
    clusters: &mut BTreeMap<String, ClusterConfig>,
    ref_status: &mut RefResolutionState,
    support: &mut SupportState,
    diagnostics: &mut Vec<String>,
) -> Result<RuleAction, ()> {
    let shadow = resolve_rule_mirror(snapshot, route_key, rule, clusters, ref_status, diagnostics);
    let (mut backends, mut status_backends) = resolve_rule_backends(
        snapshot,
        route_key,
        rule,
        clusters,
        ref_status,
        support,
        diagnostics,
    );
    if let Err(err) = check_filters(&rule.filters) {
        let problem = format!("a rule is answered with 500: {err}");
        support.record(problem, route_key, diagnostics);
        return Err(());
    }
    if rule.filters.iter().any(is_redirect) {
        backends.clear();
        status_backends.clear();
    } else if backends.is_empty() && rule.backend_refs.iter().any(|b| !b.filters.is_empty()) {
        return Err(());
    }
    let retries = translate_retry(rule);
    let (timeout_ms, request_ms) = translate_timeouts(rule, diagnostics, route_key);
    Ok(RuleAction {
        backends,
        status_backends,
        shadow,
        timeout_ms,
        // A single attempt is bound by the other limit already.
        total_timeout_ms: request_ms.filter(|_| retries.is_some()),
        retries,
    })
}

const INTERNAL_ERROR: u16 = 500;
const UNAVAILABLE: u16 = 503;

/// The clusters that a rule sends requests to, and the shares of them that have to fail
/// because their backend cannot be used.
fn resolve_rule_backends(
    snapshot: &ClusterSnapshot,
    route_key: &NamespacedName,
    rule: &HttpRouteRule,
    clusters: &mut BTreeMap<String, ClusterConfig>,
    ref_status: &mut RefResolutionState,
    support: &mut SupportState,
    diagnostics: &mut Vec<String>,
) -> (Vec<WeightedBackend>, Vec<StatusBackend>) {
    let mut backends = Vec::new();
    let mut failing: BTreeMap<u16, u32> = BTreeMap::new();
    for bref in &rule.backend_refs {
        let weight = u32::try_from(bref.weight.unwrap_or(1)).unwrap_or(0);
        let status = match resolve_backend(snapshot, route_key, bref) {
            BackendResolution::Cluster(_) if !bref.filters.is_empty() => {
                support.record(
                    format!(
                        "requests for backend '{}' are answered with 500: \
                         filters of a backendRef are not supported",
                        bref.name
                    ),
                    route_key,
                    diagnostics,
                );
                INTERNAL_ERROR
            }
            BackendResolution::Cluster(cluster) => {
                if weight > 0 {
                    let name = cluster.name.clone();
                    clusters.entry(name.clone()).or_insert(*cluster);
                    backends.push(WeightedBackend {
                        cluster: name,
                        weight,
                    });
                }
                continue;
            }
            BackendResolution::Invalid(reason, msg) => {
                diagnostics.push(format!("httproute {route_key}: {msg}"));
                ref_status.record_failure(reason, msg);
                INTERNAL_ERROR
            }
            BackendResolution::NotReady(msg) => {
                diagnostics.push(format!("httproute {route_key}: {msg}"));
                UNAVAILABLE
            }
        };
        if weight > 0 {
            let share = failing.entry(status).or_default();
            *share = share.saturating_add(weight);
        }
    }
    if backends.is_empty() && failing.is_empty() {
        failing.insert(INTERNAL_ERROR, 1);
    }
    let failing = failing
        .into_iter()
        .map(|(status, weight)| StatusBackend { status, weight })
        .collect();
    (backends, failing)
}

enum BackendResolution {
    Cluster(Box<ClusterConfig>),
    /// Reason and message for `ResolvedRefs`.
    Invalid(&'static str, String),
    NotReady(String),
}

fn resolve_backend(
    snapshot: &ClusterSnapshot,
    route_key: &NamespacedName,
    bref: &HttpBackendRef,
) -> BackendResolution {
    let group = bref.group.as_deref().unwrap_or("");
    let kind = bref.kind.as_deref().unwrap_or("Service");
    if !group.is_empty() || kind != "Service" {
        return BackendResolution::Invalid(
            "InvalidKind",
            format!("unsupported backendRef kind '{group}/{kind}'"),
        );
    }
    let target_ns = bref
        .namespace
        .as_deref()
        .unwrap_or(route_key.namespace.as_str());
    if !is_reference_permitted(
        &snapshot.reference_grants,
        GATEWAY_API_GROUP,
        "HTTPRoute",
        &route_key.namespace,
        "",
        "Service",
        target_ns,
        &bref.name,
    ) {
        return BackendResolution::Invalid(
            "RefNotPermitted",
            format!(
                "cross-namespace Service {target_ns}/{} is not permitted by ReferenceGrant",
                bref.name
            ),
        );
    }
    match resolve_service_cluster(snapshot, target_ns, &bref.name, bref.port) {
        ServiceResolution::Resolved(cluster) => BackendResolution::Cluster(cluster),
        ServiceResolution::NotFound(msg) => BackendResolution::Invalid("BackendNotFound", msg),
        ServiceResolution::NoReadyEndpoints(msg) => BackendResolution::NotReady(msg),
    }
}

fn resolve_rule_mirror(
    snapshot: &ClusterSnapshot,
    route_key: &NamespacedName,
    rule: &HttpRouteRule,
    clusters: &mut BTreeMap<String, ClusterConfig>,
    ref_status: &mut RefResolutionState,
    diagnostics: &mut Vec<String>,
) -> Option<ShadowConfig> {
    let mut result = None;
    for filter in &rule.filters {
        if filter.filter_type != "RequestMirror" {
            continue;
        }
        let Some(mirror) = &filter.request_mirror else {
            continue;
        };
        let bref = &mirror.backend_ref;
        let group = bref.group.as_deref().unwrap_or("");
        let kind = bref.kind.as_deref().unwrap_or("Service");
        if !group.is_empty() || kind != "Service" {
            let msg = format!("unsupported RequestMirror kind '{group}/{kind}'");
            ref_status.record_failure("InvalidKind", msg.clone());
            diagnostics.push(format!("httproute {route_key}: {msg}"));
            continue;
        }
        let target_ns = bref
            .namespace
            .as_deref()
            .unwrap_or(route_key.namespace.as_str());
        if !is_reference_permitted(
            &snapshot.reference_grants,
            GATEWAY_API_GROUP,
            "HTTPRoute",
            &route_key.namespace,
            "",
            "Service",
            target_ns,
            &bref.name,
        ) {
            let msg = format!(
                "cross-namespace RequestMirror Service {target_ns}/{} is not permitted by ReferenceGrant",
                bref.name
            );
            ref_status.record_failure("RefNotPermitted", msg.clone());
            diagnostics.push(format!("httproute {route_key}: {msg}"));
            continue;
        }
        match resolve_service_cluster(snapshot, target_ns, &bref.name, bref.port) {
            ServiceResolution::Resolved(cluster) => {
                let cluster_name = cluster.name.clone();
                clusters.entry(cluster_name.clone()).or_insert(*cluster);
                let percentage = compute_mirror_percentage(mirror);
                if result.is_none() {
                    result = Some(ShadowConfig {
                        cluster: cluster_name,
                        percentage,
                        timeout_ms: 2_000,
                        max_body_bytes: 1024 * 1024,
                        max_in_flight: 64,
                        sample_header: None,
                        headers_add: HashMap::new(),
                    });
                }
            }
            ServiceResolution::NotFound(msg) => {
                ref_status.record_failure("BackendNotFound", msg.clone());
                diagnostics.push(format!("httproute {route_key}: {msg}"));
            }
            ServiceResolution::NoReadyEndpoints(msg) => {
                diagnostics.push(format!("httproute {route_key}: {msg}"));
            }
        }
    }
    result
}

fn compute_mirror_percentage(mirror: &crate::model::HttpRequestMirrorFilter) -> f64 {
    if let Some(pct) = mirror.percent
        && pct.is_finite()
    {
        return pct.clamp(0.0, 100.0);
    }
    if let Some(frac) = &mirror.fraction {
        let denom = frac.denominator.unwrap_or(100).max(1) as f64;
        return ((f64::from(frac.numerator) / denom) * 100.0).clamp(0.0, 100.0);
    }
    100.0
}

/// The route config for a match, which answers all of its requests with an error for now.
fn translate_match(m: &HttpRouteMatch) -> Result<RouteConfig, String> {
    if let Some(field) = m.unknown.keys().next() {
        return Err(format!("unsupported match field '{field}'"));
    }
    let path_match = match &m.path {
        None => PathMatchConfig::Prefix("/".to_string()),
        Some(p) => {
            let value = p.value.clone().unwrap_or_else(|| "/".to_string());
            match p.match_type.as_deref().unwrap_or("PathPrefix") {
                // `/api/` means the same as `/api`, which already ends at a path element.
                "PathPrefix" => PathMatchConfig::Prefix(match value.trim_end_matches('/') {
                    "" => "/".to_string(),
                    prefix => prefix.to_string(),
                }),
                "Exact" => PathMatchConfig::Exact(value),
                "RegularExpression" => PathMatchConfig::Regex(value),
                other => return Err(format!("unsupported path match type '{other}'")),
            }
        }
    };

    let methods = match &m.method {
        Some(meth) if !meth.trim().is_empty() => vec![meth.trim().to_ascii_uppercase()],
        _ => Vec::new(),
    };

    // Of several conditions on the same name, only the first one counts.
    let mut seen = BTreeSet::new();
    let mut headers = HashMap::new();
    let mut header_matches = Vec::new();
    for hm in &m.headers {
        let regex = is_regex_match("header", hm.match_type.as_deref())?;
        let name = hm.name.to_ascii_lowercase();
        if !seen.insert(name.clone()) {
            continue;
        }
        if regex {
            header_matches.push(ValueMatchConfig {
                name,
                value: hm.value.clone(),
                regex,
            });
        } else {
            headers.insert(name, hm.value.clone());
        }
    }

    let mut seen = BTreeSet::new();
    let mut query_matches = Vec::new();
    for qm in &m.query_params {
        let regex = is_regex_match("query parameter", qm.match_type.as_deref())?;
        if seen.insert(qm.name.as_str()) {
            query_matches.push(ValueMatchConfig {
                name: qm.name.clone(),
                value: qm.value.clone(),
                regex,
            });
        }
    }

    Ok(RouteConfig {
        path_match,
        methods,
        headers,
        header_matches,
        query_matches,
        status_backends: vec![StatusBackend {
            status: INTERNAL_ERROR,
            weight: 1,
        }],
        ..Default::default()
    })
}

fn is_regex_match(what: &str, match_type: Option<&str>) -> Result<bool, String> {
    match match_type.unwrap_or("Exact") {
        "Exact" => Ok(false),
        "RegularExpression" => Ok(true),
        other => Err(format!("unsupported {what} match type '{other}'")),
    }
}

fn is_redirect(filter: &HttpRouteFilter) -> bool {
    filter.filter_type == "RequestRedirect"
}

/// Refuses filters that would be left out. Without them, the requests are not to be served.
fn check_filters(filters: &[HttpRouteFilter]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for filter in filters {
        let kind = filter.filter_type.as_str();
        let configured = match kind {
            "RequestHeaderModifier" => filter.request_header_modifier.is_some(),
            "ResponseHeaderModifier" => filter.response_header_modifier.is_some(),
            "URLRewrite" => filter.url_rewrite.is_some(),
            "RequestMirror" => filter.request_mirror.is_some(),
            "RequestRedirect" => filter.request_redirect.is_some(),
            other => return Err(format!("unsupported filter type '{other}'")),
        };
        if !configured {
            return Err(format!("filter '{kind}' has no settings"));
        }
        if !seen.insert(kind) {
            return Err(format!("more than one '{kind}' filter is not supported"));
        }
    }
    if seen.contains("RequestRedirect")
        && let Some(other) = ["URLRewrite", "RequestMirror"]
            .into_iter()
            .find(|kind| seen.contains(kind))
    {
        return Err(format!(
            "'RequestRedirect' cannot be combined with '{other}'"
        ));
    }
    Ok(())
}

fn translate_filters(rule: &HttpRouteRule, route: &mut RouteConfig) -> Result<(), String> {
    for filter in &rule.filters {
        if let Some(modifier) = &filter.request_header_modifier {
            check_header_modifier(modifier, is_managed_request_header)?;
            apply_header_modifier(
                modifier,
                &mut route.request_headers_remove,
                &mut route.request_headers_add,
                &mut route.request_headers_append,
            );
        }
        if let Some(modifier) = &filter.response_header_modifier {
            check_header_modifier(modifier, is_managed_response_header)?;
            apply_header_modifier(
                modifier,
                &mut route.response_headers_remove,
                &mut route.response_headers_add,
                &mut route.response_headers_append,
            );
        }
        if let Some(rewrite) = &filter.url_rewrite {
            if let Some(host) = &rewrite.hostname {
                if host.is_empty() || !is_header_value(host) {
                    return Err(format!("invalid URLRewrite hostname '{host}'"));
                }
                route
                    .request_headers_add
                    .insert("host".to_string(), host.clone());
            }
            if let Some(path) = &rewrite.path {
                apply_path_rewrite(path, route)?;
            }
        }
        if let Some(redirect) = &filter.request_redirect {
            if let Some(path) = &redirect.path {
                apply_path_rewrite(path, route)?;
            }
            route.redirect = Some(RedirectConfig {
                scheme: redirect.scheme.clone(),
                hostname: redirect.hostname.clone(),
                port: redirect.port,
                status: redirect.status_code.unwrap_or(302),
            });
        }
    }
    Ok(())
}

fn check_header_modifier(
    modifier: &HttpHeaderFilter,
    is_managed: fn(&str) -> bool,
) -> Result<(), String> {
    let changed = modifier.set.iter().chain(&modifier.add);
    if let Some(bad) = changed
        .clone()
        .find(|h| !is_header_name(&h.name) || !is_header_value(&h.value))
    {
        return Err(format!(
            "invalid header '{}' in a header modifier",
            bad.name
        ));
    }
    let names = changed.map(|h| &h.name).chain(&modifier.remove);
    if let Some(name) = names.into_iter().find(|name| is_managed(name)) {
        return Err(format!(
            "header '{name}' is managed by the proxy and cannot be modified"
        ));
    }
    Ok(())
}

/// Adds the changes to those that the proxy makes in the order remove, set, append.
fn apply_header_modifier(
    modifier: &HttpHeaderFilter,
    removed: &mut Vec<String>,
    set: &mut HashMap<String, String>,
    appended: &mut Vec<HeaderEntry>,
) {
    for h in &modifier.set {
        let name = h.name.to_ascii_lowercase();
        appended.retain(|a| a.name != name);
        set.insert(name, h.value.clone());
    }
    for h in &modifier.add {
        let name = h.name.to_ascii_lowercase();
        // The only header whose values cannot share a line.
        if name != "set-cookie"
            && let Some(value) = set.get_mut(&name)
        {
            value.push_str(", ");
            value.push_str(&h.value);
        } else {
            appended.push(HeaderEntry {
                name,
                value: h.value.clone(),
            });
        }
    }
    for name in &modifier.remove {
        let name = name.to_ascii_lowercase();
        set.remove(&name);
        appended.retain(|a| a.name != name);
        if !removed.contains(&name) {
            removed.push(name);
        }
    }
}

fn apply_path_rewrite(
    modifier: &crate::model::HttpPathModifier,
    route: &mut RouteConfig,
) -> Result<(), String> {
    let path = |value: &Option<String>| match value.as_deref() {
        None => Err(format!(
            "path type '{}' has no value",
            modifier.modifier_type
        )),
        Some("") => Ok("/".to_string()),
        Some(p) if p.starts_with('/') && !p.contains(['?', '#', ' ']) && is_header_value(p) => {
            Ok(p.to_string())
        }
        Some(p) => Err(format!("invalid path '{p}' in a filter")),
    };
    match modifier.modifier_type.as_str() {
        "ReplacePrefixMatch" => {
            let PathMatchConfig::Prefix(matched_prefix) = &route.path_match else {
                return Err("ReplacePrefixMatch requires a PathPrefix match".to_string());
            };
            route.strip_prefix = Some(matched_prefix.clone());
            route.rewrite_prefix = Some(path(&modifier.replace_prefix_match)?);
        }
        "ReplaceFullPath" => route.rewrite_path = Some(path(&modifier.replace_full_path)?),
        other => return Err(format!("unsupported path type '{other}' in a filter")),
    }
    Ok(())
}

/// The limits for each attempt and for the whole request.
fn translate_timeouts(
    rule: &HttpRouteRule,
    diagnostics: &mut Vec<String>,
    route_key: &NamespacedName,
) -> (Option<u64>, Option<u64>) {
    let Some(timeouts) = &rule.timeouts else {
        return (None, None);
    };
    let parse_one = |label: &str, raw: Option<&String>, diags: &mut Vec<String>| -> Option<u64> {
        let s = raw?;
        match parse_gateway_duration_ms(s) {
            Some(ms) if ms > 0 => Some(ms),
            Some(_) => None,
            None => {
                diags.push(format!(
                    "httproute {route_key}: invalid {label} timeout '{s}'"
                ));
                None
            }
        }
    };
    let backend_ms = parse_one(
        "backendRequest",
        timeouts.backend_request.as_ref(),
        diagnostics,
    );
    let request_ms = parse_one("request", timeouts.request.as_ref(), diagnostics);
    let attempt_ms = match (backend_ms, request_ms) {
        (Some(backend), Some(request)) => Some(backend.min(request)),
        (backend, request) => backend.or(request),
    };
    (attempt_ms, request_ms)
}

fn translate_retry(rule: &HttpRouteRule) -> Option<RetryConfig> {
    let retry = rule.retry.as_ref()?;
    // `attempts` does not count the first one.
    let max_attempts = retry.attempts.unwrap_or(1).saturating_add(1);
    let retry_on_statuses = if retry.codes.is_empty() {
        vec![502, 503, 504]
    } else {
        retry.codes.clone()
    };
    let backoff_ms = retry
        .backoff
        .as_deref()
        .and_then(parse_gateway_duration_ms)
        .unwrap_or(25);
    Some(RetryConfig {
        max_attempts,
        retry_on_statuses,
        idempotent_only: true,
        backoff_ms,
    })
}
