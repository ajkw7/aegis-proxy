use crate::model::{
    Condition, GATEWAY_API_GROUP, GatewayAddress, GatewayClassStatus, GatewayStatus,
    HttpRouteStatus, RouteGroupKind,
};
use std::net::IpAddr;

pub const DEFAULT_TRANSITION_TIME: &str = "1970-01-01T00:00:00Z";

#[derive(Debug, Clone, Default)]
pub struct StatusPlan {
    pub gateway_classes: Vec<GatewayClassStatusPatch>,
    pub gateways: Vec<GatewayStatusPatch>,
    pub http_routes: Vec<HttpRouteStatusPatch>,
}

impl StatusPlan {
    /// Takes back what the plan says about the traffic, because the proxy has refused the
    /// config and goes on with the one before.
    pub fn mark_not_applied(&mut self) {
        const MESSAGE: &str = "the proxy could not apply the configuration; see its log";
        let fail = |conditions: &mut Vec<Condition>, condition_type: &str, reason: &str| {
            for c in conditions {
                if c.condition_type == condition_type && c.status == "True" {
                    c.status = "False".to_string();
                    c.reason = reason.to_string();
                    c.message = MESSAGE.to_string();
                }
            }
        };
        for gw in &mut self.gateways {
            fail(&mut gw.status.conditions, "Programmed", "Invalid");
            for listener in &mut gw.status.listeners {
                fail(&mut listener.conditions, "Programmed", "Invalid");
            }
        }
        for parent in self
            .http_routes
            .iter_mut()
            .flat_map(|route| &mut route.status.parents)
        {
            fail(&mut parent.conditions, "Accepted", "Pending");
        }
    }
}

#[derive(Debug, Clone)]
pub struct GatewayClassStatusPatch {
    pub name: String,
    pub status: GatewayClassStatus,
}

#[derive(Debug, Clone)]
pub struct GatewayStatusPatch {
    pub namespace: String,
    pub name: String,
    pub status: GatewayStatus,
}

#[derive(Debug, Clone)]
pub struct HttpRouteStatusPatch {
    pub namespace: String,
    pub name: String,
    pub status: HttpRouteStatus,
}

/// The transition time is left open: only the published status tells when it was.
pub fn make_condition(
    condition_type: &str,
    ok: bool,
    generation: Option<i64>,
    reason: &str,
    message: impl Into<String>,
) -> Condition {
    Condition {
        condition_type: condition_type.to_string(),
        status: if ok {
            "True".to_string()
        } else {
            "False".to_string()
        },
        observed_generation: generation,
        last_transition_time: DEFAULT_TRANSITION_TIME.to_string(),
        reason: reason.to_string(),
        message: message.into(),
    }
}

pub fn http_route_group_kind() -> RouteGroupKind {
    RouteGroupKind {
        group: Some(GATEWAY_API_GROUP.to_string()),
        kind: "HTTPRoute".to_string(),
    }
}

pub fn build_status_addresses(status_address: Option<&str>) -> Vec<GatewayAddress> {
    let Some(raw) = status_address.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let addr_type = if raw.parse::<IpAddr>().is_ok() {
        "IPAddress"
    } else {
        "Hostname"
    };
    vec![GatewayAddress {
        address_type: Some(addr_type.to_string()),
        value: raw.to_string(),
    }]
}
