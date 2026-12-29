use crate::error::GatewayError;
use crate::kube_client::{KubeClient, extract_resource_version};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

/// How often to start over because someone else has changed the object meanwhile.
const MAX_CONFLICTS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusKind {
    GatewayClass,
    Gateway,
    /// Shared with the controllers of other Gateways that the route is attached to.
    HttpRoute,
}

pub(crate) struct StatusWriter<'a> {
    pub client: &'a KubeClient,
    pub controller_name: &'a str,
}

impl StatusWriter<'_> {
    /// Publishes a status unless `known`, the last that was seen of the object, has it
    /// already. The object may be gone by now.
    pub async fn publish(
        &self,
        kind: StatusKind,
        path: &str,
        status: &Value,
        known: Option<&Value>,
    ) -> Result<(), GatewayError> {
        let now = rfc3339(SystemTime::now());
        if is_published(&self.compose(kind, status, known, &now), known) {
            return Ok(());
        }
        let mut result = Ok(());
        for _ in 0..MAX_CONFLICTS {
            let live = match self.client.get::<Value>(path).await {
                Err(GatewayError::ApiStatus { status: 404, .. }) => return Ok(()),
                live => live?,
            };
            let published = live.get("status");
            let wanted = self.compose(kind, status, published, &now);
            if is_published(&wanted, published) {
                return Ok(());
            }
            // The version makes the server refuse the patch if the object has changed since.
            let patch = json!({
                "metadata": { "resourceVersion": extract_resource_version(&live) },
                "status": wanted,
            });
            let status_path = format!("{path}/status");
            result = self
                .client
                .patch_status(&status_path, patch.to_string().as_bytes())
                .await;
            match &result {
                Err(GatewayError::ApiStatus { status: 409, .. }) => {}
                Err(GatewayError::ApiStatus { status: 404, .. }) => return Ok(()),
                _ => return result,
            }
        }
        result
    }

    /// The status to publish in place of `live`, with what of it belongs to others, and with
    /// the times of conditions that stay the same.
    fn compose(&self, kind: StatusKind, status: &Value, live: Option<&Value>, now: &str) -> Value {
        let mut wanted = status.clone();
        let live = live.unwrap_or(&Value::Null);
        match kind {
            StatusKind::GatewayClass => set_times(&mut wanted, live, now),
            StatusKind::Gateway => {
                set_times(&mut wanted, live, now);
                for listener in items_mut(&mut wanted, "listeners") {
                    let old = find(live, "listeners", |l| l["name"] == listener["name"]);
                    set_times(listener, old.unwrap_or(&Value::Null), now);
                }
            }
            StatusKind::HttpRoute => {
                let is_own = |p: &Value| p["controllerName"] == self.controller_name;
                let mut own = match wanted["parents"].take() {
                    Value::Array(own) => own,
                    _ => Vec::new(),
                };
                // In their old order, which another controller could insist on too.
                let mut parents = Vec::new();
                for old in live["parents"].as_array().into_iter().flatten() {
                    if !is_own(old) {
                        parents.push(old.clone());
                    } else if let Some(i) =
                        own.iter().position(|p| p["parentRef"] == old["parentRef"])
                    {
                        let mut parent = own.remove(i);
                        set_times(&mut parent, old, now);
                        parents.push(parent);
                    }
                }
                for mut parent in own {
                    set_times(&mut parent, &Value::Null, now);
                    parents.push(parent);
                }
                wanted["parents"] = Value::Array(parents);
            }
        }
        wanted
    }
}

fn is_published(wanted: &Value, live: Option<&Value>) -> bool {
    let live = live.unwrap_or(&Value::Null);
    wanted.as_object().is_some_and(|fields| {
        fields.iter().all(|(field, value)| {
            let nothing = value.as_array().is_some_and(Vec::is_empty);
            live[field] == *value || (nothing && live[field].is_null())
        })
    })
}

fn items_mut<'a>(value: &'a mut Value, field: &str) -> impl Iterator<Item = &'a mut Value> {
    let items = value.get_mut(field).and_then(Value::as_array_mut);
    items.into_iter().flatten()
}

fn find<'a>(value: &'a Value, field: &str, wanted: impl Fn(&Value) -> bool) -> Option<&'a Value> {
    value[field].as_array()?.iter().find(|item| wanted(item))
}

/// Conditions keep the time of the last change of their `status` field.
fn set_times(owner: &mut Value, old: &Value, now: &str) {
    for condition in items_mut(owner, "conditions") {
        let old = find(old, "conditions", |c| {
            c["type"] == condition["type"] && c["status"] == condition["status"]
        });
        condition["lastTransitionTime"] = old
            .map(|c| &c["lastTransitionTime"])
            .filter(|time| time.is_string())
            .cloned()
            .unwrap_or_else(|| now.into());
    }
}

/// In UTC, to the second.
fn rfc3339(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let (days, secs) = (secs / 86_400, secs % 86_400);
    // Years from March to February, in eras of 400 years, have their leap day at the end.
    let days = days + 719_468;
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3_600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn times_are_written_as_rfc3339() {
        for (secs, expected) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_251_200, "2024-03-01T00:00:00Z"),
            (4_107_542_399, "2100-02-28T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(rfc3339(UNIX_EPOCH + Duration::from_secs(secs)), expected);
        }
    }
}
