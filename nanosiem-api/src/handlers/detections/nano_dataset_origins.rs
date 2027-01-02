// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stamp the origin log sources on nano/spool dataset-rule alerts (NAN-6320 f057).
//!
//! `spans`, `metrics`, `risk` and `deviations` rules used to produce alerts with no
//! source list at all. The read side treats an empty list as "not built from log
//! data" and shows the alert to everyone, so a spans rule with a subsearch over a
//! restricted log source showed that source's data to people who may not read it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use nanosiem_core::auth::{is_reserved_source_type, ScopeSet, UNRESOLVED_SOURCE_SENTINEL};
use nanosiem_core::risk::clickhouse_sql::risk_entity_key;
use nanosiem_core::system_health::{
    HealthCategory, HealthSeverity, PublishHealthEvent, SystemHealthRepository,
};
use nanosiem_core::TimeRangeInput;
use nanosiem_rules::detection::service::dataset_origins::{
    dataset_origin_plan, deviation_companion_origins, deviation_row_origins, DatasetOriginPlan,
};
use nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane;
use nanosiem_search::nano_ocsf::NanoDetectionAlert;
use serde_json::{json, Value};

const STAMP: &str = "_nano_source_types";
/// Rows the `deviations` origin read may return. It has one row per log source.
const MAX_ORIGIN_ROWS: usize = 10_000;
/// Health event per rule whose alerts are hidden from source-restricted people.
const HEALTH_ORIGIN_UNKNOWN: &str = "detection:alert_sources_unknown:";

/// The hidden-alert notice of a rule closes after this long without a hidden alert.
const HIDDEN_ALERTS_RESOLVE_DAYS: i64 = 7;

/// Rows of the `deviations` companion `query`, or `None` when the read failed or was cut short.
async fn read_deviation_origins(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    query: String,
    range: &TimeRangeInput,
    tenant_id: &str,
    lane: SearchLane,
) -> Option<Vec<Value>> {
    let req = nanosiem_core::SearchRequest {
        query,
        time_range: range.clone(),
        limit: Some(MAX_ORIGIN_ROWS),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: (lane == SearchLane::Priority0)
            .then(|| nanosiem_search::nano_ocsf::lanes::PRIORITY_DETECTION_VALUE.to_string()),
        dataset: Some("deviations".to_string()),
        deep_scan: None,
    };
    // The engine looks at every source here: the result is a list of source names used
    // to hide the alert, and it is never returned to a caller.
    let resp = nano
        .for_tenant(Some(tenant_id.to_string()))
        .execute_search_with_cancel_and_tenant_and_lane(
            &req,
            &ScopeSet::unrestricted(),
            None,
            None,
            lane,
        )
        .await
        .map_err(|err| tracing::warn!(error = %err, "Reading deviation alert origins failed"))
        .ok()?;
    let cut_short = !super::stats::dataset_rule_truncation_reasons(
        resp.warnings.as_deref(),
        resp.total_count,
        resp.results.len(),
        MAX_ORIGIN_ROWS,
    )
    .is_empty();
    (!cut_short).then_some(resp.results)
}

fn sentinel() -> Value {
    json!([UNRESOLVED_SOURCE_SENTINEL])
}

/// Write the origin list on every row of `alerts`. `read_range` is the exact time range the rule
/// read. Runs after the alerts are built, so the stamp never changes an alert's dedup hash.
/// Anything that cannot be proven is hidden from source-restricted people; people with full
/// access always see the alert.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stamp_dataset_alert_origins(
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    untimed_query: &str,
    resolved_dataset: Option<&str>,
    read_range: &TimeRangeInput,
    tenant_id: &str,
    lane: SearchLane,
    alerts: &mut [NanoDetectionAlert],
) {
    if alerts.is_empty() {
        return;
    }
    let stamp_all = |alerts: &mut [NanoDetectionAlert], f: &dyn Fn(&Value) -> Value| {
        for row in alerts.iter_mut().flat_map(|a| a.matched_rows.iter_mut()) {
            let stamp = f(row);
            nanosiem_core::auth::strip_sender_engine_stamps(row);
            if let Some(obj) = row.as_object_mut() {
                obj.insert(STAMP.to_string(), stamp);
            }
        }
    };
    match dataset_origin_plan(resolved_dataset, untimed_query) {
        DatasetOriginPlan::SourceRows => {}
        DatasetOriginPlan::NotSourceDerived => stamp_all(alerts, &|_| json!([])),
        DatasetOriginPlan::FailClosed => stamp_all(alerts, &|_| sentinel()),
        DatasetOriginPlan::Deviations { trust_rows, companion } => {
            let rows_name_origin = trust_rows
                && alerts
                    .iter()
                    .flat_map(|a| &a.matched_rows)
                    .all(|r| !deviation_row_origins(r).is_empty());
            if rows_name_origin {
                stamp_all(alerts, &|row| json!(deviation_row_origins(row)));
            } else {
                let origins = match companion {
                    Some(query) => read_deviation_origins(nano, query, read_range, tenant_id, lane)
                        .await
                        .and_then(|rows| deviation_companion_origins(&rows)),
                    None => None,
                };
                let stamp = origins.map_or_else(sentinel, |o| json!(o));
                stamp_all(alerts, &|_| stamp.clone());
            }
        }
        DatasetOriginPlan::RiskFindings { per_entity } => {
            // A row without an entity is built from any finding.
            let entities: Option<BTreeSet<String>> = if per_entity {
                alerts.iter().flat_map(|a| &a.matched_rows).map(risk_row_entity).collect()
            } else {
                None
            };
            let per_entity = entities.is_some();
            let found = nano
                .risk_finding_origins_for_tenant(
                    entities.map(|e| e.into_iter().collect()),
                    read_range.end,
                    tenant_id,
                    lane,
                )
                .await
                .map_err(|err| tracing::warn!(error = %err, "Reading risk alert origins failed"))
                .ok()
                .filter(|found| found.complete);
            let by_entity: BTreeMap<&String, Value> = found
                .iter()
                .flat_map(|f| &f.by_entity)
                .map(|(entity, sources)| (entity, source_stamp(sources)))
                .collect();
            let all = found.as_ref().map_or_else(sentinel, |f| source_stamp(&f.all));
            stamp_all(alerts, &|row| {
                if !per_entity {
                    return all.clone();
                }
                risk_row_entity(row)
                    .and_then(|e| by_entity.get(&risk_entity_key(&e)).cloned())
                    .unwrap_or_else(sentinel)
            });
        }
    }
}

fn risk_row_entity(row: &Value) -> Option<String> {
    row.get("entity")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(str::to_string)
}

/// The stamp for a set of source names. A finding with no recorded source (an empty name) or a
/// reserved name adds the "unknown source" marker, which hides the alert from restricted people.
fn source_stamp(sources: &BTreeSet<String>) -> Value {
    if sources.is_empty() {
        return sentinel();
    }
    let names: BTreeSet<&str> = sources
        .iter()
        .map(|name| match name.trim() {
            "" => UNRESOLVED_SOURCE_SENTINEL,
            name if is_reserved_source_type(name) => UNRESOLVED_SOURCE_SENTINEL,
            name => name,
        })
        .collect();
    json!(names)
}

/// Alerts with at least one row whose log source is unknown.
fn alerts_with_unknown_source(alerts: &[NanoDetectionAlert]) -> usize {
    let unknown = |row: &Value| {
        row.get(STAMP).and_then(Value::as_array).is_some_and(|list| {
            list.iter().any(|v| v.as_str() == Some(UNRESOLVED_SOURCE_SENTINEL))
        })
    };
    alerts.iter().filter(|a| a.matched_rows.iter().any(unknown)).count()
}

/// Tell the rule owner, in System Health, that some people cannot see this rule's alerts. The
/// text names the rule and never a log source or a number of alerts. A run without hidden alerts
/// writes nothing; [`resolve_quiet_hidden_alert_notices`] clears the notice.
pub(crate) async fn report_unknown_alert_sources(
    repo: &SystemHealthRepository,
    rule: &nanosiem_core::DetectionRule,
    alerts: &[NanoDetectionAlert],
) {
    if alerts_with_unknown_source(alerts) == 0 {
        return;
    }
    let key = format!("{HEALTH_ORIGIN_UNKNOWN}{}", rule.id);
    if let Err(error) = repo.publish(&unknown_source_event(key, rule)).await {
        tracing::warn!(rule_id = %rule.id, %error, "Updating the hidden-alert notice failed");
    }
}

/// Clear the notices of rules without a hidden alert for a week. Runs every hour on its own, so
/// the notice of a rule that was deleted or switched off goes away too.
pub(crate) async fn resolve_quiet_hidden_alert_notices(repo: &SystemHealthRepository) {
    let quiet_since = chrono::Utc::now() - chrono::Duration::days(HIDDEN_ALERTS_RESOLVE_DAYS);
    if let Err(error) = repo.resolve_stale_by_prefix(HEALTH_ORIGIN_UNKNOWN, quiet_since).await {
        tracing::warn!(%error, "Resolving old hidden-alert notices failed");
    }
}

fn unknown_source_event(
    key: String,
    rule: &nanosiem_core::DetectionRule,
) -> PublishHealthEvent {
    let mut event = PublishHealthEvent::new(
        key,
        HealthCategory::Service,
        HealthSeverity::Low,
        "Some people cannot see a rule's alerts",
        format!(
            "nano could not tell which log sources some alerts of the rule \"{}\" were built \
             from. People with limited log source access do not see these alerts. This happens when \
             a rule reads other data, for example with a subsearch, lookup or lateral.",
            rule.name
        ),
        "detection_rule",
        "detection_engine",
    );
    event.resource_id = Some(rule.id.to_string());
    event.resource_name = Some(rule.name.clone());
    event
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finding_without_a_source_hides_the_alert() {
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        assert_eq!(source_stamp(&set(&["okta", "hr_payroll"])), json!(["hr_payroll", "okta"]));
        assert_eq!(source_stamp(&set(&[])), sentinel());
        assert_eq!(source_stamp(&set(&[""])), sentinel());
        assert_eq!(
            source_stamp(&set(&["", "okta"])),
            json!([UNRESOLVED_SOURCE_SENTINEL, "okta"])
        );
        assert_eq!(source_stamp(&set(&[UNRESOLVED_SOURCE_SENTINEL])), sentinel());
    }
}

#[cfg(test)]
#[path = "nano_dataset_origins_tests.rs"]
mod store_tests;
