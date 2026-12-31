// SPDX-License-Identifier: AGPL-3.0-or-later

//! System metrics and dashboard data handlers

use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};
use axum::{
    extract::{Query, State},
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use clickhouse::Client as ClickhouseClient;
use nanosiem_core::auth::permissions;
use nanosiem_core::models::detection_rule::RuleMode;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::time::{timeout, Duration as TokioDuration};
use utoipa::{IntoParams, ToSchema};

/// Default timeout for dashboard ClickHouse queries (60 seconds)
const DASHBOARD_QUERY_TIMEOUT_SECS: u64 = 60;

/// Query parameters for system metrics
#[derive(Debug, Deserialize, IntoParams)]
pub struct SystemMetricsQuery {
    /// Number of hours to look back (default: 24)
    pub hours: Option<i32>,
}

/// System activity data point
#[derive(Debug, Serialize, ToSchema)]
pub struct ActivityPoint {
    pub time: String,
    pub event_count: i64,
    pub alert_count: i64,
}

/// System overview metrics
#[derive(Debug, Serialize, ToSchema)]
pub struct SystemOverview {
    /// Total events in the last 24 hours
    pub events_24h: i64,
    /// Total events in the last hour
    pub events_1h: i64,
    /// Event volume trend (percentage change from previous period)
    pub events_trend: f64,
    /// Total alerts in the last 24 hours
    pub alerts_24h: i64,
    /// Total alerts in the last hour
    pub alerts_1h: i64,
    /// Alert trend (percentage change from previous period)
    pub alerts_trend: f64,
    /// Critical alerts in the last 24 hours
    pub critical_alerts_24h: i64,
    /// Critical alert trend (percentage change from previous period)
    pub critical_alerts_trend: f64,
    /// Active detection rules count
    pub active_rules: i64,
    /// Total detection rules count
    pub total_rules: i64,
    /// Active rules trend (percentage change from previous period)
    pub active_rules_trend: f64,
    /// Activity timeline (hourly buckets)
    pub activity: Vec<ActivityPoint>,
}

/// Get system overview metrics for the dashboard
///
/// GET /api/system/overview
#[utoipa::path(
    get,
    path = "/api/system/overview",
    tag = "system",
    params(SystemMetricsQuery),
    responses(
        (status = 200, description = "System overview retrieved successfully", body = SystemOverview),
        (status = 403, description = "Missing permission: settings:view, search:execute, alerts:view or detections:view"),
    ),
    security(("api_key" = []))
)]
pub async fn get_system_overview(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<SystemMetricsQuery>,
) -> Result<Json<SystemOverview>, ApiError> {
    // NAN-2060: this is a COMPOSITE endpoint — one response fans out across
    // three separately-governed data domains. `settings:view` alone was letting
    // an under-scoped settings reader infer tenant ingestion volume and
    // operating pattern, alert volume/severity, and detection-fleet size, none
    // of which it holds a capability for.
    //
    // Policy chosen (option 1 of the finding): require the CONJUNCTION of every
    // capability the response represents. The alternative — neutralizing each
    // domain the caller lacks — was rejected because zeroed alert counters are
    // actively misleading on a SOC dashboard: "0 critical alerts" must never
    // mean "you can't see them". Blast radius is nil for seeded roles: Admin,
    // Editor and `DEMO_PERMISSIONS` hold all four, and ReadOnly (which lacks
    // `settings:view`) was already 403'd by the pre-existing gate.
    ensure_permission(&auth, permissions::SETTINGS_VIEW)?;
    ensure_permission(&auth, permissions::SEARCH_EXECUTE)?;
    ensure_permission(&auth, permissions::ALERTS_VIEW)?;
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    let hours = params.hours.unwrap_or(24);
    let now = Utc::now();
    let start_time = now - Duration::hours(hours as i64);

    // NAN-2060: one deny-set drives every log-derived number below.
    let log_deny = auth.effective_source_deny_set();
    let viewer_scope = auth.effective_viewer_scope();

    // Get event counts for current, previous, and last-hour windows (O(segments)
    // header-only in nano-ocsf mode; ClickHouse system.parts/rollup otherwise).
    let (events_current, events_previous, events_1h) = if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(auth.explicit_tenant_id())) {
        let counts = nano.system_overview_counts(hours as i64, now, &viewer_scope);
        (
            i64::try_from(counts.events_current).unwrap_or(i64::MAX),
            i64::try_from(counts.events_previous).unwrap_or(i64::MAX),
            i64::try_from(counts.events_1h).unwrap_or(i64::MAX),
        )
    } else {
        let events_current = get_event_count(&state, start_time, now, &log_deny).await?;
        let events_previous = get_event_count(
            &state,
            start_time - Duration::hours(hours as i64),
            start_time,
            &log_deny,
        )
        .await?;
        let events_1h = get_event_count(&state, now - Duration::hours(1), now, &log_deny).await?;
        (events_current, events_previous, events_1h)
    };

    // Calculate trend
    let events_trend = if events_previous > 0 {
        ((events_current as f64 - events_previous as f64) / events_previous as f64) * 100.0
    } else if events_current > 0 {
        100.0
    } else {
        0.0
    };

    // F-33: scope the headline alert counts to the caller's effective source
    // deny set — an unscoped COUNT(*) here leaked existence/volume of
    // restricted-source alerts on the dashboard tiles.
    let alert_deny = alert_count_deny_vec(&auth);
    // NAN-6308: and to the rules a tenant-scoped caller may see.
    let hidden_rules = auth.rule_read_scope().hidden_rule_ids(&state.pool).await?;

    // Get alert counts
    let alerts_current = get_alert_count(&state, start_time, now, alert_deny.as_ref(), &hidden_rules).await?;
    let alerts_previous = get_alert_count(
        &state,
        start_time - Duration::hours(hours as i64),
        start_time,
        alert_deny.as_ref(),
        &hidden_rules,
    )
    .await?;
    let alerts_1h =
        get_alert_count(&state, now - Duration::hours(1), now, alert_deny.as_ref(), &hidden_rules).await?;

    let alerts_trend = if alerts_previous > 0 {
        ((alerts_current as f64 - alerts_previous as f64) / alerts_previous as f64) * 100.0
    } else if alerts_current > 0 {
        100.0
    } else {
        0.0
    };

    // Get critical alert counts
    let critical_alerts_current =
        get_critical_alert_count(&state, start_time, now, alert_deny.as_ref(), &hidden_rules).await?;
    let critical_alerts_previous = get_critical_alert_count(
        &state,
        start_time - Duration::hours(hours as i64),
        start_time,
        alert_deny.as_ref(),
        &hidden_rules,
    )
    .await?;

    let critical_alerts_trend = if critical_alerts_previous > 0 {
        ((critical_alerts_current as f64 - critical_alerts_previous as f64)
            / critical_alerts_previous as f64)
            * 100.0
    } else if critical_alerts_current > 0 {
        100.0
    } else {
        0.0
    };

    // Get detection rule counts (current and previous for trend)
    let read_scope = auth.rule_read_scope();
    let mut detections = state.detection_service.list_rules().await?;
    detections.retain(|r| read_scope.allows(&r.tags));
    let active_rules_current = detections
        .iter()
        .filter(|r| r.mode != RuleMode::Staging && r.mode != RuleMode::Paused)
        .count() as i64;
    let total_rules = detections.len() as i64;

    // For active rules trend, we'll compare against the same time yesterday
    // This is a simple approach - in a real system you might want to track rule changes over time
    let active_rules_previous =
        get_active_rules_count_at_time(
            &state,
            start_time - Duration::hours(hours as i64),
            &read_scope,
        )
        .await?;

    let active_rules_trend = if active_rules_previous > 0 {
        ((active_rules_current as f64 - active_rules_previous as f64)
            / active_rules_previous as f64)
            * 100.0
    } else if active_rules_current > 0 {
        100.0
    } else {
        0.0
    };

    // Get activity timeline (hourly buckets for the last 24 hours)
    let activity = if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(auth.explicit_tenant_id())) {
        get_activity_timeline_nano(&nano, now - Duration::hours(24), now, &viewer_scope).await?
    } else {
        get_activity_timeline(&state, now - Duration::hours(24), now, &log_deny).await?
    };

    tracing::debug!(
        events_24h = events_current,
        activity_points = activity.len(),
        "System overview metrics"
    );

    Ok(Json(SystemOverview {
        events_24h: events_current,
        events_1h,
        events_trend,
        alerts_24h: alerts_current,
        alerts_1h,
        alerts_trend,
        critical_alerts_24h: critical_alerts_current,
        critical_alerts_trend,
        active_rules: active_rules_current,
        total_rules,
        active_rules_trend,
        activity,
    }))
}

/// Get event count for a time range.
///
/// NAN-2060: the fast `system.parts` path CANNOT honor a per-source boundary —
/// `system.parts` has no `source_type` dimension at all, only partition row
/// totals. So a restricted caller is served from the per-source rollup instead,
/// which does carry `source_type`. An unrestricted caller (empty deny set, i.e.
/// no source restrictions AND `audit:view`) keeps the original near-instant
/// partition read, byte-identical.
///
/// The two paths differ in more than scope: `system.parts` counts whole
/// partitions from `start` onward (a deliberate over-count traded for speed),
/// while the rollup sums the actual window. Restricted callers therefore get a
/// MORE accurate number, capped at the rollup's 7-day retention. Under-reporting
/// beyond that window is the fail-closed direction.
async fn get_event_count(
    state: &AppState,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    deny: &std::collections::BTreeSet<String>,
) -> Result<i64, ApiError> {
    if !deny.is_empty() {
        return timeout(
            TokioDuration::from_secs(DASHBOARD_QUERY_TIMEOUT_SECS),
            state
                .log_telemetry_service
                .total_events_range(start, end, deny),
        )
        .await
        .map_err(|_| ApiError::Timeout("Dashboard log count query timed out".to_string()))?
        .map_err(|e| ApiError::InternalError(e.to_string()));
    }

    // NAN-5367: the cross-shard `cluster(system.parts)` read needs REMOTE,
    // which only the admin identity holds; without it count the local node.
    let (client, fan_out) = match state.dual_pool.clickhouse_fanout() {
        Some(admin) => (admin, state.dual_pool.is_clustered()),
        None => (state.dual_pool.clickhouse(), false),
    };
    get_event_count_clickhouse(client, fan_out, start, end).await
}

/// Get event count from ClickHouse using system.parts for fast approximate counts
///
/// Uses partition-level row counts from system.parts instead of scanning the logs table.
/// This is nearly instant regardless of data volume. For 24h counts, we include
/// today's and yesterday's partitions which slightly over-counts but is close enough
/// for dashboard metrics.
async fn get_event_count_clickhouse(
    client: &ClickhouseClient,
    is_clustered: bool,
    start: DateTime<Utc>,
    _end: DateTime<Utc>,
) -> Result<i64, ApiError> {
    // Calculate partition boundaries (daily partitions as YYYYMMDD)
    let start_partition = start.format("%Y%m%d").to_string();

    // Query system.parts for fast row count - nearly instant regardless of volume.
    // NAN-1241: count the active ingested-events table (ocsf_logs under OCSF).
    //
    // NAN-1728 M-5: on a cluster `system.parts` on the LB'd connection is one
    // shard's slice (~1/N of events, jittering per connection). Aggregate across
    // shards via `cluster(...)` — one replica per shard, so `sum(rows)` counts
    // each shard exactly once (no replica double-count). On single-node this is
    // byte-identical: plain `system.parts`. The cluster name mirrors the
    // `CLICKHOUSE_CLUSTER` gate the deploy sets only on clustered ClickHouse.
    let logs_table = nanosiem_core::schema::active_logs_table();
    let parts_source = match (is_clustered, std::env::var("CLICKHOUSE_CLUSTER").ok()) {
        (true, Some(cl)) if !cl.trim().is_empty() => {
            format!("cluster('{}', system.parts)", cl.trim())
        }
        _ => "system.parts".to_string(),
    };
    let sql = format!(
        r#"
        SELECT sum(rows) as count
        FROM {parts_source}
        WHERE database = 'nanosiem'
          AND table = '{logs_table}'
          AND active
          AND partition >= ?
    "#
    );

    // Wrap with timeout to prevent hanging on ClickHouse issues
    let count: u64 = timeout(
        TokioDuration::from_secs(DASHBOARD_QUERY_TIMEOUT_SECS),
        client.query(&sql).bind(start_partition).fetch_one::<u64>(),
    )
    .await
    .map_err(|_| ApiError::Timeout("Dashboard log count query timed out".to_string()))?
    .unwrap_or(0); // Return 0 if no parts exist yet

    Ok(count as i64)
}

/// F-33: normalize the caller's EFFECTIVE per-source deny set (per-source RBAC
/// deny set unioned with `audit` unless the caller holds `audit:view`) into the
/// `Option<Vec<String>>` the overview count queries bind. `None` (unrestricted
/// caller with `audit:view`) keeps the emitted SQL byte-identical to the
/// pre-scoping form. Mirrors the composition `/api/alerts/counts` performs so
/// the dashboard's headline alert tiles can't count restricted-source alerts a
/// denied viewer must never see.
fn alert_count_deny_vec(auth: &AuthContext) -> Option<Vec<String>> {
    // NAN-2155: the shared normalizer also denies the unresolved-provenance
    // sentinel for a restricted caller, so an aggregate alert the engine could
    // not attribute to a source is not counted into their headline tiles.
    let denied = nanosiem_core::auth::deny_bind_values(&auth.effective_source_deny_set());
    if denied.is_empty() {
        None
    } else {
        Some(denied)
    }
}

/// Get alert count for a time range
///
/// F-33: `deny` carries the caller's normalized effective source deny set; when
/// present, rows whose `source_types` overlap it are excluded (rows stamped
/// `'{}'` — non-source-derived observability/risk alerts — stay counted).
async fn get_alert_count(
    state: &AppState,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    deny: Option<&Vec<String>>,
    hidden_rules: &[uuid::Uuid],
) -> Result<i64, ApiError> {
    // F-33: append the same per-source deny predicate the alerts handlers use;
    // omitted entirely for an unrestricted caller so the SQL is unchanged.
    let scope_sql = if deny.is_some() {
        " AND ($3::text[] = '{}' OR NOT (source_types && $3::text[]))"
    } else {
        ""
    };
    let hidden_sql = hidden_rules_sql(deny.is_some(), hidden_rules);
    let sql = format!(
        r#"
        SELECT COUNT(*) as count
        FROM alerts
        WHERE created_at >= $1 AND created_at < $2 AND kind <> 'hunt_finding'{scope_sql}{hidden_sql}
    "#
    );

    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(start).bind(end);
    if let Some(denied) = deny {
        query = query.bind(denied);
    }
    if !hidden_rules.is_empty() {
        query = query.bind(hidden_rules);
    }
    let row = query
        .fetch_one(&state.pool)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    let count: i64 = row.get("count");
    Ok(count)
}

/// Drops alerts of `hidden_rules`, bound after the optional deny list.
fn hidden_rules_sql(has_deny: bool, hidden_rules: &[uuid::Uuid]) -> String {
    if hidden_rules.is_empty() {
        return String::new();
    }
    let param = if has_deny { 4 } else { 3 };
    format!(" AND {}", nanosiem_core::db::repository::alerts::rule_not_hidden_sql("rule_id", param))
}

/// Get critical alert count for a time range
///
/// F-33: `deny` applies the same per-source scope filter as [`get_alert_count`].
async fn get_critical_alert_count(
    state: &AppState,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    deny: Option<&Vec<String>>,
    hidden_rules: &[uuid::Uuid],
) -> Result<i64, ApiError> {
    let scope_sql = if deny.is_some() {
        " AND ($3::text[] = '{}' OR NOT (source_types && $3::text[]))"
    } else {
        ""
    };
    let hidden_sql = hidden_rules_sql(deny.is_some(), hidden_rules);
    let sql = format!(
        r#"
        SELECT COUNT(*) as count
        FROM alerts
        WHERE created_at >= $1 AND created_at < $2 AND severity = 'critical' AND kind <> 'hunt_finding'{scope_sql}{hidden_sql}
    "#
    );

    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(start).bind(end);
    if let Some(denied) = deny {
        query = query.bind(denied);
    }
    if !hidden_rules.is_empty() {
        query = query.bind(hidden_rules);
    }
    let row = query
        .fetch_one(&state.pool)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    let count: i64 = row.get("count");
    Ok(count)
}

/// Get active rules count at a specific time (simplified - just returns current count)
/// In a real system, you'd track rule state changes over time
async fn get_active_rules_count_at_time(
    state: &AppState,
    _time: DateTime<Utc>,
    read_scope: &nanosiem_core::auth::RuleReadScope,
) -> Result<i64, ApiError> {
    // Simplified: just return current active rules count
    // In production, you'd want to track rule enable/disable events over time
    let detections = state
        .detection_service
        .list_rules()
        .await
        .map_err(|e| ApiError::InternalError(e.to_string()))?;
    let active_count = detections
        .iter()
        .filter(|r| r.mode != RuleMode::Staging && r.mode != RuleMode::Paused)
        .filter(|r| read_scope.allows(&r.tags))
        .count() as i64;
    Ok(active_count)
}
async fn get_activity_timeline_nano(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<Vec<ActivityPoint>, ApiError> {
    let window_hours = (end - start).num_hours().max(1);
    let (counts, _data_start) = nano
        .hourly_source_counts(None, window_hours, end, scope)
        .await
        .map_err(|e| ApiError::InternalError(e.to_string()))?;

    let mut by_hour: std::collections::BTreeMap<DateTime<Utc>, i64> =
        std::collections::BTreeMap::new();
    for entry in counts {
        let slot = by_hour.entry(entry.hour).or_insert(0);
        *slot = slot.saturating_add(entry.events);
    }

    Ok(by_hour
        .into_iter()
        .map(|(hour, event_count)| ActivityPoint {
            time: hour.to_rfc3339(),
            event_count,
            alert_count: 0,
        })
        .collect())
}

async fn get_activity_timeline(
    state: &AppState,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    deny: &std::collections::BTreeSet<String>,
) -> Result<Vec<ActivityPoint>, ApiError> {
    // Read from the per-source 5-minute rollup (NAN-736). Replaces an
    // un-scoped `count(*) * 10 SAMPLE 0.1 FROM logs` per page load with a
    // fixed-cost rollup read. The dashboard timeline is always a recent window
    // (24h max for the dashboard call site), well within the rollup's 7-day TTL.
    let window_hours = (end - start).num_hours().max(1);
    let points = timeout(
        TokioDuration::from_secs(DASHBOARD_QUERY_TIMEOUT_SECS),
        state.log_telemetry_service.buckets_all(
            window_hours,
            nanosiem_core::LogTelemetryBucketSize::Hour,
            deny,
        ),
    )
    .await
    .map_err(|_| {
        ApiError::Timeout("Dashboard activity timeline query timed out".to_string())
    })?
    .map_err(|e| ApiError::InternalError(e.to_string()))?;

    Ok(points
        .into_iter()
        .map(|p| ActivityPoint {
            time: p.bucket_start.to_rfc3339(),
            event_count: p.events as i64,
            alert_count: 0,
        })
        .collect())
}

/// OpenAPI documentation for system endpoints
/// System configuration (deployment mode, feature locks)
#[derive(Debug, Serialize, ToSchema)]
pub struct SystemConfig {
    pub deployment_mode: String,
    pub settings_editable: bool,
    pub api_keys_editable: bool,
    pub ai_providers_editable: bool,
    /// True when this install runs air-gapped (no outbound internet, `AIRGAP_MODE`).
    /// The marketplace UI uses this to badge connectivity-required items, hide
    /// egress actions (live sync / add-repository), and promote import-from-file.
    pub air_gap: bool,
}

/// Get system configuration including deployment mode
#[utoipa::path(
    get,
    path = "/api/system/config",
    tag = "system",
    responses(
        (status = 200, description = "System configuration", body = SystemConfig),
        (status = 403, description = "Missing permission: settings:view"),
    ),
    security(("api_key" = []))
)]
pub async fn get_system_config(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<SystemConfig>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_VIEW)?;

    let is_managed = state.config.deployment_mode.is_managed();

    // Derive api_keys_editable from tier limits, not deployment mode. As of
    // NAN-1472 all tiers grant Full API access, so this is effectively always
    // true for enforced tiers; kept tier-driven in case gating ever returns.
    // Fall back to true if tier lookup fails (fail open).
    let api_keys_editable = match nanosiem_core::TierSettings::new(state.pool.clone())
        .get_tier_limits()
        .await
    {
        Ok(limits) if limits.is_enforced() => {
            limits.api_access == nanosiem_core::ApiAccessLevel::Full
        }
        _ => true,
    };

    Ok(Json(SystemConfig {
        deployment_mode: if is_managed {
            "managed".to_string()
        } else {
            "self-hosted".to_string()
        },
        settings_editable: !is_managed,
        api_keys_editable,
        ai_providers_editable: !is_managed,
        air_gap: state.config.airgap,
    }))
}

/// Deployment facts any signed-in user may read (NAN-5724).
#[derive(Debug, Serialize, ToSchema)]
pub struct DeploymentFlags {
    /// True when `AIRGAP_MODE` is set: no outbound internet.
    pub air_gap: bool,
    /// True on a managed deployment (AI and some settings are run by nano).
    pub managed: bool,
    /// True when the managed AI gateway (`CLOUDFLARE_AI_GATEWAY_URL`) is set.
    /// Without it, a vendor key with no base URL calls the vendor's own API
    /// (unless air-gapped), so the AI provider cards word the base-URL field
    /// from this (NAN-6108).
    pub ai_gateway: bool,
    /// Active log storage engine (`"nanostore"` for `nano/spool`, `"clickhouse"` for ClickHouse).
    pub storage_engine: &'static str,
}

/// Get the deployment's air-gap and managed flags.
///
/// The repository and Marketplace pages swap their Git-sync and live-sync
/// controls for offline bundle import when the install is air-gapped, and the
/// AI settings page shows the managed banner on managed installs. Those pages
/// open without `settings:view`, so they read these two booleans here instead
/// of from `/api/system/config` (NAN-5724). They describe the deployment, not
/// its settings, so any signed-in user may read them.
#[utoipa::path(
    get,
    path = "/api/system/deployment",
    tag = "system",
    responses(
        (status = 200, description = "Deployment flags", body = DeploymentFlags),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_deployment_flags(
    State(state): State<AppState>,
    Extension(_auth): Extension<AuthContext>,
) -> Json<DeploymentFlags> {
    let storage_engine =
        if state.nano_ocsf.is_some() || state.search_service.has_external_executor() {
            "nanostore"
        } else {
            "clickhouse"
        };
    Json(DeploymentFlags {
        air_gap: state.config.airgap,
        managed: state.config.deployment_mode.is_managed(),
        ai_gateway: nanosiem_core::ai_provider::managed_gateway_url().is_some(),
        storage_engine,
    })
}

/// NAN-5724: refuse a Git repository create or sync on an air-gapped install
/// before any egress. The UI hides those controls there, but this is the
/// authoritative check; the offline route is the signed-bundle import
/// (`/api/airgap/*/import`).
pub(crate) fn refuse_git_egress_when_air_gapped(state: &AppState) -> Result<(), ApiError> {
    git_egress_allowed(state.config.airgap)
}

pub(crate) fn git_egress_allowed(air_gap: bool) -> Result<(), ApiError> {
    if air_gap {
        return Err(ApiError::Conflict(
            "Unavailable in air-gapped mode: syncing a Git repository needs outbound internet. \
             Import a signed bundle instead."
                .to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod deployment_flag_tests {
    use super::*;

    #[test]
    fn git_egress_is_refused_only_when_air_gapped() {
        assert!(git_egress_allowed(false).is_ok());
        assert!(matches!(git_egress_allowed(true), Err(ApiError::Conflict(_))));
    }
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(get_system_overview, get_system_config, get_deployment_flags),
    components(schemas(ActivityPoint, SystemOverview, SystemConfig, DeploymentFlags))
)]
pub struct SystemApiDoc;
