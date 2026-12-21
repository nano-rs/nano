// SPDX-License-Identifier: AGPL-3.0-or-later

//! Metric-monitor CRUD for the Observability console (NAN-1540).
//!
//! A metric monitor is a saved metrics-v2 query (`metric_name` + `agg` +
//! optional `group_by` + tag `filters`) plus a `comparator`/`threshold` and an
//! evaluation cadence. Definitions are PostgreSQL-backed
//! (`observability_metric_monitors`, migration 211). The panic-safe jobs runner
//! evaluates due enabled monitors over the trailing `window_secs` window,
//! records the latest per-series result (`observability_metric_monitor_state`,
//! migration 292) and keeps one incident per breaching series. The list
//! endpoint returns that state as `evaluations` (NAN-3894).
//!
//! Read endpoints require `search:view` (the console is search-adjacent);
//! mutations require `settings:system` (monitors are configuration).

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ErrorResponse};
use crate::middleware::{AuthContext, check_permission, ensure_permission};
use crate::state::AppState;
use nanosiem_core::auth::permissions;
use nanosiem_core::observability::{
    MetricMonitor, MetricMonitorRepository, MetricMonitorRepositoryError, MonitorComparator,
    MonitorTagFilter,
};
use nanosiem_core::observability::evaluation_state::{
    MetricMonitorEvaluation, MetricMonitorEvaluationSummary, list_current_metric_monitor_state,
};
use nanosiem_core::query::{MetricAgg, valid_tag_key};
use nanosiem_core::typeid::TypeIdParam;

const NAME_MAX_LEN: usize = 200;
const WINDOW_SECS_MAX: i32 = 86_400;
const EVAL_INTERVAL_MIN: i32 = 30;
const EVAL_INTERVAL_MAX: i32 = 3600;
const MAX_FILTERS: usize = 32;

/// Response for the metric-monitor list.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ListMetricMonitorsResponse {
    pub monitors: Vec<MetricMonitor>,
    /// Complete status of each enabled monitor's current evaluation
    /// (NAN-3894): series / breaching / no-data counts. The console derives
    /// monitor status from this, never from the bounded `evaluations` sample.
    /// Omitted when the caller lacks `search:execute` (the values are metric
    /// data) or the evaluation state could not be read; an empty list means no
    /// monitor has a recent evaluation for its current definition.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evaluation_summaries: Option<Vec<MetricMonitorEvaluationSummary>>,
    /// A per-monitor sample of current series results (breaching first, at
    /// most 100 per monitor; `truncated` on the summary says when more exist).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evaluations: Option<Vec<MetricMonitorEvaluation>>,
}

/// Request body for creating / updating a metric monitor.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct MetricMonitorRequest {
    /// Human label (e.g. "p95 checkout latency > 500ms").
    pub name: String,
    /// OTLP metric_name the monitor evaluates.
    pub metric_name: String,
    /// Aggregate: `avg`|`sum`|`min`|`max`|`count`|`rate`|`p50`|`p95`|`p99`.
    pub agg: String,
    /// Optional service scope; NULL evaluates the metric fleet-wide. The
    /// promoted `otel_metrics.service_name` column (NAN-1564), NOT a tag filter.
    #[serde(default)]
    pub service_name: Option<String>,
    /// Optional tag/attribute key to split into per-series evaluation.
    #[serde(default)]
    pub group_by: Option<String>,
    /// Tag filters ANDed over the metric's attributes/resource_attributes.
    #[serde(default)]
    pub filters: Vec<MonitorTagFilter>,
    /// Breach test (`gt`|`gte`|`lt`|`lte`).
    pub comparator: MonitorComparator,
    /// Threshold compared against the per-series aggregate.
    pub threshold: f64,
    /// Trailing window (seconds) the aggregate is computed over (1..=86400).
    pub window_secs: i32,
    /// Runner cadence in seconds (30..=3600).
    pub eval_interval_secs: i32,
    /// Whether the runner evaluates this monitor.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

/// Validated, normalized fields ready for the repository.
struct ValidatedMonitor {
    name: String,
    metric_name: String,
    agg: String,
    service_name: Option<String>,
    group_by: Option<String>,
    filters: Vec<MonitorTagFilter>,
}

impl MetricMonitorRequest {
    /// Validate + normalize. Aggregate is checked against the metrics-v2
    /// allowlist; `group_by` and every filter key against [`valid_tag_key`].
    fn validate(&self) -> Result<ValidatedMonitor, ApiError> {
        let name = self.name.trim().to_string();
        let metric_name = self.metric_name.trim().to_string();
        if name.is_empty() {
            return Err(ApiError::BadRequest("name must not be empty".to_string()));
        }
        if name.len() > NAME_MAX_LEN {
            return Err(ApiError::BadRequest(format!(
                "name exceeds {NAME_MAX_LEN} chars"
            )));
        }
        if metric_name.is_empty() {
            return Err(ApiError::BadRequest(
                "metric_name must not be empty".to_string(),
            ));
        }

        // Aggregate allowlist — canonicalize via MetricAgg::from_str.
        let agg = MetricAgg::from_str(&self.agg)
            .ok_or_else(|| ApiError::BadRequest(format!("unknown agg: {}", self.agg)))?
            .as_str()
            .to_string();

        // service_name: promoted-column scope (NAN-1564). Empty/whitespace -> None
        // (fleet-wide). Compared RAW against the `service_name` column, so no tag-key
        // validation applies; escaping happens in the SQL builder.
        let service_name = self
            .service_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // group_by: empty -> None; otherwise must be a valid tag key.
        let group_by = match self.group_by.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(key) => {
                if !valid_tag_key(key) {
                    return Err(ApiError::BadRequest(format!(
                        "invalid group_by key: {key}"
                    )));
                }
                Some(key.to_string())
            }
        };

        if self.filters.len() > MAX_FILTERS {
            return Err(ApiError::BadRequest(format!(
                "at most {MAX_FILTERS} filters allowed"
            )));
        }
        let mut filters = Vec::with_capacity(self.filters.len());
        for f in &self.filters {
            if !valid_tag_key(&f.key) {
                return Err(ApiError::BadRequest(format!(
                    "invalid filter key: {}",
                    f.key
                )));
            }
            filters.push(MonitorTagFilter {
                key: f.key.clone(),
                value: f.value.clone(),
            });
        }

        if !self.threshold.is_finite() {
            return Err(ApiError::BadRequest(
                "threshold must be a finite number".to_string(),
            ));
        }
        if !(1..=WINDOW_SECS_MAX).contains(&self.window_secs) {
            return Err(ApiError::BadRequest(format!(
                "window_secs must be in 1..={WINDOW_SECS_MAX}"
            )));
        }
        if !(EVAL_INTERVAL_MIN..=EVAL_INTERVAL_MAX).contains(&self.eval_interval_secs) {
            return Err(ApiError::BadRequest(format!(
                "eval_interval_secs must be in {EVAL_INTERVAL_MIN}..={EVAL_INTERVAL_MAX}"
            )));
        }
        // O16 (NAN-1721): validated together, not just independently — a window
        // shorter than the eval cadence leaves permanent blind spots. Each
        // evaluation only inspects the trailing `window_secs`, so
        // `eval_interval_secs - window_secs` of every interval is never examined
        // (e.g. window=60s, interval=3600s → 59 min/hour unseen). Require the
        // window to cover at least one full cadence. Enforced on create AND
        // update (both call `validate`).
        if self.window_secs < self.eval_interval_secs {
            return Err(ApiError::BadRequest(format!(
                "window_secs ({}) must be >= eval_interval_secs ({}): a shorter window leaves gaps between evaluations",
                self.window_secs, self.eval_interval_secs
            )));
        }

        Ok(ValidatedMonitor {
            name,
            metric_name,
            agg,
            service_name,
            group_by,
            filters,
        })
    }
}

fn map_repo_err(e: MetricMonitorRepositoryError) -> ApiError {
    match e {
        MetricMonitorRepositoryError::NotFound(_) => {
            ApiError::NotFound("Metric monitor not found".to_string())
        }
        MetricMonitorRepositoryError::Invalid(msg) => ApiError::BadRequest(msg),
        MetricMonitorRepositoryError::DatabaseError(db) => ApiError::DatabaseError(db.to_string()),
    }
}

/// Evaluate enabled metric monitors live against `nanostore`'s native `OtelStore` (NAN-6022,
/// tenant-scoped in NAN-6063 / W10-P0-2), zero ClickHouse calls. Mirrors the persisted evaluation
/// summary + bounded series sample contract served by `GET /api/observability/metric-monitors`.
pub(crate) async fn evaluate_monitors_nano_ocsf(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    monitors: &[MetricMonitor],
    now: chrono::DateTime<chrono::Utc>,
    tenant_id: &str,
) -> (
    Vec<MetricMonitorEvaluationSummary>,
    Vec<MetricMonitorEvaluation>,
) {
    use futures::stream::{self, StreamExt};

    let proxy_target = crate::handlers::observability_search_proxy::resolve_otel_search_proxy(nano);
    let enabled: Vec<(usize, MetricMonitor)> = monitors
        .iter()
        .enumerate()
        .filter(|(_, m)| m.enabled)
        .map(|(idx, m)| (idx, m.clone()))
        .collect();

    let mut outcomes: Vec<(usize, MetricMonitorEvaluationSummary, Vec<MetricMonitorEvaluation>)> =
        stream::iter(enabled)
            .map(|(idx, monitor)| {
                let proxy_target = proxy_target.as_ref();
                async move {
                    let eval_res = if let Some((base_url, token)) = proxy_target {
                        crate::handlers::observability_search_proxy::proxy_evaluate_metric_monitor(
                            base_url,
                            token,
                            Some(tenant_id),
                            monitor.clone(),
                            now,
                            false,
                        )
                        .await
                        .map_err(|e| e.to_string())
                    } else {
                        nano.otel_evaluate_metric_monitor_for_tenant(Some(tenant_id), &monitor, now)
                            .await
                            .map_err(|e| e.to_string())
                    };
                    match eval_res {
                        Ok((summary, rows)) => Some((idx, summary, rows)),
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                monitor_id = %monitor.id,
                                metric_name = %monitor.metric_name,
                                tenant_id = %tenant_id,
                                "Native OTel metric-monitor evaluation failed"
                            );
                            None
                        }
                    }
                }
            })
            .buffer_unordered(8)
            .filter_map(|item| async move { item })
            .collect()
            .await;

    // Restore deterministic input order before assembling `evaluations`, then sort `summaries`
    // by `monitor_id` so concurrent evaluation produces identical responses to sequential evaluation.
    outcomes.sort_by_key(|(idx, _, _)| *idx);
    let mut summaries = Vec::with_capacity(outcomes.len());
    let mut evaluations = Vec::new();
    for (_, summary, rows) in outcomes {
        summaries.push(summary);
        evaluations.extend(rows);
    }
    summaries.sort_by_key(|s| s.monitor_id);
    (summaries, evaluations)
}

/// List all metric monitors.
#[utoipa::path(
    get,
    path = "/api/observability/metric-monitors",
    tag = "observability",
    responses(
        (status = 200, description = "Metric monitor definitions", body = ListMetricMonitorsResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_metric_monitors(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<ListMetricMonitorsResponse>, ApiError> {
    ensure_permission(&auth, permissions::SEARCH_VIEW)?;

    let repo = MetricMonitorRepository::new(state.pool.clone());
    let monitors = repo.list().await.map_err(map_repo_err)?;
    // Evaluation values are metric data: only for principals allowed to run
    // searches (NAN-2083), and a state-read failure never fails the list.
    let (evaluation_summaries, evaluations) =
        if check_permission(&auth, permissions::SEARCH_EXECUTE).is_ok() {
            if let Some(ref nano) = state.nano_ocsf {
                // Carbon-28 P1-4: persisted monitor state is evaluated globally; when the
                // caller has an explicit tenant or source deny scope, skip the unscoped cache
                // and evaluate live against the tenant-scoped OtelStore.
                let explicit_tenant = auth.explicit_tenant_id();
                let caller_restricted =
                    explicit_tenant.is_some() || auth.effective_viewer_scope().is_restricted();
                let (mut summaries, mut sample) = if caller_restricted {
                    (Vec::new(), Vec::new())
                } else {
                    match list_current_metric_monitor_state(&state.pool).await {
                        Ok(pair) => pair,
                        Err(e) => {
                            tracing::debug!(
                                error = %e,
                                "Persisted metric-monitor state unavailable; evaluating live via OtelStore"
                            );
                            (Vec::new(), Vec::new())
                        }
                    }
                };
                let fresh_ids: std::collections::HashSet<uuid::Uuid> =
                    summaries.iter().map(|s| s.monitor_id).collect();
                let missing: Vec<MetricMonitor> = monitors
                    .iter()
                    .filter(|m| m.enabled && !fresh_ids.contains(&m.id))
                    .cloned()
                    .collect();
                if !missing.is_empty() {
                    let tenant_id = crate::handlers::parsers_forge::try_derive_tenant_id(&auth)?;
                    let (live_summaries, live_evals) = evaluate_monitors_nano_ocsf(
                        nano,
                        &missing,
                        chrono::Utc::now(),
                        &tenant_id,
                    )
                    .await;
                    summaries.extend(live_summaries);
                    sample.extend(live_evals);
                    summaries.sort_by_key(|s| s.monitor_id);
                }
                (Some(summaries), Some(sample))
            } else {
                match list_current_metric_monitor_state(&state.pool).await {
                    Ok((summaries, sample)) => (Some(summaries), Some(sample)),
                    Err(e) => {
                        tracing::warn!(error = %e, "Metric-monitor evaluation state unavailable");
                        (None, None)
                    }
                }
            }
        } else {
            (None, None)
        };
    Ok(Json(ListMetricMonitorsResponse { monitors, evaluation_summaries, evaluations }))
}

/// Create a new metric monitor.
#[utoipa::path(
    post,
    path = "/api/observability/metric-monitors",
    tag = "observability",
    request_body = MetricMonitorRequest,
    responses(
        (status = 201, description = "Metric monitor created", body = MetricMonitor),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn create_metric_monitor(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<MetricMonitorRequest>,
) -> Result<(StatusCode, Json<MetricMonitor>), ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let v = req.validate()?;

    let repo = MetricMonitorRepository::new(state.pool.clone());

    // NAN-1544: tier-cap the number of metric monitors before insert.
    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let tier_limits = tier_settings.get_tier_limits().await?;
    if tier_limits.is_enforced() {
        let current = repo.list().await.map_err(map_repo_err)?.len() as u32;
        nanosiem_core::check_limit(
            "metric monitors",
            current,
            tier_limits.max_metric_monitors,
            tier_limits.tier,
            "Upgrade your plan for more metric monitors.",
        )?;
    }

    let monitor = repo
        .create(
            &v.name,
            &v.metric_name,
            &v.agg,
            v.service_name.as_deref(),
            v.group_by.as_deref(),
            &v.filters,
            req.comparator,
            req.threshold,
            req.window_secs,
            req.eval_interval_secs,
            req.enabled,
            Some(auth.user_id()),
        )
        .await
        .map_err(map_repo_err)?;

    Ok((StatusCode::CREATED, Json(monitor)))
}

/// Update an existing metric monitor.
#[utoipa::path(
    put,
    path = "/api/observability/metric-monitors/{id}",
    tag = "observability",
    params(("id" = String, Path, description = "Monitor typeid (mon_<base32>) or bare UUID")),
    request_body = MetricMonitorRequest,
    responses(
        (status = 200, description = "Metric monitor updated", body = MetricMonitor),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Monitor not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_metric_monitor(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
    Json(req): Json<MetricMonitorRequest>,
) -> Result<Json<MetricMonitor>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let v = req.validate()?;

    let repo = MetricMonitorRepository::new(state.pool.clone());
    let monitor = repo
        .update(
            *id,
            &v.name,
            &v.metric_name,
            &v.agg,
            v.service_name.as_deref(),
            v.group_by.as_deref(),
            &v.filters,
            req.comparator,
            req.threshold,
            req.window_secs,
            req.eval_interval_secs,
            req.enabled,
        )
        .await
        .map_err(map_repo_err)?;

    Ok(Json(monitor))
}

/// Delete a metric monitor.
#[utoipa::path(
    delete,
    path = "/api/observability/metric-monitors/{id}",
    tag = "observability",
    params(("id" = String, Path, description = "Monitor typeid (mon_<base32>) or bare UUID")),
    responses(
        (status = 204, description = "Monitor deleted"),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Monitor not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn delete_metric_monitor(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<StatusCode, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let repo = MetricMonitorRepository::new(state.pool.clone());
    let deleted = repo.delete(*id).await.map_err(map_repo_err)?;
    if !deleted {
        return Err(ApiError::NotFound("Metric monitor not found".to_string()));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_metric_monitors,
        create_metric_monitor,
        update_metric_monitor,
        delete_metric_monitor
    ),
    components(schemas(
        ListMetricMonitorsResponse,
        MetricMonitorEvaluation,
        MetricMonitorEvaluationSummary,
        MetricMonitorRequest,
        MetricMonitor,
        MonitorComparator,
        MonitorTagFilter
    ))
)]
pub struct ObservabilityMetricMonitorsApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use nano_spool::storage::otel_store::OtelMetricPoint;
    use serde_json::json;
    use std::sync::Arc;
    use uuid::Uuid;

    #[tokio::test]
    async fn nano_ocsf_metric_monitors_evaluate_live_with_zero_clickhouse() {
        let dir = std::env::temp_dir().join(format!("nano_metric_mon_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts_ms = (now - Duration::seconds(30)).timestamp_millis();

        let mk_pt = |host: &str, val: f64| OtelMetricPoint {
            metric_name: "system.cpu.utilization".to_string(),
            metric_type: "gauge".to_string(),
            service_name: "checkout".to_string(),
            host_name: Some(host.to_string()),
            timestamp_ms: ts_ms,
            value_f64: val,
            count: 1,
            sum: val,
            unit: "1".to_string(),
            attributes: json!({ "env": "prod" }).as_object().cloned().unwrap(),
            resource_attributes: json!({ "host.name": host }).as_object().cloned().unwrap(),
            aggregation_temporality: 0,
            bucket_counts: Vec::new(),
            explicit_bounds: Vec::new(),
            tenant_id: "default".to_string(),
        };

        let otel = nano_spool::storage::otel_store::OtelStore::open_under_data_dir(&dir).unwrap();
        otel.append_metrics(vec![mk_pt("node-hot", 0.95), mk_pt("node-cool", 0.35)])
            .unwrap();
        drop(otel);
        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());

        let breaching_mon = MetricMonitor {
            id: Uuid::now_v7(),
            name: "High CPU by host".to_string(),
            metric_name: "system.cpu.utilization".to_string(),
            agg: "avg".to_string(),
            service_name: Some("checkout".to_string()),
            group_by: Some("host.name".to_string()),
            filters: vec![MonitorTagFilter {
                key: "env".to_string(),
                value: "prod".to_string(),
            }],
            comparator: MonitorComparator::Gt,
            threshold: 0.80,
            window_secs: 300,
            eval_interval_secs: 60,
            enabled: true,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        let nodata_mon = MetricMonitor {
            id: Uuid::now_v7(),
            name: "Silent metric".to_string(),
            metric_name: "nonexistent.metric".to_string(),
            agg: "avg".to_string(),
            service_name: None,
            group_by: None,
            filters: Vec::new(),
            comparator: MonitorComparator::Lt,
            threshold: 1.0,
            window_secs: 300,
            eval_interval_secs: 60,
            enabled: true,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        let disabled_mon = MetricMonitor {
            id: Uuid::now_v7(),
            name: "Disabled monitor".to_string(),
            enabled: false,
            ..breaching_mon.clone()
        };

        let (summaries, evals) = evaluate_monitors_nano_ocsf(
            &nano,
            &[breaching_mon.clone(), nodata_mon.clone(), disabled_mon],
            now,
            "default",
        )
        .await;

        assert_eq!(summaries.len(), 2);
        let cpu_sum = summaries
            .iter()
            .find(|s| s.monitor_id == breaching_mon.id)
            .unwrap();
        assert_eq!(cpu_sum.series, 2);
        assert_eq!(cpu_sum.breaching, 1);
        assert_eq!(cpu_sum.no_data, 0);

        let cpu_evals: Vec<&MetricMonitorEvaluation> = evals
            .iter()
            .filter(|e| e.monitor_id == breaching_mon.id)
            .collect();
        assert_eq!(cpu_evals.len(), 2);
        assert_eq!(cpu_evals[0].series_key, "node-hot");
        assert!(cpu_evals[0].breaching);
        assert_eq!(cpu_evals[1].series_key, "node-cool");
        assert!(!cpu_evals[1].breaching);

        // No-data monitor never breaches an `lt` threshold (O13).
        let nd_sum = summaries
            .iter()
            .find(|s| s.monitor_id == nodata_mon.id)
            .unwrap();
        assert_eq!(nd_sum.breaching, 0);
        assert_eq!(nd_sum.no_data, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nano_ocsf_metric_monitors_enforce_strict_tenant_isolation() {
        let dir = std::env::temp_dir().join(format!("nano_metric_mon_tenant_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts_ms = (now - Duration::seconds(20)).timestamp_millis();

        let mk_pt = |tenant: &str, host: &str, val: f64| OtelMetricPoint {
            metric_name: "system.cpu.utilization".to_string(),
            metric_type: "gauge".to_string(),
            service_name: "checkout".to_string(),
            host_name: Some(host.to_string()),
            timestamp_ms: ts_ms,
            value_f64: val,
            count: 1,
            sum: val,
            unit: "1".to_string(),
            attributes: serde_json::Map::new(),
            resource_attributes: json!({ "host.name": host }).as_object().cloned().unwrap(),
            aggregation_temporality: 0,
            bucket_counts: Vec::new(),
            explicit_bounds: Vec::new(),
            tenant_id: tenant.to_string(),
        };

        let otel = nano_spool::storage::otel_store::OtelStore::open_under_data_dir(&dir).unwrap();
        otel.append_metrics(vec![
            mk_pt("tenant-alpha", "alpha-hot", 0.96),
            mk_pt("tenant-beta", "beta-cool", 0.25),
        ])
        .unwrap();
        drop(otel);
        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());

        let monitor = MetricMonitor {
            id: Uuid::now_v7(),
            name: "Tenant CPU".to_string(),
            metric_name: "system.cpu.utilization".to_string(),
            agg: "avg".to_string(),
            service_name: Some("checkout".to_string()),
            group_by: Some("host.name".to_string()),
            filters: Vec::new(),
            comparator: MonitorComparator::Gt,
            threshold: 0.80,
            window_secs: 300,
            eval_interval_secs: 60,
            enabled: true,
            created_by: None,
            created_at: now,
            updated_at: now,
        };

        let (alpha_sums, alpha_evals) =
            evaluate_monitors_nano_ocsf(&nano, &[monitor.clone()], now, "tenant-alpha").await;
        assert_eq!(alpha_sums[0].series, 1);
        assert_eq!(alpha_sums[0].breaching, 1);
        assert_eq!(alpha_evals.len(), 1);
        assert_eq!(alpha_evals[0].series_key, "alpha-hot");

        let (beta_sums, beta_evals) =
            evaluate_monitors_nano_ocsf(&nano, &[monitor.clone()], now, "tenant-beta").await;
        assert_eq!(beta_sums[0].series, 1);
        assert_eq!(beta_sums[0].breaching, 0);
        assert_eq!(beta_evals.len(), 1);
        assert_eq!(beta_evals[0].series_key, "beta-cool");

        let (gamma_sums, _) =
            evaluate_monitors_nano_ocsf(&nano, &[monitor], now, "tenant-gamma").await;
        assert_eq!(gamma_sums[0].breaching, 0);
        assert_eq!(gamma_sums[0].no_data, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nano_ocsf_metric_monitors_concurrent_eval_preserves_deterministic_order() {
        let dir = std::env::temp_dir().join(format!("nano_metric_mon_order_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts_ms = (now - Duration::seconds(15)).timestamp_millis();

        let mut points = Vec::new();
        let mut monitors = Vec::new();
        for i in 0..12usize {
            let metric_name = format!("svc.latency.m{i:02}");
            let host = format!("host-{i:02}");
            points.push(OtelMetricPoint {
                metric_name: metric_name.clone(),
                metric_type: "gauge".to_string(),
                service_name: "edge".to_string(),
                host_name: Some(host.clone()),
                timestamp_ms: ts_ms,
                value_f64: (i as f64) * 10.0,
                count: 1,
                sum: (i as f64) * 10.0,
                unit: "ms".to_string(),
                attributes: serde_json::Map::new(),
                resource_attributes: json!({ "host.name": host }).as_object().cloned().unwrap(),
                aggregation_temporality: 0,
                bucket_counts: Vec::new(),
                explicit_bounds: Vec::new(),
                tenant_id: "default".to_string(),
            });
            monitors.push(MetricMonitor {
                id: Uuid::from_u128((100 - i) as u128),
                name: format!("Monitor {i:02}"),
                metric_name,
                agg: "avg".to_string(),
                service_name: Some("edge".to_string()),
                group_by: Some("host.name".to_string()),
                filters: Vec::new(),
                comparator: MonitorComparator::Gt,
                threshold: 50.0,
                window_secs: 300,
                eval_interval_secs: 60,
                enabled: i % 5 != 4,
                created_by: None,
                created_at: now,
                updated_at: now,
            });
        }

        let otel = nano_spool::storage::otel_store::OtelStore::open_under_data_dir(&dir).unwrap();
        otel.append_metrics(points).unwrap();
        drop(otel);
        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());

        let (summaries, evals) =
            evaluate_monitors_nano_ocsf(&nano, &monitors, now, "default").await;

        let expected_enabled_ids: Vec<Uuid> = monitors
            .iter()
            .filter(|m| m.enabled)
            .map(|m| m.id)
            .collect();
        let actual_eval_ids: Vec<Uuid> = evals.iter().map(|e| e.monitor_id).collect();
        assert_eq!(
            actual_eval_ids, expected_enabled_ids,
            "concurrent monitor evaluation must preserve input monitor order in evaluations"
        );

        let mut expected_summary_ids = expected_enabled_ids;
        expected_summary_ids.sort();
        let actual_summary_ids: Vec<Uuid> = summaries.iter().map(|s| s.monitor_id).collect();
        assert_eq!(
            actual_summary_ids, expected_summary_ids,
            "summaries must remain sorted by monitor_id"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
