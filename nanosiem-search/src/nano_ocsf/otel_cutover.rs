// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native OpenTelemetry (OTLP) Observability & Dataset Cutover on [`NanoOcsfBackend`] (NAN-6022).
//!
//! Bridges `nano_spool::storage::otel_store::OtelStore` (`<data_dir>/otel/{spans,metrics}`)
//! into:
//! 1. All `nanosiem-search` `/api/search/{trace,traces,services,infra/hosts,rum,metrics/*}` handlers
//!    with 100% JSON contract parity and ZERO ClickHouse/Tempo/Prometheus calls.
//! 2. Interactive nPL searches on `dataset=spans` and `dataset=metrics` (full filter + pipe
//!    pipeline execution via `super::pipes`).
//! 3. `nanosiem-api` metric monitors (`otel_evaluate_metric_monitor`) and service-detail security
//!    signals (`otel_service_security_signals` correlating `OtelStore` service hosts/IPs against
//!    OCSF `class_uid = 2004` detection findings in `LiveOcsfStore` with fail-closed `ScopeSet`
//!    RBAC).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Duration, Utc};
use nano_spool::query::{optimize_plan, NplPlan, PipeStage, SortKey};
use nano_spool::storage::otel_store::{
    format_ms_rfc3339, format_ns_rfc3339, is_ip_entity, normalize_otel_tenant,
    OtelInfraHostsQuery, OtelMetricAgg, OtelMetricPoint, OtelMetricSeriesQuery, OtelRumQuery,
    OtelServicesQuery, OtelServicesSort, OtelSpanRecord, OtelTagFilter, OtelTraceListQuery,
    DEFAULT_SERVICE_ENTITY_CAP,
};
use nano_spool::storage::SegmentReader;
use nano_spool::types::{CmpOp, FilterExpr};
use nanosiem_core::search::external_executor::hidden_rules_for_scope;
use nanosiem_core::auth::{deny_bind_values, ScopeSet};
use nanosiem_core::observability::eval::metric_breach;
use nanosiem_core::observability::evaluation_state::{
    MetricMonitorEvaluation, MetricMonitorEvaluationSummary, MONITOR_LIFECYCLE_SERIES_CAP,
    MONITOR_SERIES_SAMPLE,
};
use nanosiem_core::observability::MetricMonitor;
use nanosiem_core::query::{
    metric_names_window_start, InfraHostsFilters, MetricAgg, MetricQuery, RumFilters,
    ServicesOverviewFilters, ServicesSort, TimeRange, TraceListFilters, METRIC_NAMES_CAP,
    SERVICE_ENTITY_CAP,
};
use nanosiem_core::search::{DisplayType, FieldStatistics, QueryWarningOutput};
use nanosiem_core::{SearchRequest, SearchResponse};
use serde_json::{json, Map, Value};

use super::adapter::resolve_time_range_ms;
use super::backend::NanoOcsfBackend;
use super::pipes::{
    eval_condition_mask, execute_post_pipeline, finalize_post_pipeline_row_for_ui, PostPipeContext,
    PostPipeStage,
};
use crate::error::SearchError;

const OTEL_DATASET_SCAN_CAP: usize = 50_000;
const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;
const SERVICE_SIGNALS_SCAN_CAP: usize = 50_000;

/// Resolve the fail-closed effective OTLP tenant identifier for `OtelStore::*_for_tenant` calls
/// (NEW-P1-1, P1-6 residual).
///
/// Precedence:
/// 1. Explicit caller tenant ID (if non-empty)
/// 2. `rbac_tenant` derived from `ScopeSet` / tenant context (if non-empty)
/// 3. Deployment default tenant (`NANO_VECTOR_NATIVE_TENANT_ID` -> `NANO_TENANT_ID` ->
///    `NANO_DEFAULT_TENANT_ID` -> `NANO_ORG_ID` -> `"default"`)
/// 4. Fail-closed `"default"` — NEVER returns `None` so cross-tenant OTLP scans are impossible!
pub fn resolve_effective_otel_tenant(
    explicit_tenant: Option<&str>,
    rbac_tenant: Option<&str>,
) -> String {
    if let Some(t) = explicit_tenant.map(str::trim).filter(|s| !s.is_empty()) {
        return normalize_otel_tenant(t);
    }
    if let Some(t) = rbac_tenant.map(str::trim).filter(|s| !s.is_empty()) {
        return normalize_otel_tenant(t);
    }
    crate::middleware::resolve_default_tenant_id()
}

impl NanoOcsfBackend {
    // ========================================================================
    // 1. Trace Waterfall & Recent Traces
    // ========================================================================

    /// Fetch every span of `trace_id` ordered by `(start_time ASC, span_id ASC)` from `OtelStore`
    /// scoped fail-closed to the effective tenant (`"default"` when single-tenant/unscoped).
    pub async fn otel_get_trace(
        self: &Arc<Self>,
        trace_id: &str,
        cap: usize,
    ) -> Result<(Vec<Value>, bool), SearchError> {
        self.otel_get_trace_for_tenant(None, trace_id, cap).await
    }

    /// Tenant-scoped trace waterfall fetch (`OtelStore::get_trace_for_tenant`).
    pub async fn otel_get_trace_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        trace_id: &str,
        cap: usize,
    ) -> Result<(Vec<Value>, bool), SearchError> {
        let this = Arc::clone(self);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let tid = trace_id.to_string();
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                return Ok((Vec::new(), false));
            };
            let (spans, truncated) = store
                .get_trace_for_tenant(Some(tenant.as_str()), &tid, cap)
                .map_err(|e| SearchError::QueryError(format!("otel get_trace failed: {e}")))?;
            let rows = spans.into_iter().map(span_into_waterfall_json).collect();
            Ok((rows, truncated))
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("otel get_trace worker failed: {e}")))?
    }

    /// List recent traces over `time_range` for `GET /api/search/traces` scoped fail-closed
    /// to the effective tenant.
    pub async fn otel_list_traces(
        self: &Arc<Self>,
        time_range: &TimeRange,
        filters: &TraceListFilters<'_>,
    ) -> Result<Vec<Value>, SearchError> {
        self.otel_list_traces_for_tenant(None, time_range, filters)
            .await
    }

    /// Tenant-scoped recent traces list (`OtelStore::list_traces_for_tenant`).
    pub async fn otel_list_traces_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        time_range: &TimeRange,
        filters: &TraceListFilters<'_>,
    ) -> Result<Vec<Value>, SearchError> {
        let this = Arc::clone(self);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let query = OtelTraceListQuery {
            start_ns: dt_to_ns(&time_range.start),
            end_ns: dt_to_ns(&time_range.end),
            service: filters.service.map(str::to_string),
            errors_only: filters.errors_only,
            min_duration_ns: filters.min_duration_ns,
            limit: filters.limit,
            before_ns: filters.before.as_ref().map(dt_to_ns),
        };
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                return Ok(Vec::new());
            };
            let traces = store
                .list_traces_for_tenant(Some(tenant.as_str()), &query)
                .map_err(|e| SearchError::QueryError(format!("otel list_traces failed: {e}")))?;
            let rows = traces
                .into_iter()
                .map(|t| {
                    json!({
                        "trace_id": t.trace_id,
                        "root_service": t.root_service,
                        "root_name": t.root_name,
                        "span_count": t.span_count,
                        "error_count": t.error_count,
                        "duration_ns": t.duration_ns,
                        "start_time": format_ns_rfc3339(t.start_time_ns),
                    })
                })
                .collect();
            Ok(rows)
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("otel list_traces worker failed: {e}")))?
    }

    // ========================================================================
    // 2. Services Overview & Service Detail
    // ========================================================================

    /// Per-service RED overview + sparklines for `GET /api/search/services` scoped fail-closed
    /// to the effective tenant.
    pub async fn otel_services_overview(
        self: &Arc<Self>,
        time_range: &TimeRange,
        sparkline_step_secs: u64,
        filters: &ServicesOverviewFilters<'_>,
        health_filter: Option<&str>,
        offset: u32,
        limit: Option<u32>,
    ) -> Result<(Vec<Value>, usize), SearchError> {
        self.otel_services_overview_for_tenant(
            None,
            time_range,
            sparkline_step_secs,
            filters,
            health_filter,
            offset,
            limit,
        )
        .await
    }

    /// Tenant-scoped services overview (`OtelStore::services_overview_for_tenant`).
    #[allow(clippy::too_many_arguments)]
    pub async fn otel_services_overview_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        time_range: &TimeRange,
        sparkline_step_secs: u64,
        filters: &ServicesOverviewFilters<'_>,
        health_filter: Option<&str>,
        offset: u32,
        limit: Option<u32>,
    ) -> Result<(Vec<Value>, usize), SearchError> {
        let this = Arc::clone(self);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let sort = match filters.sort.unwrap_or_default() {
            ServicesSort::Rate => OtelServicesSort::Rate,
            ServicesSort::P95 => OtelServicesSort::P95,
            ServicesSort::Name => OtelServicesSort::Name,
            ServicesSort::ErrorRate => OtelServicesSort::ErrorRate,
        };
        let query = OtelServicesQuery {
            start_ns: dt_to_ns(&time_range.start),
            end_ns: dt_to_ns(&time_range.end),
            sparkline_step_secs: sparkline_step_secs.max(1),
            q: filters.q.map(str::to_string),
            health: health_filter.map(str::to_string),
            sort,
            offset,
            limit,
        };
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                return Ok((Vec::new(), 0));
            };
            let (rows, total) = store
                .services_overview_for_tenant(Some(tenant.as_str()), &query)
                .map_err(|e| SearchError::QueryError(format!("otel services_overview failed: {e}")))?;
            let json_rows = rows
                .into_iter()
                .map(|r| {
                    let sparkline: Vec<Value> = r
                        .sparkline
                        .into_iter()
                        .enumerate()
                        .map(|(idx, pt)| {
                            let err_rate = r
                                .error_sparkline
                                .get(idx)
                                .map(|p| p.value)
                                .unwrap_or(0.0);
                            let p95 = r.p95_sparkline.get(idx).map(|p| p.value).unwrap_or(0.0);
                            json!({
                                "t": format_ms_rfc3339(pt.timestamp_ms),
                                "v": pt.value,
                                "error_rate": err_rate,
                                "p95_ms": p95,
                            })
                        })
                        .collect();
                    json!({
                        "service": r.service,
                        "request_count": r.request_count,
                        "rate_per_sec": r.rate_per_sec,
                        "error_rate": r.error_rate,
                        "p50_ms": r.p50_ms,
                        "p95_ms": r.p95_ms,
                        "p99_ms": r.p99_ms,
                        "health": r.health,
                        "sparkline": sparkline,
                    })
                })
                .collect();
            Ok((json_rows, total))
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("otel services_overview worker failed: {e}"))
        })?
    }

    /// Service detail drill-in (`red`, `endpoints`, `exemplars`) for `GET /api/search/services/{service}`
    /// scoped fail-closed to the effective tenant.
    pub async fn otel_service_detail(
        self: &Arc<Self>,
        service: &str,
        time_range: &TimeRange,
        red_step_secs: u64,
        exemplar_limit: Option<u32>,
    ) -> Result<Value, SearchError> {
        self.otel_service_detail_for_tenant(None, service, time_range, red_step_secs, exemplar_limit)
            .await
    }

    /// Tenant-scoped service detail drill-in (`OtelStore::service_detail_for_tenant`).
    pub async fn otel_service_detail_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        service: &str,
        time_range: &TimeRange,
        red_step_secs: u64,
        exemplar_limit: Option<u32>,
    ) -> Result<Value, SearchError> {
        let this = Arc::clone(self);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let svc = service.to_string();
        let start_ns = dt_to_ns(&time_range.start);
        let end_ns = dt_to_ns(&time_range.end);
        let step = red_step_secs.max(1);
        let ex_limit = exemplar_limit.unwrap_or(20);
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                return Ok(json!({
                    "service": svc,
                    "red": { "rate": [], "errors": [], "latency": [] },
                    "endpoints": [],
                    "exemplars": [],
                }));
            };
            let detail = store
                .service_detail_for_tenant(
                    Some(tenant.as_str()),
                    &svc,
                    start_ns,
                    end_ns,
                    step,
                    ex_limit,
                )
                .map_err(|e| SearchError::QueryError(format!("otel service_detail failed: {e}")))?;
            let rate: Vec<Value> = detail
                .rate
                .into_iter()
                .map(|pt| json!({ "t": format_ms_rfc3339(pt.timestamp_ms), "v": pt.value }))
                .collect();
            let errors: Vec<Value> = detail
                .errors
                .into_iter()
                .map(|pt| json!({ "t": format_ms_rfc3339(pt.timestamp_ms), "v": pt.value }))
                .collect();
            let latency: Vec<Value> = detail
                .latency
                .into_iter()
                .map(|pt| {
                    json!({
                        "t": format_ms_rfc3339(pt.timestamp_ms),
                        "p50": pt.p50,
                        "p95": pt.p95,
                        "p99": pt.p99,
                    })
                })
                .collect();
            let endpoints: Vec<Value> = detail
                .endpoints
                .into_iter()
                .map(|ep| {
                    json!({
                        "span_name": ep.span_name,
                        "request_count": ep.request_count,
                        "error_rate": ep.error_rate,
                        "p95_ms": ep.p95_ms,
                    })
                })
                .collect();
            let exemplars: Vec<Value> = detail
                .exemplars
                .into_iter()
                .map(|ex| {
                    json!({
                        "trace_id": ex.trace_id,
                        "duration_ms": ex.duration_ms,
                        "error": ex.error,
                        "start_time": format_ns_rfc3339(ex.start_time_ns),
                        "span_name": ex.span_name,
                    })
                })
                .collect();
            Ok(json!({
                "service": detail.service,
                "red": {
                    "rate": rate,
                    "errors": errors,
                    "latency": latency,
                },
                "endpoints": endpoints,
                "exemplars": exemplars,
            }))
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("otel service_detail worker failed: {e}"))
        })?
    }

    // ========================================================================
    // 3. Infra Hosts & RUM Summary
    // ========================================================================

    /// Infrastructure hosts inventory for `GET /api/search/infra/hosts` scoped fail-closed
    /// to the effective tenant.
    pub async fn otel_infra_hosts(
        self: &Arc<Self>,
        time_range: &TimeRange,
        filters: &InfraHostsFilters<'_>,
        status_filter: Option<&str>,
        offset: u32,
        limit: Option<u32>,
    ) -> Result<(Vec<Value>, usize), SearchError> {
        self.otel_infra_hosts_for_tenant(None, time_range, filters, status_filter, offset, limit)
            .await
    }

    /// Tenant-scoped infrastructure hosts inventory (`OtelStore::infra_hosts_for_tenant`).
    #[allow(clippy::too_many_arguments)]
    pub async fn otel_infra_hosts_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        time_range: &TimeRange,
        filters: &InfraHostsFilters<'_>,
        status_filter: Option<&str>,
        offset: u32,
        limit: Option<u32>,
    ) -> Result<(Vec<Value>, usize), SearchError> {
        let this = Arc::clone(self);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let query = OtelInfraHostsQuery {
            start_ms: time_range.start.timestamp_millis(),
            end_ms: time_range.end.timestamp_millis(),
            q: filters.q.map(str::to_string),
            group: filters.group.map(str::to_string),
            env: filters.env.map(str::to_string),
            status: status_filter.map(str::to_string),
            offset,
            limit,
        };
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                return Ok((Vec::new(), 0));
            };
            let (rows, total) = store
                .infra_hosts_for_tenant(Some(tenant.as_str()), &query)
                .map_err(|e| SearchError::QueryError(format!("otel infra_hosts failed: {e}")))?;
            let json_rows = rows
                .into_iter()
                .map(|h| {
                    json!({
                        "host": h.host,
                        "group": h.group,
                        "cpu_pct": h.cpu_pct,
                        "mem_pct": h.mem_pct,
                        "load": h.load,
                        "net_bytes_per_sec": h.net_bytes_per_sec,
                        "kind": h.kind,
                        "node_name": h.node_name,
                        "pod_name": h.pod_name,
                        "namespace": h.namespace,
                        "workload": h.workload,
                        "phase": h.phase,
                        "cluster": h.cluster,
                        "region": h.region,
                        "instance_type": h.instance_type,
                        "cpu_cores": h.cpu_cores,
                        "mem_bytes": h.mem_bytes,
                        "restarts": h.restarts,
                        "status": h.status,
                    })
                })
                .collect();
            Ok((json_rows, total))
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("otel infra_hosts worker failed: {e}")))?
    }

    /// Real User Monitoring summary for `GET /api/search/rum` scoped fail-closed
    /// to the effective tenant.
    pub async fn otel_rum_summary(
        self: &Arc<Self>,
        time_range: &TimeRange,
        series_step_secs: u64,
        filters: &RumFilters<'_>,
    ) -> Result<Value, SearchError> {
        self.otel_rum_summary_for_tenant(None, time_range, series_step_secs, filters)
            .await
    }

    /// Tenant-scoped Real User Monitoring summary (`OtelStore::rum_summary_for_tenant`).
    pub async fn otel_rum_summary_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        time_range: &TimeRange,
        series_step_secs: u64,
        filters: &RumFilters<'_>,
    ) -> Result<Value, SearchError> {
        let this = Arc::clone(self);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let query = OtelRumQuery {
            start_ms: time_range.start.timestamp_millis(),
            end_ms: time_range.end.timestamp_millis(),
            step_secs: series_step_secs.max(1),
            page: filters.page.map(str::to_string),
            browser: filters.browser.map(str::to_string),
            env: filters.env.map(str::to_string),
        };
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                return Ok(json!({
                    "web_vitals": { "lcp_ms": Value::Null, "inp_ms": Value::Null, "cls": Value::Null },
                    "page_views": 0,
                    "page_views_series": [],
                    "js_errors": 0,
                    "top_pages": [],
                    "recent_errors": [],
                }));
            };
            let rum = store
                .rum_summary_for_tenant(Some(tenant.as_str()), &query)
                .map_err(|e| SearchError::QueryError(format!("otel rum_summary failed: {e}")))?;
            let page_views_series: Vec<Value> = rum
                .page_views_series
                .into_iter()
                .map(|pt| json!({ "t": format_ms_rfc3339(pt.timestamp_ms), "v": pt.value }))
                .collect();
            let top_pages: Vec<Value> = rum
                .top_pages
                .into_iter()
                .map(|tp| {
                    json!({
                        "page": tp.page,
                        "views": tp.views,
                        "lcp_ms": tp.lcp_ms,
                    })
                })
                .collect();
            let recent_errors: Vec<Value> = rum
                .recent_errors
                .into_iter()
                .map(|err| {
                    json!({
                        "message": err.message,
                        "page": err.page,
                        "ts": format_ns_rfc3339(err.timestamp_ns),
                        "user": err.user,
                        "src_ip": err.src_ip,
                        "session": err.session,
                    })
                })
                .collect();
            Ok(json!({
                "web_vitals": {
                    "lcp_ms": rum.lcp_ms,
                    "inp_ms": rum.inp_ms,
                    "cls": rum.cls,
                },
                "page_views": rum.page_views,
                "page_views_series": page_views_series,
                "js_errors": rum.js_errors,
                "top_pages": top_pages,
                "recent_errors": recent_errors,
            }))
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("otel rum_summary worker failed: {e}")))?
    }

    // ========================================================================
    // 4. Metrics Time-Series, Catalog & Tag Enumeration
    // ========================================================================

    /// Metrics-v2 time-series for `POST /api/search/metrics/timeseries` scoped fail-closed
    /// to the effective tenant.
    pub async fn otel_metric_timeseries_v2(
        self: &Arc<Self>,
        query: &MetricQuery<'_>,
        time_range: &TimeRange,
    ) -> Result<Vec<Value>, SearchError> {
        self.otel_metric_timeseries_v2_for_tenant(None, query, time_range)
            .await
    }

    /// Tenant-scoped metrics time-series (`OtelStore::query_metric_series_for_tenant`).
    pub async fn otel_metric_timeseries_v2_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        query: &MetricQuery<'_>,
        time_range: &TimeRange,
    ) -> Result<Vec<Value>, SearchError> {
        let this = Arc::clone(self);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let otel_query = OtelMetricSeriesQuery {
            metric_name: query.metric_name.to_string(),
            service_name: query.service_name.map(str::to_string),
            start_ms: time_range.start.timestamp_millis(),
            end_ms: time_range.end.timestamp_millis(),
            step_secs: query.step_secs.max(1),
            agg: map_core_metric_agg(query.agg),
            group_by: query.group_by.map(str::to_string),
            filters: query
                .filters
                .iter()
                .map(|f| OtelTagFilter {
                    key: f.key.clone(),
                    value: f.value.clone(),
                })
                .collect(),
        };
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                return Ok(Vec::new());
            };
            let series = store
                .query_metric_series_for_tenant(Some(tenant.as_str()), &otel_query)
                .map_err(|e| SearchError::QueryError(format!("otel metric_timeseries failed: {e}")))?;
            let rows = series
                .into_iter()
                .map(|s| {
                    let points: Vec<Value> = s
                        .points
                        .into_iter()
                        .map(|pt| json!({ "t": format_ms_rfc3339(pt.timestamp_ms), "v": pt.value }))
                        .collect();
                    json!({
                        "key": s.key,
                        "points": points,
                    })
                })
                .collect();
            Ok(rows)
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("otel metric_timeseries worker failed: {e}"))
        })?
    }

    /// Distinct metric names over `window_hours` for `GET /api/search/metrics/names` scoped
    /// fail-closed to the effective tenant.
    pub async fn otel_list_metric_names(
        self: &Arc<Self>,
        service_name: Option<&str>,
        window_hours: u32,
    ) -> Result<(Vec<Value>, DateTime<Utc>, bool), SearchError> {
        self.otel_list_metric_names_for_tenant(None, service_name, window_hours)
            .await
    }

    /// Tenant-scoped metric catalog listing (`OtelStore::list_metric_catalog_for_tenant`).
    pub async fn otel_list_metric_names_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        service_name: Option<&str>,
        window_hours: u32,
    ) -> Result<(Vec<Value>, DateTime<Utc>, bool), SearchError> {
        let this = Arc::clone(self);
        let now = Utc::now();
        let window_start = metric_names_window_start(now, window_hours);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let svc = service_name.map(str::to_string);
        let start_ms = window_start.timestamp_millis();
        let end_ms = now.timestamp_millis();
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                return Ok((Vec::new(), window_start, false));
            };
            let (names, partial) = store
                .list_metric_catalog_for_tenant(
                    Some(tenant.as_str()),
                    svc.as_deref(),
                    start_ms,
                    end_ms,
                    METRIC_NAMES_CAP,
                )
                .map_err(|e| SearchError::QueryError(format!("otel list_metric_names failed: {e}")))?;
            let rows: Vec<Value> = names
                .into_iter()
                .map(|m| json!({ "metric_name": m }))
                .collect();
            Ok((rows, window_start, partial))
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("otel list_metric_names worker failed: {e}"))
        })?
    }

    /// Distinct tag/attribute keys for `GET /api/search/metrics/tags` scoped fail-closed
    /// to the effective tenant.
    pub async fn otel_list_metric_tag_keys(
        self: &Arc<Self>,
        metric_name: &str,
        time_range: &TimeRange,
    ) -> Result<Vec<String>, SearchError> {
        self.otel_list_metric_tag_keys_for_tenant(None, metric_name, time_range)
            .await
    }

    /// Tenant-scoped metric tag key listing (`OtelStore::list_metric_tag_keys_for_tenant`).
    pub async fn otel_list_metric_tag_keys_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        metric_name: &str,
        time_range: &TimeRange,
    ) -> Result<Vec<String>, SearchError> {
        let this = Arc::clone(self);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let name = metric_name.to_string();
        let start_ms = time_range.start.timestamp_millis();
        let end_ms = time_range.end.timestamp_millis();
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                return Ok(Vec::new());
            };
            store
                .list_metric_tag_keys_for_tenant(Some(tenant.as_str()), &name, start_ms, end_ms, 1_000)
                .map_err(|e| SearchError::QueryError(format!("otel list_metric_tag_keys failed: {e}")))
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("otel list_metric_tag_keys worker failed: {e}"))
        })?
    }

    /// Distinct values of one tag key for `GET /api/search/metrics/tags?key=` scoped fail-closed
    /// to the effective tenant.
    pub async fn otel_list_metric_tag_values(
        self: &Arc<Self>,
        metric_name: &str,
        key: &str,
        time_range: &TimeRange,
    ) -> Result<Vec<String>, SearchError> {
        self.otel_list_metric_tag_values_for_tenant(None, metric_name, key, time_range)
            .await
    }

    /// Tenant-scoped metric tag value listing (`OtelStore::list_metric_tag_values_for_tenant`).
    pub async fn otel_list_metric_tag_values_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        metric_name: &str,
        key: &str,
        time_range: &TimeRange,
    ) -> Result<Vec<String>, SearchError> {
        let this = Arc::clone(self);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let name = metric_name.to_string();
        let tag_key = key.to_string();
        let start_ms = time_range.start.timestamp_millis();
        let end_ms = time_range.end.timestamp_millis();
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                return Ok(Vec::new());
            };
            store
                .list_metric_tag_values_for_tenant(
                    Some(tenant.as_str()),
                    &name,
                    &tag_key,
                    start_ms,
                    end_ms,
                    1_000,
                )
                .map_err(|e| {
                    SearchError::QueryError(format!("otel list_metric_tag_values failed: {e}"))
                })
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("otel list_metric_tag_values worker failed: {e}"))
        })?
    }

    // ========================================================================
    // 5. Metric Monitor Live Evaluation (nanosiem-api cutover)
    // ========================================================================

    /// Evaluate a single [`MetricMonitor`] live against `OtelStore` at `now` with zero ClickHouse
    /// calls, scoped fail-closed to the effective tenant.
    pub async fn otel_evaluate_metric_monitor(
        self: &Arc<Self>,
        monitor: &MetricMonitor,
        now: DateTime<Utc>,
    ) -> Result<(MetricMonitorEvaluationSummary, Vec<MetricMonitorEvaluation>), SearchError> {
        self.otel_evaluate_metric_monitor_for_tenant(None, monitor, now)
            .await
    }

    /// Tenant-scoped live [`MetricMonitor`] evaluation (`OtelStore::evaluate_metric_scalar_for_tenant`)
    /// returning the UI preview sample (capped at [`MONITOR_SERIES_SAMPLE`] = 100 rows) plus the
    /// complete per-monitor summary.
    pub async fn otel_evaluate_metric_monitor_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        monitor: &MetricMonitor,
        now: DateTime<Utc>,
    ) -> Result<(MetricMonitorEvaluationSummary, Vec<MetricMonitorEvaluation>), SearchError> {
        self.otel_evaluate_metric_monitor_for_tenant_with_cap(
            tenant_id,
            monitor,
            now,
            MONITOR_SERIES_SAMPLE as usize,
        )
        .await
    }

    /// Tenant-scoped live [`MetricMonitor`] evaluation for the background alert-lifecycle
    /// scheduler: capped at [`MONITOR_LIFECYCLE_SERIES_CAP`] (100,000 series, matching ClickHouse
    /// `metric_scalar_sql`) instead of the 100-row UI preview sample, so grouped monitors with
    /// >100 series never drop alerts or recoveries for series #101+.
    pub async fn otel_evaluate_metric_monitor_lifecycle_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        monitor: &MetricMonitor,
        now: DateTime<Utc>,
    ) -> Result<(MetricMonitorEvaluationSummary, Vec<MetricMonitorEvaluation>), SearchError> {
        self.otel_evaluate_metric_monitor_for_tenant_with_cap(
            tenant_id,
            monitor,
            now,
            MONITOR_LIFECYCLE_SERIES_CAP,
        )
        .await
    }

    /// Shared tenant-scoped [`MetricMonitor`] evaluation capped to `series_cap` rows.
    pub async fn otel_evaluate_metric_monitor_for_tenant_with_cap(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        monitor: &MetricMonitor,
        now: DateTime<Utc>,
        series_cap: usize,
    ) -> Result<(MetricMonitorEvaluationSummary, Vec<MetricMonitorEvaluation>), SearchError> {
        let this = Arc::clone(self);
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        let monitor = monitor.clone();
        let series_cap = series_cap.max(1);
        tokio::task::spawn_blocking(move || {
            this.maybe_sync_remote_otel();
            let Some(store) = this.otel_store_opt() else {
                let row = MetricMonitorEvaluation {
                    monitor_id: monitor.id,
                    series_key: String::new(),
                    value: None,
                    breaching: false,
                    no_data: true,
                    evaluated_at: now,
                };
                let summary = MetricMonitorEvaluationSummary {
                    monitor_id: monitor.id,
                    evaluated_at: now,
                    series: 1,
                    breaching: 0,
                    no_data: 1,
                    truncated: false,
                };
                return Ok((summary, vec![row]));
            };
            let agg = OtelMetricAgg::parse(&monitor.agg).ok_or_else(|| {
                SearchError::BadRequest(format!("unknown monitor agg: {}", monitor.agg))
            })?;
            let window_secs = i64::from(monitor.window_secs.max(1));
            let start = now - Duration::seconds(window_secs);
            let query = OtelMetricSeriesQuery {
                metric_name: monitor.metric_name.clone(),
                service_name: monitor.service_name.clone(),
                start_ms: start.timestamp_millis(),
                end_ms: now.timestamp_millis(),
                step_secs: window_secs as u64,
                agg,
                group_by: monitor.group_by.clone(),
                filters: monitor
                    .filters
                    .iter()
                    .map(|f| OtelTagFilter {
                        key: f.key.clone(),
                        value: f.value.clone(),
                    })
                    .collect(),
            };

            let raw_results = store
                .evaluate_metric_scalar_for_tenant(Some(tenant.as_str()), &query)
                .map_err(|e| SearchError::QueryError(format!("otel monitor eval failed: {e}")))?;

            let mut rows: Vec<MetricMonitorEvaluation> = if raw_results.is_empty() {
                vec![MetricMonitorEvaluation {
                    monitor_id: monitor.id,
                    series_key: String::new(),
                    value: None,
                    breaching: false,
                    no_data: true,
                    evaluated_at: now,
                }]
            } else {
                raw_results
                    .into_iter()
                    .map(|(series_key, value)| {
                        let no_data = value.is_none_or(|v| !v.is_finite());
                        let breaching = metric_breach(&monitor, value);
                        MetricMonitorEvaluation {
                            monitor_id: monitor.id,
                            series_key,
                            value: if no_data { None } else { value },
                            breaching,
                            no_data,
                            evaluated_at: now,
                        }
                    })
                    .collect()
            };

            // Breaching first, then known non-breaching, then no-data, then series_key ASC.
            rows.sort_by(|a, b| {
                b.breaching
                    .cmp(&a.breaching)
                    .then_with(|| a.no_data.cmp(&b.no_data))
                    .then_with(|| a.series_key.cmp(&b.series_key))
            });

            let series_count = rows.len() as i64;
            let breaching_count = rows.iter().filter(|r| r.breaching).count() as i64;
            let no_data_count = rows.iter().filter(|r| r.no_data).count() as i64;
            let truncated = rows.len() > series_cap;
            rows.truncate(series_cap);

            let summary = MetricMonitorEvaluationSummary {
                monitor_id: monitor.id,
                evaluated_at: now,
                series: series_count,
                breaching: breaching_count,
                no_data: no_data_count,
                truncated,
            };
            Ok((summary, rows))
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("otel monitor eval worker failed: {e}")))?
    }

    // ========================================================================
    // 6. Observability <-> Security Convergence (`service_security_signals`)
    // ========================================================================

    /// Correlate `service`'s distinct hosts & peer IPs from `OtelStore` against OCSF `class_uid =
    /// 2004` (`Detection Finding`) segments in `LiveOcsfStore` with fail-closed `ScopeSet` RBAC
    /// and ZERO ClickHouse calls, scoped fail-closed to the effective tenant.
    pub async fn otel_service_security_signals(
        self: &Arc<Self>,
        service: &str,
        time_range: &TimeRange,
        limit: Option<u32>,
        scope: &ScopeSet,
    ) -> Result<(usize, usize, u64, Vec<Value>), SearchError> {
        self.otel_service_security_signals_for_tenant(None, service, time_range, limit, scope)
            .await
    }

    /// Tenant-scoped `service_security_signals` (`OtelStore::service_entities_for_tenant`).
    pub async fn otel_service_security_signals_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        service: &str,
        time_range: &TimeRange,
        limit: Option<u32>,
        scope: &ScopeSet,
    ) -> Result<(usize, usize, u64, Vec<Value>), SearchError> {
        let cancel_token = Arc::new(super::agentlane::AgentLaneCancelToken::new());
        let mut drop_cancel = super::CancelTokenDropGuard::new(Some(Arc::clone(&cancel_token)));
        let this = Arc::clone(self);
        let tenant = tenant_id.map(str::to_string);
        let svc = service.to_string();
        let tr = time_range.clone();
        let scope = scope.clone();
        let hidden = hidden_rules_for_scope(&scope).await?;
        let worker_cancel = Arc::clone(&cancel_token);
        let res = tokio::task::spawn_blocking(move || {
            this.otel_service_security_signals_for_tenant_sync_with_cancel(
                tenant.as_deref(),
                &svc,
                &tr,
                limit,
                &scope,
                hidden.as_deref(),
                Some(worker_cancel.as_ref()),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("otel service_security_signals worker failed: {e}"))
        })?;
        drop_cancel.disarm();
        res
    }

    pub fn otel_service_security_signals_for_tenant_sync_with_cancel(
        &self,
        tenant_id: Option<&str>,
        service: &str,
        time_range: &TimeRange,
        limit: Option<u32>,
        scope: &ScopeSet,
        hidden: Option<&nanosiem_core::auth::HiddenRules>,
        cancel: Option<&super::agentlane::AgentLaneCancelToken>,
    ) -> Result<(usize, usize, u64, Vec<Value>), SearchError> {
        let cancel = cancel.or_else(|| self.default_cancel_token());
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let start_ns = dt_to_ns(&time_range.start);
        let end_ns = dt_to_ns(&time_range.end);
        let start_ms = time_range.start.timestamp_millis();
        let end_ms = time_range.end.timestamp_millis();
        let cap = (SERVICE_ENTITY_CAP as usize).max(DEFAULT_SERVICE_ENTITY_CAP);

        let snap = self.refresh_metadata_snapshot();
        let effective_tenant = resolve_effective_otel_tenant(tenant_id, self.tenant_filter());
        let rbac = self.scope_set_to_rbac_for_snapshot_and_tenant(
            scope,
            &snap,
            if tenant_id.is_some() {
                Some(effective_tenant.as_str())
            } else {
                None
            },
        );

        // 1. Sync remote Multi-VM OTel segments (TTL-throttled) and resolve service's distinct
        //    hosts & IPs from OtelStore spans scoped to `effective_tenant` (W10-P1-8).
        self.maybe_sync_remote_otel();
        let Some(otel_store) = self.otel_store_opt() else {
            return Ok((0, 0, 0, Vec::new()));
        };
        let entities = otel_store
            .service_entities_for_tenant(Some(effective_tenant.as_str()), service, start_ns, end_ns, cap)
            .map_err(|e| SearchError::QueryError(format!("otel service_entities failed: {e}")))?;
        let host_count = entities.len();
        if entities.is_empty() {
            return Ok((0, 0, 0, Vec::new()));
        }

        let entity_set_lc: HashSet<String> = entities
            .iter()
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        let ip_set_lc: HashSet<&str> = entity_set_lc
            .iter()
            .filter(|e| is_ip_entity(e))
            .map(String::as_str)
            .collect();

        // Carbon-15 P1-7: callers without `detections:view` (`signals_denied`) must never receive
        // internal security signals for a service.
        if scope.signals_denied() {
            return Ok((host_count, 0, 0, Vec::new()));
        }

        // 2. Scan OCSF `class_uid = 2004` detection findings in `LiveOcsfStore` + cold Parquet under RBAC.
        let denied_origins: HashSet<String> = deny_bind_values(scope.deny_set())
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let active_segs: Vec<Arc<SegmentReader>> = self
            .resolve_segments_for_query_with_hints_and_cancel(
                &snap,
                &rbac,
                Some(OCSF_CLASS_DETECTION_FINDING),
                None,
                Some(start_ms),
                Some(end_ms),
                cancel,
            )?
            .segments;
        let has_cold = self.has_overlapping_cold_for_window(
            &snap,
            Some(OCSF_CLASS_DETECTION_FINDING),
            Some(start_ms),
            Some(end_ms),
            &rbac,
        );

        if active_segs.is_empty() && !has_cold {
            return Ok((host_count, 0, 0, Vec::new()));
        }

        let plan = optimize_plan(NplPlan {
            search: FilterExpr::And(vec![
                FilterExpr::Compare {
                    field: "class_uid".to_string(),
                    op: CmpOp::Eq,
                    value: OCSF_CLASS_DETECTION_FINDING.to_string(),
                },
                FilterExpr::Compare {
                    field: "event_time_ms".to_string(),
                    op: CmpOp::Gte,
                    value: start_ms.to_string(),
                },
                FilterExpr::Compare {
                    field: "event_time_ms".to_string(),
                    op: CmpOp::Lte,
                    value: end_ms.to_string(),
                },
            ]),
            stages: vec![
                PipeStage::Sort(vec![SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                }]),
                PipeStage::Head(SERVICE_SIGNALS_SCAN_CAP),
                PipeStage::Table(service_signal_projection_columns()),
            ],
        });
        let lane =
            super::lanes::current_active_search_lane().unwrap_or_else(|| self.default_search_lane());
        let qres = self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
            &plan,
            &active_segs,
            &snap.cold_segments,
            &rbac,
            lane,
            cancel,
        )?;

        let mut matched: Vec<(i64, Value)> = Vec::new();
        for row in &qres.rows {
            let Some(ts_ms) = row_i64(row, "event_time_ms").or_else(|| row_i64(row, "time")) else {
                continue;
            };
            if ts_ms < start_ms || ts_ms > end_ms {
                continue;
            }
            if finding_row_denied_by_scope(row, &denied_origins) {
                continue;
            }
            let Some(matched_entity) = extract_matching_finding_entity(row, &entity_set_lc) else {
                continue;
            };

            let is_ip =
                ip_set_lc.contains(matched_entity.as_str()) || is_ip_entity(&matched_entity);
            let (src_ip, src_host) = if is_ip {
                (Value::String(matched_entity), Value::Null)
            } else {
                (Value::Null, Value::String(matched_entity))
            };

            let rule_name = first_row_str(
                row,
                &[
                    "unmapped.rule_name",
                    "finding_info.analytic.name",
                    "finding_info.title",
                    "rule_name",
                ],
            )
            .unwrap_or_else(|| "Detection Finding".to_string());
            let rule_name = match hidden {
                Some(hidden) if super::cutover::finding_rule_is_hidden(row, hidden) => {
                    nanosiem_core::auth::PLATFORM_RULE_LABEL.to_string()
                }
                _ => rule_name,
            };
            let severity = first_row_str(row, &["severity", "unmapped.severity"])
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "medium".to_string());

            matched.push((
                ts_ms,
                json!({
                    "ts": format_ms_rfc3339(ts_ms),
                    "rule_name": rule_name,
                    "src_host": src_host,
                    "src_ip": src_ip,
                    "severity": severity,
                }),
            ));
        }

        matched.sort_by(|a, b| b.0.cmp(&a.0));
        let signal_total = matched.len() as u64;
        let lim = limit.unwrap_or(100).clamp(1, 1000) as usize;
        let signals: Vec<Value> = matched.into_iter().take(lim).map(|(_, v)| v).collect();
        let signal_count = signals.len();

        Ok((host_count, signal_count, signal_total, signals))
    }

    // ========================================================================
    // 7. Interactive nPL Execution on `dataset=spans` & `dataset=metrics`
    // ========================================================================

    /// Scan and base-filter OTel `spans` or `metrics` rows for a tenant so dataset-aware
    /// `/field-stats`, `/field-values`, and `/field-inventory` work across OTel datasets.
    pub(crate) fn scan_filtered_otel_rows_for_tenant_sync(
        &self,
        tenant_id: Option<&str>,
        dataset: &str,
        query_str: &str,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
    ) -> Result<Vec<Value>, SearchError> {
        let tenant = resolve_effective_otel_tenant(tenant_id, None);
        self.maybe_sync_remote_otel();
        let Some(store) = self.otel_store_opt() else {
            return Ok(Vec::new());
        };
        let mut rows: Vec<Value> = if dataset.eq_ignore_ascii_case("spans")
            || dataset.eq_ignore_ascii_case("span")
            || dataset.eq_ignore_ascii_case("traces")
            || dataset.eq_ignore_ascii_case("trace")
        {
            let start_ns = start_ms.map(|m| m.saturating_mul(1_000_000));
            let end_ns = end_ms.map(|m| m.saturating_mul(1_000_000));
            let spans = store
                .scan_spans_for_tenant(Some(tenant.as_str()), start_ns, end_ns, OTEL_DATASET_SCAN_CAP)
                .map_err(|e| SearchError::QueryError(format!("otel scan_spans failed: {e}")))?;
            spans.into_iter().map(span_into_npl_row).collect()
        } else {
            let points = store
                .scan_metrics_for_tenant(Some(tenant.as_str()), start_ms, end_ms, OTEL_DATASET_SCAN_CAP)
                .map_err(|e| SearchError::QueryError(format!("otel scan_metrics failed: {e}")))?;
            points.into_iter().map(metric_into_npl_row).collect()
        };

        let trimmed = query_str.trim();
        if !trimmed.is_empty() && trimmed != "*" && !rows.is_empty() {
            let now_ms = Utc::now().timestamp_millis();
            if let Ok((parsed, _, _, _, _)) =
                super::adapter::preprocess_and_parse_query(trimmed, Some(dataset), now_ms)
            {
                let (base_expr, _) = unwind_query_ast(&parsed);
                let is_star_base = matches!(
                    base_expr,
                    nanosiem_core::query::SearchExpr::Keyword(k)
                        if k.trim().is_empty() || k.trim() == "*"
                );
                if !is_star_base {
                    let mask = eval_condition_mask(&rows, base_expr)
                        .map_err(SearchError::QueryError)?;
                    rows = rows
                        .into_iter()
                        .zip(mask)
                        .filter_map(|(r, keep)| keep.then_some(r))
                        .collect();
                }
            }
        }
        Ok(rows)
    }

    /// Tenant-scoped interactive nPL search on `dataset=spans` (`OtelStore::scan_spans_for_tenant`).
    pub fn execute_otel_spans_dataset_for_tenant_sync(
        &self,
        tenant_id: Option<&str>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        scope: &ScopeSet,
        subsearch_depth: usize,
    ) -> Result<SearchResponse, SearchError> {
        self.execute_otel_spans_dataset_for_tenant_sync_with_cancel(
            tenant_id,
            req,
            parsed,
            scope,
            subsearch_depth,
            None,
        )
    }

    /// Cancellable tenant-scoped interactive nPL search on `dataset=spans`.
    pub fn execute_otel_spans_dataset_for_tenant_sync_with_cancel(
        &self,
        tenant_id: Option<&str>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        scope: &ScopeSet,
        subsearch_depth: usize,
        cancel: Option<&super::agentlane::AgentLaneCancelToken>,
    ) -> Result<SearchResponse, SearchError> {
        self.execute_otel_spans_dataset_for_tenant_sync_with_cancel_and_prevalence_ref(
            tenant_id,
            req,
            parsed,
            scope,
            subsearch_depth,
            cancel,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_otel_spans_dataset_for_tenant_sync_with_cancel_and_prevalence_ref(
        &self,
        tenant_id: Option<&str>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        scope: &ScopeSet,
        subsearch_depth: usize,
        cancel: Option<&super::agentlane::AgentLaneCancelToken>,
        prevalence_reference_ms: Option<i64>,
    ) -> Result<SearchResponse, SearchError> {
        let cancel = cancel.or_else(|| self.default_cancel_token());
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let now_ms = Utc::now().timestamp_millis();
        let (start_ms, end_ms) = resolve_time_range_ms(Some(&req.time_range), now_ms)
            .map_err(SearchError::BadRequest)?;
        let start_ns = start_ms.map(|m| m.saturating_mul(1_000_000));
        let end_ns = end_ms.map(|m| m.saturating_mul(1_000_000));
        let tenant = resolve_effective_otel_tenant(tenant_id, None);

        self.maybe_sync_remote_otel();
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let mut spans = match self.otel_store_opt() {
            Some(store) => store
                .scan_spans_for_tenant(
                    Some(tenant.as_str()),
                    start_ns,
                    end_ns,
                    OTEL_DATASET_SCAN_CAP + 1,
                )
                .map_err(|e| SearchError::QueryError(format!("otel scan_spans failed: {e}")))?,
            None => Vec::new(),
        };
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let scan_truncated = spans.len() > OTEL_DATASET_SCAN_CAP;
        if scan_truncated {
            spans.truncate(OTEL_DATASET_SCAN_CAP);
        }
        let rows: Vec<Value> = spans.into_iter().map(span_into_npl_row).collect();

        self.execute_npl_over_otel_rows(
            req,
            parsed,
            rows,
            start_ms,
            end_ms,
            now_ms,
            scope,
            subsearch_depth,
            "spans",
            &tenant,
            scan_truncated,
            cancel,
            prevalence_reference_ms,
        )
    }

    /// Tenant-scoped interactive nPL search on `dataset=metrics` (`OtelStore::scan_metrics_for_tenant`).
    pub fn execute_otel_metrics_dataset_for_tenant_sync(
        &self,
        tenant_id: Option<&str>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        scope: &ScopeSet,
        subsearch_depth: usize,
    ) -> Result<SearchResponse, SearchError> {
        self.execute_otel_metrics_dataset_for_tenant_sync_with_cancel(
            tenant_id,
            req,
            parsed,
            scope,
            subsearch_depth,
            None,
        )
    }

    /// Cancellable tenant-scoped interactive nPL search on `dataset=metrics`.
    pub fn execute_otel_metrics_dataset_for_tenant_sync_with_cancel(
        &self,
        tenant_id: Option<&str>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        scope: &ScopeSet,
        subsearch_depth: usize,
        cancel: Option<&super::agentlane::AgentLaneCancelToken>,
    ) -> Result<SearchResponse, SearchError> {
        self.execute_otel_metrics_dataset_for_tenant_sync_with_cancel_and_prevalence_ref(
            tenant_id,
            req,
            parsed,
            scope,
            subsearch_depth,
            cancel,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_otel_metrics_dataset_for_tenant_sync_with_cancel_and_prevalence_ref(
        &self,
        tenant_id: Option<&str>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        scope: &ScopeSet,
        subsearch_depth: usize,
        cancel: Option<&super::agentlane::AgentLaneCancelToken>,
        prevalence_reference_ms: Option<i64>,
    ) -> Result<SearchResponse, SearchError> {
        let cancel = cancel.or_else(|| self.default_cancel_token());
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let now_ms = Utc::now().timestamp_millis();
        let (start_ms, end_ms) = resolve_time_range_ms(Some(&req.time_range), now_ms)
            .map_err(SearchError::BadRequest)?;
        let tenant = resolve_effective_otel_tenant(tenant_id, None);

        self.maybe_sync_remote_otel();
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let mut points = match self.otel_store_opt() {
            Some(store) => store
                .scan_metrics_for_tenant(
                    Some(tenant.as_str()),
                    start_ms,
                    end_ms,
                    OTEL_DATASET_SCAN_CAP + 1,
                )
                .map_err(|e| SearchError::QueryError(format!("otel scan_metrics failed: {e}")))?,
            None => Vec::new(),
        };
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let scan_truncated = points.len() > OTEL_DATASET_SCAN_CAP;
        if scan_truncated {
            points.truncate(OTEL_DATASET_SCAN_CAP);
        }
        let rows: Vec<Value> = points.into_iter().map(metric_into_npl_row).collect();

        self.execute_npl_over_otel_rows(
            req,
            parsed,
            rows,
            start_ms,
            end_ms,
            now_ms,
            scope,
            subsearch_depth,
            "metrics",
            &tenant,
            scan_truncated,
            cancel,
            prevalence_reference_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_npl_over_otel_rows(
        &self,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        mut working_rows: Vec<Value>,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        now_ms: i64,
        scope: &ScopeSet,
        subsearch_depth: usize,
        dataset_label: &str,
        tenant_id: &str,
        scan_truncated: bool,
        cancel: Option<&super::agentlane::AgentLaneCancelToken>,
        prevalence_reference_ms: Option<i64>,
    ) -> Result<SearchResponse, SearchError> {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let started = Instant::now();
        let (base_expr, cmds) = unwind_query_ast(parsed);
        let is_star_base = matches!(
            base_expr,
            nanosiem_core::query::SearchExpr::Keyword(k) if k.trim().is_empty() || k.trim() == "*"
        );

        if !is_star_base && !working_rows.is_empty() {
            let mask = eval_condition_mask(&working_rows, base_expr)
                .map_err(SearchError::QueryError)?;
            working_rows = working_rows
                .into_iter()
                .zip(mask)
                .filter_map(|(r, keep)| keep.then_some(r))
                .collect();
        }

        let mut column_order: Option<Vec<String>> = None;
        let mut warnings = Vec::new();
        if scan_truncated {
            warnings.push(QueryWarningOutput {
                severity: "warning".to_string(),
                code: "OTEL_SCAN_TRUNCATED".to_string(),
                message: format!(
                    "OTLP dataset={dataset_label} scan hit the {OTEL_DATASET_SCAN_CAP}-row cap; results may be incomplete"
                ),
                suggestion: Some("Narrow the time range to inspect all records".to_string()),
                impact: Some(format!("Truncated input to {OTEL_DATASET_SCAN_CAP} rows")),
            });
        }
        let mut display_type = DisplayType::Events;
        let mut is_tabular = false;

        if !cmds.is_empty() {
            if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            let stages: Vec<PostPipeStage> = cmds
                .into_iter()
                .map(|c| PostPipeStage::Command(c.clone()))
                .collect();
            let sub_warnings = std::sync::Mutex::new(Vec::<QueryWarningOutput>::new());
            let sub_runner = |sub_q: &nanosiem_core::Query,
                              sub_ds: Option<nanosiem_core::query::Dataset>,
                              next_depth: usize| {
                self.execute_subsearch_ast_sync_collecting_warnings(
                    sub_q,
                    sub_ds,
                    &req.time_range,
                    scope,
                    Some(tenant_id),
                    next_depth,
                    cancel,
                    Some(&sub_warnings),
                    prevalence_reference_ms,
                )
            };
            let lookup_provider = self.lookup_provider();
            let ctx = PostPipeContext {
                now_ms,
                start_ms,
                end_ms,
                subsearch_depth,
                tenant_id,
                prevalence: None,
                prevalence_reference_ms,
                lookups: None,
                lookup_provider: lookup_provider.as_deref(),
                subsearch_runner: Some(&sub_runner),
            };
            let pp = super::backend::with_optional_post_pipe_cancel(cancel, || {
                execute_post_pipeline(working_rows, &stages, &ctx)
            })
            .map_err(super::backend::map_post_pipeline_error)?;
            working_rows = pp.rows;
            column_order = pp.column_order;
            if pp.rows_are_aggregated {
                display_type = DisplayType::Table;
                is_tabular = true;
            } else if column_order.is_some() {
                display_type = DisplayType::Table;
                is_tabular = true;
            }
            warnings.extend(pp.warnings);
            if let Ok(mut collected) = sub_warnings.lock() {
                super::backend::extend_warnings_dedup(
                    &mut warnings,
                    std::mem::take(&mut *collected),
                );
            };
        }

        let total_count = working_rows.len() as u64;
        let offset = req.offset.unwrap_or(0);
        let limit = req.limit.unwrap_or(100).min(10_000);
        let page: Vec<Value> = working_rows
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|r| {
                let mut v = finalize_post_pipeline_row_for_ui(r, !is_tabular);
                if !is_tabular {
                    if let Some(obj) = v.as_object_mut() {
                        obj.remove("_otel_dataset");
                    }
                }
                v
            })
            .collect();

        let fields = if !req.skip_field_stats && !page.is_empty() {
            let mut stats = FieldStatistics::new();
            for row in &page {
                stats.process_row(row);
            }
            stats.get_field_info(5)
        } else {
            Vec::new()
        };

        let generated_sql = if req.include_sql.unwrap_or(false) {
            Some(nanosiem_core::search::display_sql::DisplaySql::for_scope(
                format!("-- nano-ocsf native otel_store dataset={dataset_label} rows={total_count}"),
                scope,
            ))
        } else {
            None
        };

        let warnings = (!warnings.is_empty()).then_some(warnings);
        let truncated =
            nanosiem_core::search::compute_truncated_from_warnings(warnings.as_deref());
        Ok(SearchResponse {
            results: page,
            total_count,
            execution_time_ms: started.elapsed().as_millis() as u64,
            server_wall_ms: None,
            queue_wait_ms: Some(0),
            fields,
            generated_sql,
            histogram: None,
            warnings,
            cost_score: None,
            display_type: Some(display_type),
            column_order,
            truncated,
            deep_scan: None,
        })
    }
}

// ============================================================================
// Row Conversion & Entity Correlation Helpers
// ============================================================================

#[inline]
fn dt_to_ns(dt: &DateTime<Utc>) -> i64 {
    dt.timestamp_nanos_opt()
        .unwrap_or_else(|| dt.timestamp_millis().saturating_mul(1_000_000))
}

fn map_core_metric_agg(agg: MetricAgg) -> OtelMetricAgg {
    match agg {
        MetricAgg::Avg => OtelMetricAgg::Avg,
        MetricAgg::Sum => OtelMetricAgg::Sum,
        MetricAgg::Min => OtelMetricAgg::Min,
        MetricAgg::Max => OtelMetricAgg::Max,
        MetricAgg::Count => OtelMetricAgg::Count,
        MetricAgg::Rate => OtelMetricAgg::Rate,
        MetricAgg::P50 => OtelMetricAgg::P50,
        MetricAgg::P95 => OtelMetricAgg::P95,
        MetricAgg::P99 => OtelMetricAgg::P99,
    }
}

fn span_into_waterfall_json(sp: OtelSpanRecord) -> Value {
    let events_str = if sp.events.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&sp.events).unwrap_or_default()
    };
    let src_ip = sp.resolved_src_ip();
    let dest_ip = sp.resolved_dest_ip();
    let user = sp.resolved_user();
    let host = sp.resolved_host();
    let mut obj = Map::with_capacity(22);
    obj.insert("trace_id".to_string(), Value::String(sp.trace_id));
    obj.insert("span_id".to_string(), Value::String(sp.span_id));
    obj.insert(
        "parent_span_id".to_string(),
        Value::String(sp.parent_span_id),
    );
    obj.insert(
        "start_time".to_string(),
        Value::String(format_ns_rfc3339(sp.start_time_ns)),
    );
    obj.insert(
        "end_time".to_string(),
        Value::String(format_ns_rfc3339(sp.end_time_ns)),
    );
    obj.insert("duration_ns".to_string(), json!(sp.duration_ns));
    obj.insert("service_name".to_string(), Value::String(sp.service_name));
    obj.insert("span_name".to_string(), Value::String(sp.span_name));
    obj.insert("span_kind".to_string(), Value::String(sp.span_kind));
    obj.insert("status_code".to_string(), Value::String(sp.status_code));
    obj.insert(
        "status_message".to_string(),
        Value::String(sp.status_message),
    );
    obj.insert(
        "http_method".to_string(),
        sp.http_method.map(Value::String).unwrap_or(Value::Null),
    );
    obj.insert(
        "http_status_code".to_string(),
        sp.http_status_code.map(|c| json!(c)).unwrap_or(Value::Null),
    );
    obj.insert(
        "http_route".to_string(),
        sp.http_route.map(Value::String).unwrap_or(Value::Null),
    );
    obj.insert("attributes".to_string(), Value::Object(sp.attributes));
    obj.insert(
        "resource_attributes".to_string(),
        Value::Object(sp.resource_attributes),
    );
    obj.insert("events".to_string(), Value::String(events_str));
    obj.insert("src_ip".to_string(), Value::String(src_ip));
    obj.insert("dest_ip".to_string(), Value::String(dest_ip));
    obj.insert("user".to_string(), Value::String(user));
    obj.insert("host".to_string(), Value::String(host));
    Value::Object(obj)
}

fn span_into_npl_row(sp: OtelSpanRecord) -> Value {
    let start_ms = sp.start_time_ns / 1_000_000;
    let start_iso = format_ns_rfc3339(sp.start_time_ns);
    let end_iso = format_ns_rfc3339(sp.end_time_ns);
    let src_ip = sp.resolved_src_ip();
    let dest_ip = sp.resolved_dest_ip();
    let user = sp.resolved_user();
    let host = sp.resolved_host();
    let mut obj = Map::with_capacity(
        24 + sp.attributes.len() + sp.resource_attributes.len(),
    );
    obj.insert("trace_id".to_string(), Value::String(sp.trace_id));
    obj.insert("span_id".to_string(), Value::String(sp.span_id));
    obj.insert(
        "parent_span_id".to_string(),
        Value::String(sp.parent_span_id),
    );
    obj.insert("start_time".to_string(), Value::String(start_iso.clone()));
    obj.insert("timestamp".to_string(), Value::String(start_iso));
    obj.insert("event_time_ms".to_string(), json!(start_ms));
    obj.insert("end_time".to_string(), Value::String(end_iso));
    obj.insert("duration_ns".to_string(), json!(sp.duration_ns));
    obj.insert("service_name".to_string(), Value::String(sp.service_name));
    obj.insert("span_name".to_string(), Value::String(sp.span_name));
    obj.insert("span_kind".to_string(), Value::String(sp.span_kind));
    obj.insert("status_code".to_string(), Value::String(sp.status_code));
    obj.insert(
        "status_message".to_string(),
        Value::String(sp.status_message),
    );
    obj.insert("src_ip".to_string(), Value::String(src_ip));
    obj.insert("dest_ip".to_string(), Value::String(dest_ip));
    obj.insert("user".to_string(), Value::String(user));
    obj.insert("host".to_string(), Value::String(host));
    if let Some(m) = sp.http_method {
        obj.insert("http_method".to_string(), Value::String(m));
    }
    if let Some(code) = sp.http_status_code {
        obj.insert("http_status_code".to_string(), json!(code));
    }
    if let Some(r) = sp.http_route {
        obj.insert("http_route".to_string(), Value::String(r));
    }
    // Expose dotted attribute keys directly for nPL `SpansProfile` lookups (`http.route=...`),
    // then MOVE `sp.attributes` and `sp.resource_attributes` directly without cloning the maps.
    for (k, v) in &sp.resource_attributes {
        if k != "attributes" && k != "resource_attributes" && !obj.contains_key(k) {
            obj.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in &sp.attributes {
        if k != "attributes" && k != "resource_attributes" && !obj.contains_key(k) {
            obj.insert(k.clone(), v.clone());
        }
    }
    obj.insert("attributes".to_string(), Value::Object(sp.attributes));
    obj.insert(
        "resource_attributes".to_string(),
        Value::Object(sp.resource_attributes),
    );
    Value::Object(obj)
}

fn metric_into_npl_row(pt: OtelMetricPoint) -> Value {
    let ts_iso = format_ms_rfc3339(pt.timestamp_ms);
    let mut obj = Map::with_capacity(
        16 + pt.attributes.len() + pt.resource_attributes.len(),
    );
    obj.insert("metric_name".to_string(), Value::String(pt.metric_name));
    obj.insert("metric_type".to_string(), Value::String(pt.metric_type));
    obj.insert("unit".to_string(), Value::String(pt.unit));
    obj.insert("timestamp".to_string(), Value::String(ts_iso));
    obj.insert("event_time_ms".to_string(), json!(pt.timestamp_ms));
    obj.insert("value".to_string(), json!(pt.value_f64));
    obj.insert("count".to_string(), json!(pt.count));
    obj.insert("sum".to_string(), json!(pt.sum));
    obj.insert("service_name".to_string(), Value::String(pt.service_name));
    if let Some(h) = pt.host_name {
        obj.insert("host_name".to_string(), Value::String(h));
    }
    obj.insert(
        "bucket_counts".to_string(),
        Value::Array(pt.bucket_counts.into_iter().map(|c| json!(c)).collect()),
    );
    obj.insert(
        "explicit_bounds".to_string(),
        Value::Array(pt.explicit_bounds.into_iter().map(|b| json!(b)).collect()),
    );
    for (k, v) in &pt.resource_attributes {
        if k != "attributes" && k != "resource_attributes" && !obj.contains_key(k) {
            obj.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in &pt.attributes {
        if k != "attributes" && k != "resource_attributes" && !obj.contains_key(k) {
            obj.insert(k.clone(), v.clone());
        }
    }
    obj.insert("attributes".to_string(), Value::Object(pt.attributes));
    obj.insert(
        "resource_attributes".to_string(),
        Value::Object(pt.resource_attributes),
    );
    Value::Object(obj)
}

fn unwind_query_ast(
    query: &nanosiem_core::Query,
) -> (
    &nanosiem_core::query::SearchExpr,
    Vec<&nanosiem_core::query::Command>,
) {
    let mut cmds = Vec::new();
    let mut cur = query;
    while let nanosiem_core::Query::Piped { source, command } = cur {
        cmds.push(command);
        cur = source;
    }
    cmds.reverse();
    match cur {
        nanosiem_core::Query::Search(expr) => (expr, cmds),
        nanosiem_core::Query::Piped { .. } => unreachable!(),
    }
}

fn row_i64(row: &BTreeMap<String, Value>, key: &str) -> Option<i64> {
    match row.get(key)? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn first_row_str(row: &BTreeMap<String, Value>, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(v) = row.get(k) {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_string());
            }
        }
    }
    // Check `unmapped_tail` JSON blob fallback for non-shredded `unmapped.*` keys.
    if let Some(tail) = parse_unmapped_tail(row) {
        for &k in keys {
            let bare = k.strip_prefix("unmapped.").unwrap_or(k);
            if let Some(s) = tail
                .get(bare)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn parse_unmapped_tail(row: &BTreeMap<String, Value>) -> Option<Map<String, Value>> {
    match row.get("unmapped_tail") {
        Some(Value::Object(m)) => Some(m.clone()),
        Some(Value::String(s)) if s.trim().starts_with('{') => {
            serde_json::from_str::<Value>(s.trim())
                .ok()
                .and_then(|v| v.as_object().cloned())
        }
        _ => None,
    }
}

fn service_signal_projection_columns() -> Vec<String> {
    [
        "event_time_ms",
        "time",
        "source_type",
        "metadata.log_source",
        "severity",
        "finding_info.title",
        "finding_info.analytic.name",
        "finding_info.analytic.uid",
        "unmapped.rule_id",
        "finding_info.data_sources",
        "observables.value",
        "resources.uid",
        "resources.name",
        "src_endpoint.ip",
        "src_endpoint.hostname",
        "dst_endpoint.ip",
        "dst_endpoint.hostname",
        "device.hostname",
        "unmapped.risk_entity",
        "unmapped.rule_name",
        "unmapped.severity",
        "unmapped.origin_source_types",
        "unmapped.origin_source_types_csv",
        "unmapped_tail",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn collect_origin_values(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let lc = s.trim().to_ascii_lowercase();
                    if !lc.is_empty() {
                        out.push(lc);
                    }
                }
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('[') {
                if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed) {
                    collect_origin_values(&Value::Array(arr), out);
                    return;
                }
            }
            for part in trimmed.split(',') {
                let lc = part.trim().to_ascii_lowercase();
                if !lc.is_empty() {
                    out.push(lc);
                }
            }
        }
        _ => {}
    }
}

fn finding_row_denied_by_scope(
    row: &BTreeMap<String, Value>,
    denied_origins: &HashSet<String>,
) -> bool {
    if denied_origins.is_empty() {
        return false;
    }
    if let Some(st) = first_row_str(row, &["source_type", "metadata.log_source"]) {
        if denied_origins.contains(&st.to_ascii_lowercase()) {
            return true;
        }
    }
    let mut origins = Vec::new();
    // NAN-6085: read canonical OCSF 1.10.0 `finding_info.data_sources` FIRST.
    if let Some(val) = row.get("finding_info.data_sources") {
        collect_origin_values(val, &mut origins);
    }
    if let Some(fi) = row.get("finding_info") {
        match fi {
            Value::Object(map) => {
                if let Some(v) = map.get("data_sources") {
                    collect_origin_values(v, &mut origins);
                }
            }
            Value::String(s) if s.trim().starts_with('{') => {
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(s.trim()) {
                    if let Some(v) = map.get("data_sources") {
                        collect_origin_values(v, &mut origins);
                    }
                }
            }
            _ => {}
        }
    }
    // Legacy `unmapped.origin_source_types*` fallback for existing segments.
    if let Some(val) = row.get("unmapped.origin_source_types_csv") {
        collect_origin_values(val, &mut origins);
    }
    if let Some(val) = row.get("unmapped.origin_source_types") {
        collect_origin_values(val, &mut origins);
    }
    if let Some(tail) = parse_unmapped_tail(row) {
        if let Some(v) = tail.get("origin_source_types") {
            collect_origin_values(v, &mut origins);
        }
        if let Some(v) = tail.get("origin_source_types_csv") {
            collect_origin_values(v, &mut origins);
        }
    }
    // Fail-closed for restricted viewers (mirrors `risk_audit::finding_origin_visible`):
    // findings without attributable origin provenance or touching any denied origin are hidden.
    // Carbon-15 P1-7: normalize case, `_ocsf` suffix, and deny `"unknown"`/empty origins.
    if origins.is_empty() {
        return true;
    }
    origins.iter().any(|o| {
        let lc = o.trim().to_ascii_lowercase();
        if lc.is_empty() || lc == "unknown" {
            return true;
        }
        let base = lc.strip_suffix("_ocsf").unwrap_or(lc.as_str());
        denied_origins.iter().any(|d| {
            let dlc = d.trim().to_ascii_lowercase();
            let dbase = dlc.strip_suffix("_ocsf").unwrap_or(dlc.as_str());
            dlc == lc || dbase == base
        })
    })
}

fn extract_matching_finding_entity(
    row: &BTreeMap<String, Value>,
    entity_set_lc: &HashSet<String>,
) -> Option<String> {
    let direct_candidates = [
        "observables.value",
        "resources.uid",
        "resources.name",
        "unmapped.risk_entity",
        "risk_entity",
        "src_endpoint.ip",
        "device.hostname",
        "src_endpoint.hostname",
        "dst_endpoint.ip",
        "dst_endpoint.hostname",
    ];
    for k in direct_candidates {
        if let Some(v) = first_row_str(row, &[k]) {
            let trimmed = v.trim();
            if trimmed.starts_with('[') {
                if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            let lc = s.trim().to_ascii_lowercase();
                            if entity_set_lc.contains(&lc) {
                                return Some(lc);
                            }
                        }
                    }
                    continue;
                }
            }
            let lc = trimmed.to_ascii_lowercase();
            if entity_set_lc.contains(&lc) {
                return Some(lc);
            }
        }
        if let Some(Value::Array(arr)) = row.get(k) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let lc = s.trim().to_ascii_lowercase();
                    if entity_set_lc.contains(&lc) {
                        return Some(lc);
                    }
                }
            }
        }
    }
    if let Some(Value::Array(resources)) = row.get("resources") {
        for res in resources {
            for field in ["uid", "name"] {
                if let Some(s) = res.get(field).and_then(Value::as_str) {
                    let lc = s.trim().to_ascii_lowercase();
                    if entity_set_lc.contains(&lc) {
                        return Some(lc);
                    }
                }
            }
        }
    }
    None
}

// ============================================================================
// Unit & End-to-End Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::ingest::server::{build_router_with_config, IngestServerConfig, IngestSink};
    use nano_spool::ingest::ParserRegistry;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::query::MetricTagFilter;
    use nanosiem_core::TimeRangeInput;
    use std::io::Write;
    use std::sync::Mutex;
    use tower::ServiceExt;
    use uuid::Uuid;

    fn gzip_real(bytes: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    #[tokio::test]
    async fn otel_e2e_otlp_gzip_ingest_to_waterfall_services_metrics_and_npl_datasets() {
        let dir = std::env::temp_dir().join(format!("nano_otel_e2e_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let otel_store = backend.otel_store();
        let reg = Arc::new(ParserRegistry::new());
        let ocsf_logs: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let ocsf_sink_buf = Arc::clone(&ocsf_logs);
        let sink: IngestSink = Arc::new(move |batch| {
            ocsf_sink_buf.lock().unwrap().extend(batch);
        });

        let router = build_router_with_config(
            reg,
            Some(sink),
            IngestServerConfig {
                otel_store: Some(otel_store),
                ingest_tokens: vec!["tok-e2e-otel".to_string()],
                ..IngestServerConfig::default()
            },
        );

        // Anchor to second +10 of the previous 60s bucket so `now` and `now + 5s`
        // deterministically share the same `step_secs = 60` bucket AND are always <= Utc::now().
        let now_ms = ((Utc::now().timestamp() - 60) / 60) * 60_000 + 10_000;
        let now = chrono::DateTime::from_timestamp_millis(now_ms).unwrap();
        let now_ns = now_ms * 1_000_000;

        // 1. Ingest real dynamic-Huffman gzip OTLP logs, traces, and metrics via OTLP HTTP router.
        let trace_id = "abcdef0123456789abcdef0123456789";
        let logs_payload = serde_json::to_vec(&json!({
            "resourceLogs": [{
                "resource": { "attributes": [
                    { "key": "service.name", "value": { "stringValue": "billing-api" } },
                    { "key": "host.name", "value": { "stringValue": "bill-node-1" } }
                ]},
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": now_ns.to_string(),
                        "severityNumber": 17,
                        "severityText": "ERROR",
                        "traceId": trace_id,
                        "spanId": "1111111111111111",
                        "body": { "stringValue": "card processor declined" },
                        "attributes": [{ "key": "decline.code", "value": { "stringValue": "insufficient_funds" } }]
                    }]
                }]
            }]
        }))
        .unwrap();
        let r_logs = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/otlp/v1/logs")
                    .header("content-type", "application/json")
                    .header("content-encoding", "gzip")
                    .header("x-nano-ingest-token", "tok-e2e-otel")
                    .body(Body::from(gzip_real(&logs_payload)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_logs.status(), StatusCode::OK);
        assert_eq!(ocsf_logs.lock().unwrap().len(), 1);
        assert_eq!(ocsf_logs.lock().unwrap()[0].ocsf_version, OcsfVersion::V1_10);

        let traces_payload = serde_json::to_vec(&json!({
            "resourceSpans": [{
                "resource": { "attributes": [
                    { "key": "service.name", "value": { "stringValue": "billing-api" } },
                    { "key": "host.name", "value": { "stringValue": "bill-node-1" } }
                ]},
                "scopeSpans": [{
                    "spans": [
                        {
                            "traceId": trace_id,
                            "spanId": "1111111111111111",
                            "parentSpanId": "",
                            "name": "POST /charge",
                            "kind": 2,
                            "startTimeUnixNano": now_ns.to_string(),
                            "endTimeUnixNano": (now_ns + 180_000_000).to_string(),
                            "status": { "code": 2, "message": "declined" },
                            "attributes": [
                                { "key": "http.request.method", "value": { "stringValue": "POST" } },
                                { "key": "http.response.status_code", "value": { "intValue": "502" } },
                                { "key": "http.route", "value": { "stringValue": "/charge" } },
                                { "key": "client.address", "value": { "stringValue": "10.99.1.5" } }
                            ]
                        },
                        {
                            "traceId": trace_id,
                            "spanId": "2222222222222222",
                            "parentSpanId": "1111111111111111",
                            "name": "stripe.charge",
                            "kind": 3,
                            "startTimeUnixNano": (now_ns + 10_000_000).to_string(),
                            "endTimeUnixNano": (now_ns + 160_000_000).to_string(),
                            "status": { "code": 1 }
                        }
                    ]
                }]
            }]
        }))
        .unwrap();
        let r_traces = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/otlp/v1/traces")
                    .header("content-type", "application/json")
                    .header("content-encoding", "gzip")
                    .header("authorization", "Bearer tok-e2e-otel")
                    .body(Body::from(gzip_real(&traces_payload)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_traces.status(), StatusCode::OK);

        let metrics_payload = serde_json::to_vec(&json!({
            "resourceMetrics": [{
                "resource": { "attributes": [
                    { "key": "service.name", "value": { "stringValue": "billing-api" } },
                    { "key": "host.name", "value": { "stringValue": "bill-node-1" } },
                    { "key": "deployment.environment", "value": { "stringValue": "prod" } }
                ]},
                "scopeMetrics": [{
                    "metrics": [
                        {
                            "name": "billing.charge.latency_ms",
                            "unit": "ms",
                            "gauge": {
                                "dataPoints": [
                                    {
                                        "timeUnixNano": now_ns.to_string(),
                                        "asDouble": 180.0,
                                        "attributes": [{ "key": "region", "value": { "stringValue": "us-east-1" } }]
                                    },
                                    {
                                        "timeUnixNano": (now_ns + 5_000_000_000).to_string(),
                                        "asDouble": 220.0,
                                        "attributes": [{ "key": "region", "value": { "stringValue": "us-east-1" } }]
                                    }
                                ]
                            }
                        },
                        {
                            "name": "system.cpu.utilization",
                            "gauge": {
                                "dataPoints": [{
                                    "timeUnixNano": now_ns.to_string(),
                                    "asDouble": 0.93
                                }]
                            }
                        }
                    ]
                }]
            }]
        }))
        .unwrap();
        let r_metrics = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/metrics")
                    .header("content-type", "application/json")
                    .header("content-encoding", "gzip")
                    .header("x-nano-ingest-token", "tok-e2e-otel")
                    .body(Body::from(gzip_real(&metrics_payload)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_metrics.status(), StatusCode::OK);

        // 2. Verify waterfall lookup, traces list, services overview & detail, infra hosts, metrics series.
        let (wf_spans, truncated) = backend.otel_get_trace(trace_id, 100_000).await.unwrap();
        assert!(!truncated);
        assert_eq!(wf_spans.len(), 2);
        assert_eq!(wf_spans[0]["span_name"], "POST /charge");
        assert_eq!(wf_spans[1]["parent_span_id"], "1111111111111111");

        let tr = TimeRange::new(now - Duration::minutes(5), now + Duration::minutes(5));
        let (svcs, svc_total) = backend
            .otel_services_overview(&tr, 60, &ServicesOverviewFilters::default(), None, 0, Some(20))
            .await
            .unwrap();
        assert_eq!(svc_total, 1);
        assert_eq!(svcs[0]["service"], "billing-api");
        assert_eq!(svcs[0]["request_count"], 2);
        assert_eq!(svcs[0]["health"], "bad");

        let detail = backend
            .otel_service_detail("billing-api", &tr, 60, Some(10))
            .await
            .unwrap();
        assert_eq!(detail["endpoints"].as_array().unwrap().len(), 2);
        assert_eq!(detail["exemplars"][0]["error"], true);

        let (hosts, host_total) = backend
            .otel_infra_hosts(&tr, &InfraHostsFilters::default(), Some("bad"), 0, Some(10))
            .await
            .unwrap();
        assert_eq!(host_total, 1);
        assert_eq!(hosts[0]["host"], "bill-node-1");
        assert_eq!(hosts[0]["status"], "bad");

        let filters = vec![MetricTagFilter {
            key: "region".to_string(),
            value: "us-east-1".to_string(),
        }];
        let mq = MetricQuery {
            metric_name: "billing.charge.latency_ms",
            service_name: Some("billing-api"),
            agg: MetricAgg::Avg,
            group_by: Some("region"),
            filters: &filters,
            step_secs: 60,
        };
        let series = backend.otel_metric_timeseries_v2(&mq, &tr).await.unwrap();
        assert_eq!(series.len(), 1);
        assert_eq!(series[0]["key"], "us-east-1");
        assert!((series[0]["points"][0]["v"].as_f64().unwrap() - 200.0).abs() < 1e-6);

        let (catalog, _, partial) = backend
            .otel_list_metric_names(Some("billing-api"), 24)
            .await
            .unwrap();
        assert!(!partial);
        assert_eq!(catalog.len(), 2);

        // 3. Verify nPL queries on `dataset=spans` & `dataset=metrics`!
        let span_req = SearchRequest {
            query: r#"service_name="billing-api" status_code="ERROR" | stats count by span_name"#
                .to_string(),
            time_range: TimeRangeInput::new(tr.start, tr.end),
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(true),
            skip_histogram: true,
            skip_field_stats: false,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some("spans".to_string()),
            deep_scan: None,
        };
        let span_resp = backend
            .execute_search(&span_req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(span_resp.total_count, 1);
        assert_eq!(span_resp.results[0]["span_name"], "POST /charge");
        assert_eq!(span_resp.results[0]["count"], 1);

        let metric_req = SearchRequest {
            query: r#"metric_name="billing.charge.latency_ms" | stats avg(value) as avg_lat by service_name"#
                .to_string(),
            time_range: TimeRangeInput::new(tr.start, tr.end),
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(true),
            skip_histogram: true,
            skip_field_stats: false,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some("metrics".to_string()),
            deep_scan: None,
        };
        let metric_resp = backend
            .execute_search(&metric_req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(metric_resp.total_count, 1);
        assert_eq!(metric_resp.results[0]["service_name"], "billing-api");
        assert!((metric_resp.results[0]["avg_lat"].as_f64().unwrap() - 200.0).abs() < 1e-6);

        // 4. Verify Observability <-> Security signals correlation against OCSF 2004 findings + RBAC!
        let finding_payload = json!({
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "time": now_ms,
            "severity": "High",
            "source_type": "detection_finding",
            "metadata": { "version": "1.10.0", "log_source": "detection_finding" },
            "finding_info": { "title": "Suspicious Lateral Billing Access", "analytic": { "name": "Lateral Billing Probe" } },
            "resources": [{ "uid": "10.99.1.5", "name": "10.99.1.5", "type": "ip" }],
            "unmapped": {
                "rule_name": "Lateral Billing Probe",
                "risk_entity": "10.99.1.5",
                "origin_source_types_csv": "edr_secret"
            }
        });
        let finding_rec = OcsfRecord {
            id: mint_uuidv8(now_ms, 2004, 1, 77),
            event_time_ms: now_ms,
            ingest_time_ms: now_ms,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("detection_finding"),
            source_type: "detection_finding".to_string(),
            wire_bytes: serde_json::to_vec(&finding_payload).unwrap().len(),
            payload: finding_payload,
            matched_rule_ids: Vec::new(),
        };
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("findings_2004.seg"),
            vec![finding_rec],
            WriterConfig {
                segment_id: "findings_2004".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "findings_2004.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let (hc, sc, st, sigs) = backend
            .otel_service_security_signals("billing-api", &tr, Some(50), &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(hc, 2); // bill-node-1 + 10.99.1.5
        assert_eq!(sc, 1);
        assert_eq!(st, 1);
        assert_eq!(sigs[0]["rule_name"], "Lateral Billing Probe");
        assert_eq!(sigs[0]["src_ip"], "10.99.1.5");

        // Fail-closed RBAC denial hides origin source `edr_secret` AND verifies unrelated deny-set
        // still allows explicitly-attributable non-denied findings.
        let denied = ScopeSet::from_denied(["edr_secret".to_string()].into_iter().collect());
        let (hc_d, sc_d, st_d, sigs_d) = backend
            .otel_service_security_signals("billing-api", &tr, Some(50), &denied)
            .await
            .unwrap();
        assert_eq!(hc_d, 2);
        assert_eq!(sc_d, 0);
        assert_eq!(st_d, 0);
        assert!(sigs_d.is_empty());

        let unrelated_deny =
            ScopeSet::from_denied(["other_restricted_source".to_string()].into_iter().collect());
        let (hc_ok, sc_ok, st_ok, sigs_ok) = backend
            .otel_service_security_signals("billing-api", &tr, Some(50), &unrelated_deny)
            .await
            .unwrap();
        assert_eq!(hc_ok, 2);
        assert_eq!(sc_ok, 1);
        assert_eq!(st_ok, 1);
        assert_eq!(sigs_ok[0]["rule_name"], "Lateral Billing Probe");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn new_p1_1_otel_endpoints_enforce_strict_cross_tenant_isolation() {
        let dir = std::env::temp_dir().join(format!(
            "nano_otel_new_p1_1_tenants_{}",
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let otel_store = backend.otel_store();
        // Anchor to second +10 of the previous 60s bucket so `now` and `now + 5s`
        // deterministically share the same `step_secs = 60` bucket AND are always <= Utc::now().
        let now_ms = ((Utc::now().timestamp() - 60) / 60) * 60_000 + 10_000;
        let now = chrono::DateTime::from_timestamp_millis(now_ms).unwrap();
        let now_ns = now_ms * 1_000_000;

        let mk_span = |tenant: &str, tid: &str, sid: &str, svc: &str, host: &str| {
            let mut res_attrs = Map::new();
            res_attrs.insert("service.name".into(), json!(svc));
            res_attrs.insert("host.name".into(), json!(host));
            res_attrs.insert("deployment.environment".into(), json!("prod"));
            let mut attrs = Map::new();
            attrs.insert("url.path".into(), json!(format!("/{tenant}/checkout")));
            attrs.insert("user_agent.original".into(), json!("Chrome"));
            OtelSpanRecord {
                tenant_id: tenant.to_string(),
                trace_id: tid.to_string(),
                span_id: sid.to_string(),
                parent_span_id: String::new(),
                start_time_ns: now_ns,
                end_time_ns: now_ns + 50_000_000,
                duration_ns: 50_000_000,
                service_name: svc.to_string(),
                span_name: "GET /checkout".to_string(),
                span_kind: "SERVER".to_string(),
                status_code: "OK".to_string(),
                status_message: String::new(),
                http_method: Some("GET".to_string()),
                http_status_code: Some(200),
                http_route: Some("/checkout".to_string()),
                host_name: Some(host.to_string()),
                peer_ip: None,
                attributes: attrs,
                resource_attributes: res_attrs,
                events: Vec::new(),
            }
        };

        let mk_metric = |tenant: &str, name: &str, svc: &str, host: &str, region: &str, val: f64| {
            let mut res_attrs = Map::new();
            res_attrs.insert("service.name".into(), json!(svc));
            res_attrs.insert("host.name".into(), json!(host));
            res_attrs.insert("deployment.environment".into(), json!("prod"));
            let mut attrs = Map::new();
            attrs.insert("region".into(), json!(region));
            OtelMetricPoint {
                tenant_id: tenant.to_string(),
                metric_name: name.to_string(),
                metric_type: "gauge".to_string(),
                unit: "1".to_string(),
                timestamp_ms: now_ms,
                value_f64: val,
                count: 1,
                sum: val,
                aggregation_temporality: 2,
                bucket_counts: Vec::new(),
                explicit_bounds: Vec::new(),
                service_name: svc.to_string(),
                host_name: Some(host.to_string()),
                attributes: attrs,
                resource_attributes: res_attrs,
            }
        };

        let trace_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let trace_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        otel_store
            .append_spans(vec![
                mk_span("tenant-a", trace_a, "1111111111111111", "svc-alpha", "host-alpha"),
                mk_span("tenant-b", trace_b, "2222222222222222", "svc-beta", "host-beta"),
            ])
            .unwrap();
        otel_store
            .append_metrics(vec![
                mk_metric("tenant-a", "alpha.cpu", "svc-alpha", "host-alpha", "us-east-a", 0.88),
                mk_metric("tenant-a", "system.cpu.utilization", "svc-alpha", "host-alpha", "us-east-a", 0.88),
                mk_metric("tenant-b", "beta.cpu", "svc-beta", "host-beta", "eu-west-b", 0.42),
                mk_metric("tenant-b", "system.cpu.utilization", "svc-beta", "host-beta", "eu-west-b", 0.42),
            ])
            .unwrap();

        let tr = TimeRange {
            start: now - Duration::minutes(10),
            end: now + Duration::minutes(10),
        };

        // 1. Trace waterfall: tenant-b MUST NOT see tenant-a's trace (nor unscoped default!).
        let (ta_spans, _) = backend
            .otel_get_trace_for_tenant(Some("tenant-a"), trace_a, 100)
            .await
            .unwrap();
        assert_eq!(ta_spans.len(), 1);
        let (tb_cross, _) = backend
            .otel_get_trace_for_tenant(Some("tenant-b"), trace_a, 100)
            .await
            .unwrap();
        assert!(tb_cross.is_empty(), "tenant-b must NEVER read tenant-a trace");
        let (default_cross, _) = backend.otel_get_trace(trace_a, 100).await.unwrap();
        assert!(
            default_cross.is_empty(),
            "unscoped legacy call must fail closed to default tenant and never read tenant-a"
        );

        // 2. List traces: tenant-b sees ONLY trace_b.
        let tb_traces = backend
            .otel_list_traces_for_tenant(Some("tenant-b"), &tr, &TraceListFilters::default())
            .await
            .unwrap();
        assert_eq!(tb_traces.len(), 1);
        assert_eq!(tb_traces[0]["trace_id"], trace_b);

        // 3. Services overview & service detail: tenant-b sees ONLY svc-beta, never svc-alpha.
        let (tb_svcs, tb_total) = backend
            .otel_services_overview_for_tenant(
                Some("tenant-b"),
                &tr,
                60,
                &ServicesOverviewFilters::default(),
                None,
                0,
                Some(20),
            )
            .await
            .unwrap();
        assert_eq!(tb_total, 1);
        assert_eq!(tb_svcs[0]["service"], "svc-beta");

        let tb_alpha_detail = backend
            .otel_service_detail_for_tenant(Some("tenant-b"), "svc-alpha", &tr, 60, Some(10))
            .await
            .unwrap();
        assert_eq!(tb_alpha_detail["endpoints"].as_array().unwrap().len(), 0);
        assert_eq!(tb_alpha_detail["exemplars"].as_array().unwrap().len(), 0);

        // 4. Infra hosts: tenant-b sees ONLY host-beta.
        let (tb_hosts, tb_host_total) = backend
            .otel_infra_hosts_for_tenant(
                Some("tenant-b"),
                &tr,
                &InfraHostsFilters::default(),
                None,
                0,
                Some(20),
            )
            .await
            .unwrap();
        assert_eq!(tb_host_total, 1);
        assert_eq!(tb_hosts[0]["host"], "host-beta");

        // 5. Metrics timeseries, catalog, tag keys, tag values & monitor eval: zero cross-tenant leak!
        let mq = MetricQuery {
            metric_name: "alpha.cpu",
            service_name: None,
            agg: MetricAgg::Avg,
            step_secs: 60,
            group_by: None,
            filters: &[],
        };
        let ta_series = backend
            .otel_metric_timeseries_v2_for_tenant(Some("tenant-a"), &mq, &tr)
            .await
            .unwrap();
        assert_eq!(ta_series.len(), 1);
        let tb_series = backend
            .otel_metric_timeseries_v2_for_tenant(Some("tenant-b"), &mq, &tr)
            .await
            .unwrap();
        assert!(tb_series.is_empty(), "tenant-b must not read tenant-a metric series");

        let (tb_names, _, _) = backend
            .otel_list_metric_names_for_tenant(Some("tenant-b"), None, 24)
            .await
            .unwrap();
        assert!(tb_names.iter().all(|r| r["metric_name"] != "alpha.cpu"));
        assert!(tb_names.iter().any(|r| r["metric_name"] == "beta.cpu"));

        let tb_tag_keys = backend
            .otel_list_metric_tag_keys_for_tenant(Some("tenant-b"), "alpha.cpu", &tr)
            .await
            .unwrap();
        assert!(tb_tag_keys.is_empty());

        let tb_tag_vals = backend
            .otel_list_metric_tag_values_for_tenant(Some("tenant-b"), "system.cpu.utilization", "region", &tr)
            .await
            .unwrap();
        assert_eq!(tb_tag_vals, vec!["eu-west-b".to_string()]);

        let mon = MetricMonitor {
            id: Uuid::now_v7(),
            name: "alpha-cpu".into(),
            metric_name: "alpha.cpu".into(),
            agg: "avg".into(),
            service_name: None,
            group_by: None,
            filters: Vec::new(),
            comparator: nanosiem_core::observability::MonitorComparator::Gt,
            threshold: 0.5,
            window_secs: 600,
            eval_interval_secs: 60,
            enabled: true,
            created_by: None,
            created_at: now,
            updated_at: now,
        };
        let (ta_sum, _) = backend
            .otel_evaluate_metric_monitor_for_tenant(Some("tenant-a"), &mon, now)
            .await
            .unwrap();
        assert_eq!(ta_sum.breaching, 1);
        let (tb_sum, _) = backend
            .otel_evaluate_metric_monitor_for_tenant(Some("tenant-b"), &mon, now)
            .await
            .unwrap();
        assert_eq!(tb_sum.breaching, 0);
        assert_eq!(tb_sum.no_data, 1);

        // 6. Service security signals & interactive nPL `dataset=spans` / `dataset=metrics`.
        let (tb_hc, _, _, _) = backend
            .otel_service_security_signals_for_tenant(
                Some("tenant-b"),
                "svc-alpha",
                &tr,
                Some(20),
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap();
        assert_eq!(tb_hc, 0, "tenant-b must see 0 entities for tenant-a service");

        let parsed_star = nanosiem_core::query::parse_query("*").unwrap();
        let ds_req = SearchRequest {
            query: "*".to_string(),
            time_range: TimeRangeInput::new(tr.start, tr.end),
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some("spans".to_string()),
            deep_scan: None,
        };
        let tb_spans_resp = backend
            .execute_otel_spans_dataset_for_tenant_sync(
                Some("tenant-b"),
                &ds_req,
                &parsed_star,
                &ScopeSet::unrestricted(),
                0,
            )
            .unwrap();
        assert_eq!(tb_spans_resp.total_count, 1);
        assert_eq!(tb_spans_resp.results[0]["service_name"], "svc-beta");

        let tb_metrics_resp = backend
            .execute_otel_metrics_dataset_for_tenant_sync(
                Some("tenant-b"),
                &ds_req,
                &parsed_star,
                &ScopeSet::unrestricted(),
                0,
            )
            .unwrap();
        assert_eq!(tb_metrics_resp.total_count, 2);
        assert!(tb_metrics_resp
            .results
            .iter()
            .all(|r| r["service_name"] == "svc-beta"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w10_p1_8_multi_vm_direct_otel_read_syncs_from_object_store_on_ro_data_dir() {
        use nano_spool::storage::otel_store::{
            OtelMetricPoint, OtelSpanRecord, OtelStore,
        };
        use nano_spool::storage::{
            ColdTierConfig, InMemorySegmentCatalog, LocalFsObjectStore, ObjectStore, SegmentCatalog,
        };

        let root = std::env::temp_dir().join(format!("w10_p1_8_mvm_otel_{}", Uuid::now_v7()));
        let producer_dir = root.join("producer");
        let obj_dir = root.join("objects");
        let ro_data_dir = root.join("ro_data");
        std::fs::create_dir_all(&producer_dir).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        std::fs::create_dir_all(&ro_data_dir).unwrap();

        let now_ms = Utc::now().timestamp_millis();
        let now_ns = now_ms * 1_000_000;
        let trace_id = "fedcba9876543210fedcba9876543210";

        // 1. Producer writes OTLP spans + metrics with Multi-VM ObjectStore replication under `otel`.
        let obj_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let prod_otel = OtelStore::open_under_data_dir(&producer_dir)
            .unwrap()
            .with_object_store(Arc::clone(&obj_store), "otel", "ingest-node-1");

        let mut res_attrs = Map::new();
        res_attrs.insert("service.name".into(), json!("remote-checkout"));
        res_attrs.insert("host.name".into(), json!("mvm-node-1"));

        prod_otel
            .append_spans(vec![OtelSpanRecord {
                tenant_id: "tenant-mvm".to_string(),
                trace_id: trace_id.to_string(),
                span_id: "1234567890abcdef".to_string(),
                parent_span_id: String::new(),
                service_name: "remote-checkout".to_string(),
                span_name: "POST /checkout".to_string(),
                span_kind: "SERVER".to_string(),
                start_time_ns: now_ns,
                end_time_ns: now_ns + 25_000_000,
                duration_ns: 25_000_000,
                status_code: "OK".to_string(),
                status_message: String::new(),
                http_method: Some("POST".to_string()),
                http_status_code: Some(200),
                http_route: Some("/checkout".to_string()),
                host_name: Some("mvm-node-1".to_string()),
                peer_ip: None,
                attributes: Map::new(),
                resource_attributes: res_attrs.clone(),
                events: Vec::new(),
            }])
            .unwrap();
        prod_otel
            .append_metrics(vec![OtelMetricPoint {
                tenant_id: "tenant-mvm".to_string(),
                metric_name: "mvm.remote.latency_ms".to_string(),
                metric_type: "gauge".to_string(),
                unit: "ms".to_string(),
                timestamp_ms: now_ms,
                value_f64: 25.0,
                count: 1,
                sum: 25.0,
                aggregation_temporality: 2,
                bucket_counts: Vec::new(),
                explicit_bounds: Vec::new(),
                service_name: "remote-checkout".to_string(),
                host_name: Some("mvm-node-1".to_string()),
                attributes: Map::new(),
                resource_attributes: res_attrs,
            }])
            .unwrap();

        // 2. Make consumer's `ro_data_dir` read-only (`0o555`) to simulate `:ro` Multi-VM mount!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ro_data_dir, std::fs::Permissions::from_mode(0o555))
                .unwrap();
        }

        let catalog = Arc::new(InMemorySegmentCatalog::new());
        catalog.ensure_schema().await.unwrap();
        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &ro_data_dir,
                catalog,
                Arc::clone(&obj_store),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        // 3. Call OTLP read paths DIRECTLY without ANY prior log search or `/health` call!
        let (spans, truncated) = backend
            .otel_get_trace_for_tenant(Some("tenant-mvm"), trace_id, 100)
            .await
            .unwrap();
        assert!(!truncated);
        assert_eq!(
            spans.len(),
            1,
            "direct Multi-VM OTel trace read must sync from ObjectStore into writable cache dir"
        );
        assert_eq!(spans[0]["service_name"], "remote-checkout");

        let (mnames, _, _) = backend
            .otel_list_metric_names_for_tenant(Some("tenant-mvm"), None, 24)
            .await
            .unwrap();
        assert!(
            mnames.iter().any(|r| r["metric_name"] == "mvm.remote.latency_ms"),
            "direct Multi-VM OTel metric read must see synced remote metrics, got {mnames:?}"
        );

        // Cross-tenant isolation still holds after sync!
        let (other_spans, _) = backend
            .otel_get_trace_for_tenant(Some("tenant-other"), trace_id, 100)
            .await
            .unwrap();
        assert!(other_spans.is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&ro_data_dir, std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn rc16_single_vm_boot_order_race_attaches_to_local_otel_after_startup() {
        use nano_spool::storage::otel_store::{OtelMetricPoint, OtelSpanRecord, OtelStore};
        use nano_spool::storage::{
            ColdTierConfig, InMemorySegmentCatalog, LocalFsObjectStore, SegmentCatalog,
        };
        use serde_json::Map;

        let root = std::env::temp_dir().join(format!(
            "nano_rc16_boot_race_{}",
            Uuid::now_v7()
        ));
        let data_dir = root.join("shared_data");
        let obj_dir = root.join("object_store");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&obj_dir).unwrap();
        let obj_store: Arc<dyn nano_spool::storage::ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        catalog.ensure_schema().await.unwrap();

        // 1. Open Multi-VM backend BEFORE `<data_dir>/otel/{spans,metrics}` exist (simulating
        //    `nanosiem-api` / `nanosiem-jobs` booting before `nanosiem-ingest` receives OTLP).
        assert!(!data_dir.join("otel").join("spans").exists());
        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &data_dir,
                catalog,
                Arc::clone(&obj_store),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        assert!(!backend.has_local_otel_dirs());
        // Force initial `otel_store_opt()` resolution while local `otel/` does not exist yet.
        let (initial_metrics, _, _) = backend
            .otel_list_metric_names_for_tenant(Some("default"), None, 24)
            .await
            .unwrap();
        assert!(initial_metrics.is_empty());

        // 2. Now `nanosiem-ingest` creates `<data_dir>/otel/{spans,metrics}` and appends data
        //    ONLY locally (zero ObjectStore upload).
        let writer = OtelStore::open_under_data_dir(&data_dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let trace_id = "beef0000000000000000000000000042";
        writer
            .append_spans(vec![OtelSpanRecord {
                tenant_id: "default".to_string(),
                trace_id: trace_id.to_string(),
                span_id: "0000000000000042".to_string(),
                parent_span_id: String::new(),
                service_name: "late-boot-svc".to_string(),
                span_name: "GET /health".to_string(),
                span_kind: "SERVER".to_string(),
                start_time_ns: now_ms * 1_000_000,
                end_time_ns: (now_ms + 25) * 1_000_000,
                duration_ns: 25_000_000,
                status_code: "OK".to_string(),
                status_message: String::new(),
                http_method: Some("GET".to_string()),
                http_status_code: Some(200),
                http_route: Some("/health".to_string()),
                host_name: Some("single-vm-host".to_string()),
                peer_ip: None,
                attributes: Map::new(),
                resource_attributes: Map::new(),
                events: Vec::new(),
            }])
            .unwrap();
        writer
            .append_metrics(vec![OtelMetricPoint {
                tenant_id: "default".to_string(),
                metric_name: "late.boot.cpu".to_string(),
                metric_type: "gauge".to_string(),
                unit: "1".to_string(),
                timestamp_ms: now_ms,
                value_f64: 0.42,
                count: 1,
                sum: 0.42,
                aggregation_temporality: 2,
                bucket_counts: Vec::new(),
                explicit_bounds: Vec::new(),
                service_name: "late-boot-svc".to_string(),
                host_name: Some("single-vm-host".to_string()),
                attributes: Map::new(),
                resource_attributes: Map::new(),
            }])
            .unwrap();

        // 3. Backend MUST dynamically detect and attach to `<data_dir>/otel` without restart!
        assert!(backend.has_local_otel_dirs());
        let (spans, _) = backend
            .otel_get_trace_for_tenant(Some("default"), trace_id, 100)
            .await
            .unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0]["service_name"], "late-boot-svc");

        let (mnames, _, _) = backend
            .otel_list_metric_names_for_tenant(Some("default"), None, 24)
            .await
            .unwrap();
        assert!(mnames.iter().any(|r| r["metric_name"] == "late.boot.cpu"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn rc16_metric_monitor_lifecycle_does_not_truncate_at_100_series() {
        use nano_spool::storage::otel_store::{OtelMetricPoint, OtelStore};
        use nanosiem_core::observability::{MetricMonitor, MonitorComparator};
        use serde_json::Map;

        let dir = std::env::temp_dir().join(format!(
            "nano_rc16_monitor_cap_{}",
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = OtelStore::open_under_data_dir(&dir).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis() - 5_000;

        let mut points = Vec::new();
        for idx in 0..125usize {
            let mut attrs = Map::new();
            attrs.insert("host".into(), serde_json::json!(format!("node-{idx:03}")));
            points.push(OtelMetricPoint {
                tenant_id: "default".to_string(),
                metric_name: "system.cpu.utilization".to_string(),
                metric_type: "gauge".to_string(),
                unit: "1".to_string(),
                timestamp_ms: now_ms,
                value_f64: 0.95,
                count: 1,
                sum: 0.95,
                aggregation_temporality: 2,
                bucket_counts: Vec::new(),
                explicit_bounds: Vec::new(),
                service_name: "edge-fleet".to_string(),
                host_name: Some(format!("node-{idx:03}")),
                attributes: attrs,
                resource_attributes: Map::new(),
            });
        }
        store.append_metrics(points).unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let monitor = MetricMonitor {
            id: Uuid::now_v7(),
            name: "fleet-cpu-high".to_string(),
            metric_name: "system.cpu.utilization".to_string(),
            service_name: Some("edge-fleet".to_string()),
            agg: "avg".to_string(),
            group_by: Some("host".to_string()),
            filters: vec![],
            comparator: MonitorComparator::Gt,
            threshold: 0.8,
            window_secs: 300,
            eval_interval_secs: 60,
            enabled: true,
            created_by: None,
            created_at: now,
            updated_at: now,
        };

        // UI preview path truncates to 100 rows and sets `summary.truncated = true`.
        let (preview_summary, preview_rows) = backend
            .otel_evaluate_metric_monitor_for_tenant(Some("default"), &monitor, now)
            .await
            .unwrap();
        assert_eq!(preview_summary.series, 125);
        assert_eq!(preview_summary.breaching, 125);
        assert!(preview_summary.truncated);
        assert_eq!(preview_rows.len(), 100);

        // Scheduler lifecycle path preserves ALL 125 series so series #101..125 alert/recover!
        let (lc_summary, lc_rows) = backend
            .otel_evaluate_metric_monitor_lifecycle_for_tenant(Some("default"), &monitor, now)
            .await
            .unwrap();
        assert_eq!(lc_summary.series, 125);
        assert_eq!(lc_summary.breaching, 125);
        assert!(!lc_summary.truncated);
        assert_eq!(lc_rows.len(), 125);
        assert!(lc_rows.iter().all(|r| r.breaching));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cf2_span_and_metric_into_npl_row_moving_conversion_parity() {
        use nano_spool::storage::otel_store::{OtelMetricPoint, OtelSpanRecord};
        use serde_json::Map;

        let mut attrs = Map::new();
        attrs.insert("http.route".into(), json!("/v1/pay"));
        attrs.insert("client.address".into(), json!("10.20.30.40"));
        attrs.insert("service_name".into(), json!("should-not-clobber-top-level"));
        attrs.insert("attributes".into(), json!("should-not-clobber-nested"));

        let mut rattrs = Map::new();
        rattrs.insert("host.name".into(), json!("pay-node-7"));
        rattrs.insert("service.version".into(), json!("2.5.0"));

        let span = OtelSpanRecord {
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            span_id: "1111222233334444".into(),
            parent_span_id: String::new(),
            service_name: "payments".into(),
            span_name: "POST /v1/pay".into(),
            span_kind: "SERVER".into(),
            start_time_ns: 1_760_000_000_000_000_000,
            end_time_ns: 1_760_000_000_050_000_000,
            duration_ns: 50_000_000,
            status_code: "OK".into(),
            status_message: String::new(),
            http_method: Some("POST".into()),
            http_status_code: Some(200),
            http_route: Some("/v1/pay".into()),
            host_name: Some("pay-node-7".into()),
            peer_ip: Some("10.20.30.40".into()),
            attributes: attrs.clone(),
            resource_attributes: rattrs.clone(),
            events: vec![json!({"name": "evt"})],
            tenant_id: "tenant-1".into(),
        };

        let wf = span_into_waterfall_json(span.clone());
        assert_eq!(wf["service_name"], "payments");
        assert_eq!(wf["src_ip"], "10.20.30.40");
        assert_eq!(wf["host"], "pay-node-7");
        assert_eq!(wf["attributes"]["http.route"], "/v1/pay");
        assert_eq!(wf["resource_attributes"]["service.version"], "2.5.0");

        let row = span_into_npl_row(span);
        assert_eq!(row["service_name"], "payments");
        assert_eq!(row["src_ip"], "10.20.30.40");
        assert_eq!(row["host"], "pay-node-7");
        assert_eq!(row["http.route"], "/v1/pay");
        assert_eq!(row["service.version"], "2.5.0");
        assert!(row["attributes"].is_object());
        assert_eq!(row["attributes"]["http.route"], "/v1/pay");
        assert_eq!(row["resource_attributes"]["service.version"], "2.5.0");

        let pt = OtelMetricPoint {
            metric_name: "http.server.duration".into(),
            metric_type: "histogram".into(),
            service_name: "payments".into(),
            host_name: Some("pay-node-7".into()),
            timestamp_ms: 1_760_000_000_000,
            value_f64: 42.5,
            count: 3,
            sum: 127.5,
            unit: "ms".into(),
            attributes: attrs,
            resource_attributes: rattrs,
            aggregation_temporality: 2,
            bucket_counts: vec![1, 2],
            explicit_bounds: vec![10.0, 100.0],
            tenant_id: "tenant-1".into(),
        };
        let mrow = metric_into_npl_row(pt);
        assert_eq!(mrow["metric_name"], "http.server.duration");
        assert_eq!(mrow["service_name"], "payments");
        assert_eq!(mrow["host_name"], "pay-node-7");
        assert_eq!(mrow["http.route"], "/v1/pay");
        assert_eq!(mrow["service.version"], "2.5.0");
        assert_eq!(mrow["bucket_counts"], json!([1, 2]));
        assert!(mrow["attributes"].is_object());
        assert_eq!(mrow["attributes"]["http.route"], "/v1/pay");
    }

    #[test]
    fn otel_spans_metrics_and_service_signals_honor_cancel_token() {
        let dir = std::env::temp_dir().join(format!("nano_otel_cancel_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let now = Utc::now();
        let tr_in = TimeRangeInput::new(now - chrono::Duration::hours(1), now);
        let tr = TimeRange {
            start: now - chrono::Duration::hours(1),
            end: now,
        };
        let parsed = nanosiem_core::parse_query("*").unwrap();
        let req = SearchRequest {
            query: "*".to_string(),
            time_range: tr_in,
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some("spans".to_string()),
            deep_scan: None,
        };

        let cancel = super::super::agentlane::AgentLaneCancelToken::new();
        cancel.cancel();

        let err_spans = backend
            .execute_otel_spans_dataset_for_tenant_sync_with_cancel(
                None,
                &req,
                &parsed,
                &ScopeSet::unrestricted(),
                0,
                Some(&cancel),
            )
            .expect_err("cancelled spans search must return Cancelled");
        assert!(matches!(err_spans, SearchError::Cancelled));

        let err_metrics = backend
            .execute_otel_metrics_dataset_for_tenant_sync_with_cancel(
                None,
                &req,
                &parsed,
                &ScopeSet::unrestricted(),
                0,
                Some(&cancel),
            )
            .expect_err("cancelled metrics search must return Cancelled");
        assert!(matches!(err_metrics, SearchError::Cancelled));

        let err_sigs = backend
            .otel_service_security_signals_for_tenant_sync_with_cancel(
                None,
                "billing-api",
                &tr,
                Some(50),
                &ScopeSet::unrestricted(),
                None,
                Some(&cancel),
            )
            .expect_err("cancelled service signals must return Cancelled");
        assert!(matches!(err_sigs, SearchError::Cancelled));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
