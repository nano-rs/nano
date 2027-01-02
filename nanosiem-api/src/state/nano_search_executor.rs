// SPDX-License-Identifier: AGPL-3.0-or-later

//! [`ExternalSearchExecutor`] implementation backed directly by stateless
//! [`nanosiem_search::NanoOcsfBackend`].
//!
//! Attached onto both `AppState.search_service` and `AppState.user_search_service`
//! before they are cloned into `ReportService`, `ShadowInvestigationService`,
//! `MelodService`, `SoarExecutor`, `TuningOrchestrator`, `EvidencePackService`, and
//! `NotebookChat`, ensuring zero ClickHouse requests (`http://127.0.0.1:1`) in
//! `nanostore` mode.

use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::search::display_sql::DisplaySql;
use nanosiem_core::search::external_executor::{
    current_gdpr_tenant, resolve_default_gdpr_tenant_id,
};
use nanosiem_core::search::service::{
    DynamicFieldBucket, DynamicFieldInventory, FieldStatsOutcome, RawSqlAuditAccess,
};
use nanosiem_core::search::{
    ErrorSuggestion, ExternalSearchExecutor, FieldStatistics, FieldValueInfo, RawSqlRequest,
    SearchError, SearchRequest, SearchResponse, TimeRangeInput,
};
use nanosiem_search::error::SearchError as NanoSearchError;
use nanosiem_search::handlers::{
    ExplainRequest, FieldInventoryRequest, FieldStatsRequest, FieldValuesRequest,
};
use nanosiem_search::nano_ocsf::agentlane::{
    AgentLaneCancelToken, AgentLaneError, AgentLaneExecutor, AgentLaneQuota, AgentLaneSqlRequest,
};
use nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane;
use nanosiem_search::nano_ocsf::lanes::{
    is_background_priority, is_priority0_priority, QueryLane,
};
use nanosiem_search::nano_ocsf::CancelTokenDropGuard;
use nanosiem_search::NanoOcsfBackend;

/// Default lookback window when `get_dynamic_field_inventory` is called without
/// an explicit time range (matches `SearchService::EXT_FIELD_NAMES_DISCOVERY_WINDOW_MINUTES`).
const DEFAULT_INVENTORY_WINDOW_MINUTES: i64 = 15;

/// Pluggable [`ExternalSearchExecutor`] routing `nanosiem_core::SearchService`
/// directly into an in-process [`NanoOcsfBackend`].
pub(crate) struct NanoOcsfCoreSearchExecutor {
    backend: Arc<NanoOcsfBackend>,
    sql_executor: Arc<AgentLaneExecutor>,
    /// Lane applied when `request.priority` is `None` (e.g. `QueryLane::Priority0` for
    /// tuning scorers & scheduled detections, `QueryLane::Interactive` for general services).
    default_lane: QueryLane,
    /// Whether callers through this executor are trusted internal services allowed to
    /// enter `QueryLane::Priority0`. `false` for `user_search_service` so untrusted
    /// user/UI requests can never self-elevate to Priority 0.
    allow_priority0: bool,
}

impl NanoOcsfCoreSearchExecutor {
    /// Construct a single cgroup-sized [`AgentLaneExecutor`] intended to be shared (`Arc::clone`)
    /// across all internal/user `NanoOcsfCoreSearchExecutor` instances on `AppState` (Carbon #480 #1).
    pub(crate) fn new_sized_sql_executor() -> Arc<AgentLaneExecutor> {
        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        let quota = AgentLaneQuota::custom(16, 6_000, 10_000, 60, 1024).clamped_to_sizing(&sizing);
        let global_conc = AgentLaneQuota::sized_global_sql_concurrency(16, &sizing);
        Arc::new(AgentLaneExecutor::with_global_concurrency(
            quota,
            global_conc,
        ))
    }

    #[allow(dead_code)]
    pub(crate) fn new(backend: Arc<NanoOcsfBackend>) -> Self {
        Self::with_shared_sql_executor(
            backend,
            Self::new_sized_sql_executor(),
            QueryLane::Interactive,
            true,
        )
    }

    /// Construct a trusted internal executor defaulting untagged queries to `default_lane`
    /// (used to isolate scheduled tuning scorers & Tier-1 detections on `QueryLane::Priority0`).
    #[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
    pub(crate) fn with_default_lane(
        backend: Arc<NanoOcsfBackend>,
        default_lane: QueryLane,
    ) -> Self {
        Self::with_shared_sql_executor(
            backend,
            Self::new_sized_sql_executor(),
            default_lane,
            true,
        )
    }

    /// Construct a user-traffic executor (`user_search_service`: dashboards, notebook chat,
    /// shadow investigation) that strictly clamps any `Priority0` attempt down to `Interactive`.
    pub(crate) fn for_user_traffic(backend: Arc<NanoOcsfBackend>) -> Self {
        Self::with_shared_sql_executor(
            backend,
            Self::new_sized_sql_executor(),
            QueryLane::Interactive,
            false,
        )
    }

    /// Construct an executor sharing an existing process/state-wide [`AgentLaneExecutor`]
    /// so multiple `SearchService` spines never multiply DuckDB SQL concurrency ceilings.
    pub(crate) fn with_shared_sql_executor(
        backend: Arc<NanoOcsfBackend>,
        sql_executor: Arc<AgentLaneExecutor>,
        default_lane: QueryLane,
        allow_priority0: bool,
    ) -> Self {
        Self {
            backend,
            sql_executor,
            default_lane,
            allow_priority0,
        }
    }

    fn resolve_lanes(&self, req: &mut SearchRequest) -> (QueryLane, SearchLane) {
        if let Some(raw) = req.priority.as_deref() {
            if is_priority0_priority(raw) {
                if self.allow_priority0 {
                    return (QueryLane::Priority0, SearchLane::Priority0);
                }
                self.backend.lane_controller().record_elevation_denied();
                req.priority = None;
                return (QueryLane::Interactive, SearchLane::Interactive);
            }
            if is_background_priority(raw) {
                // Trusted internal services (scheduled/manual reports, analytics jobs)
                // route to `QueryLane::Background` + `SearchLane::HeavyLongHaul` so
                // report exports honor `REPORT_RESULT_ROW_CAP` (50,000 rows) on the
                // isolated heavy DuckDB pool.
                if self.allow_priority0 {
                    return (QueryLane::Background, SearchLane::HeavyLongHaul);
                }
                // Fable R2 P2-18 + NAN-6531: explicit `"background"` demotion (used by
                // detection trips, correlator, and background asset refreshes on
                // `user_search_service`) enters `QueryLane::Background` AND
                // `SearchLane::Background` (bounded RAM, isolated background DuckDB gate —
                // never elevated to `HeavyLongHaul` AND never stealing `Interactive`
                // DuckDB permits). Untrusted `"analytics"` remains clamped to `Interactive`.
                if raw.trim().eq_ignore_ascii_case("background") {
                    return (QueryLane::Background, SearchLane::Background);
                }
                return (QueryLane::Interactive, SearchLane::Interactive);
            }
            return (QueryLane::Interactive, SearchLane::Interactive);
        }

        if self.default_lane == QueryLane::Priority0 && self.allow_priority0 {
            (QueryLane::Priority0, SearchLane::Priority0)
        } else {
            (self.default_lane, self.default_lane.default_search_lane())
        }
    }

    /// Return a tenant-scoped backend view bound to the task-local caller tenant
    /// ([`nanosiem_core::search::external_executor::with_gdpr_tenant`]), failing
    /// closed to the deployment default tenant ([`resolve_default_gdpr_tenant_id`])
    /// when no task-local tenant is bound so callers can never silently drop into
    /// an unscoped (`tenant_filter: None`) cross-tenant scan.
    fn effective_backend(&self) -> Arc<NanoOcsfBackend> {
        let tenant_id = current_gdpr_tenant()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(resolve_default_gdpr_tenant_id);
        self.backend.for_tenant(Some(tenant_id))
    }
}

fn map_nano_search_error(err: NanoSearchError) -> SearchError {
    match err {
        NanoSearchError::BadRequest(msg) | NanoSearchError::NotFound(msg) => {
            SearchError::SqlValidationError(msg)
        }
        NanoSearchError::Forbidden(msg) => SearchError::Forbidden(msg),
        NanoSearchError::ParseError(msg) => SearchError::ParseError(msg),
        NanoSearchError::StructuredParseError {
            message,
            position,
            line,
            column,
            token,
            expected,
            suggestions,
            formatted,
        } => SearchError::StructuredParseError {
            message,
            position,
            line,
            column,
            token,
            expected,
            suggestions: suggestions
                .into_iter()
                .map(|s| ErrorSuggestion {
                    description: s.description,
                    replacement: s.replacement,
                })
                .collect(),
            formatted,
        },
        NanoSearchError::QueryError(msg) => SearchError::SqlGenError(msg),
        NanoSearchError::InternalError(msg) => SearchError::Unavailable(msg),
        NanoSearchError::AdmissionDenied(msg) => SearchError::AdmissionDenied(msg),
        NanoSearchError::Cancelled => SearchError::Cancelled,
        NanoSearchError::JobNotReady(msg) | NanoSearchError::JobResultsInvalidated(msg) => {
            SearchError::JobResultsUnavailable(msg)
        }
        NanoSearchError::ViewTooLarge(msg) | NanoSearchError::ResourceExhausted(msg) => {
            SearchError::ResourceLimit(msg)
        }
        NanoSearchError::ViewMemoryBusy(msg) => SearchError::Unavailable(msg),
        NanoSearchError::QueryTimeout(_) => {
            let secs = std::env::var("NANO_SEARCH_QUERY_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&s| s > 0)
                .unwrap_or(45);
            SearchError::Timeout(secs.saturating_mul(1000))
        }
    }
}

fn map_agentlane_error(err: AgentLaneError) -> SearchError {
    match err {
        AgentLaneError::RateLimited { .. }
        | AgentLaneError::PoolBusy { .. }
        | AgentLaneError::SqlCheckerBusy => {
            SearchError::AdmissionDenied(err.to_string())
        }
        AgentLaneError::SqlRejected(msg) | AgentLaneError::BadRequest(msg) => {
            SearchError::SqlValidationError(msg)
        }
        AgentLaneError::PermissionDenied(msg) => SearchError::Forbidden(msg),
        AgentLaneError::QueryTimeout { timeout_secs } => {
            SearchError::Timeout(timeout_secs.saturating_mul(1000))
        }
        AgentLaneError::BackendUnavailable => SearchError::Unavailable(err.to_string()),
        other => SearchError::SqlGenError(other.to_string()),
    }
}

/// RAII guard that removes a registered cancellation token from `NanoOcsfBackend`
/// when `execute_search` finishes or its future is dropped.
struct InflightCancelGuard {
    backend: Arc<NanoOcsfBackend>,
    request_id: String,
}

impl Drop for InflightCancelGuard {
    fn drop(&mut self) {
        self.backend.unregister_inflight_cancel(&self.request_id);
    }
}

#[async_trait]
impl ExternalSearchExecutor for NanoOcsfCoreSearchExecutor {
    async fn execute_search(
        &self,
        mut request: SearchRequest,
        scope: &ScopeSet,
    ) -> Result<SearchResponse, SearchError> {
        let (query_lane, search_lane) = self.resolve_lanes(&mut request);
        let backend = self.effective_backend();
        let cancel_token = Arc::new(AgentLaneCancelToken::new());
        let mut drop_cancel = CancelTokenDropGuard::new(Some(Arc::clone(&cancel_token)));
        let _inflight_guard = request
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(|id| {
                let rid = id.to_string();
                backend.register_inflight_cancel(rid.clone(), Arc::clone(&cancel_token));
                InflightCancelGuard {
                    backend: Arc::clone(&backend),
                    request_id: rid,
                }
            });
        let result = backend
            .execute_search_with_cancel_tenant_lanes_and_progress(
                &request,
                scope,
                Some(cancel_token),
                None,
                query_lane,
                search_lane,
                None,
            )
            .await
            .map_err(map_nano_search_error);
        drop_cancel.disarm();
        result
    }

    async fn get_field_stats(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        requested_columns: Option<&[String]>,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<FieldStatsOutcome, SearchError> {
        let req = FieldStatsRequest {
            query: query.to_string(),
            start: time_range.start,
            end: time_range.end,
            request_id: None,
            columns: requested_columns.map(|cols| cols.to_vec()),
            dataset: dataset.map(str::to_string),
        };
        let resp = self
            .effective_backend()
            .field_stats_for_query(&req, scope)
            .await
            .map_err(map_nano_search_error)?;
        Ok(FieldStatsOutcome {
            fields: resp.fields,
            rows_examined: resp.rows_examined,
            row_cap: resp.row_cap,
            columns_dropped: false,
        })
    }

    async fn get_field_values(
        &self,
        field: &str,
        query: &str,
        time_range: &TimeRangeInput,
        limit: usize,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<Vec<FieldValueInfo>, SearchError> {
        let req = FieldValuesRequest {
            field: field.to_string(),
            query: query.to_string(),
            start: time_range.start,
            end: time_range.end,
            limit: limit.clamp(1, 1_000),
            dataset: dataset.map(str::to_string),
        };
        let resp = self
            .effective_backend()
            .field_values(&req, scope)
            .await
            .map_err(map_nano_search_error)?;
        Ok(resp.values)
    }

    async fn fetch_log_by_id(
        &self,
        id: &str,
        _time_range: Option<&TimeRangeInput>,
        _source_type: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<Option<serde_json::Value>, SearchError> {
        self.effective_backend()
            .fetch_log_by_id(id, scope)
            .await
            .map_err(map_nano_search_error)
    }

    async fn get_dynamic_field_inventory(
        &self,
        bucket: DynamicFieldBucket,
        query: Option<&str>,
        time_range: Option<&TimeRangeInput>,
        scope: &ScopeSet,
    ) -> Result<DynamicFieldInventory, SearchError> {
        let now = Utc::now();
        let (start, end) = match time_range {
            Some(tr) => (tr.start, tr.end),
            None => (now - Duration::minutes(DEFAULT_INVENTORY_WINDOW_MINUTES), now),
        };
        let req = FieldInventoryRequest {
            query: query
                .map(str::trim)
                .filter(|q| !q.is_empty())
                .unwrap_or("*")
                .to_string(),
            start,
            end,
            bucket: Some(bucket),
            request_id: None,
            dataset: None,
        };
        self.effective_backend()
            .field_inventory(&req, scope)
            .await
            .map_err(map_nano_search_error)
    }

    async fn explain(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        table_view: bool,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<String, SearchError> {
        let req = ExplainRequest {
            query: query.to_string(),
            time_range: time_range.clone(),
            table_view,
            dataset: dataset.map(str::to_string),
        };
        let resp = self
            .effective_backend()
            .explain_query(&req, scope)
            .await
            .map_err(map_nano_search_error)?;
        Ok(resp.sql.into_string())
    }

    async fn execute_raw_sql(
        &self,
        request: RawSqlRequest,
        scope: &ScopeSet,
        audit: RawSqlAuditAccess,
    ) -> Result<SearchResponse, SearchError> {
        let started = Instant::now();
        let effective_scope = match audit {
            RawSqlAuditAccess::Visible => scope.clone(),
            RawSqlAuditAccess::Hidden => nanosiem_core::auth::compose_viewer_scope(scope, false)
                .with_signals_denied(scope.signals_denied())
                .with_watch_tenant(scope.watch_tenant().map(str::to_string)),
        };
        let offset = request.offset.unwrap_or(0);
        let requested_limit = request.limit.unwrap_or(1_000).clamp(1, 10_000);
        let fetch_limit = requested_limit.saturating_add(offset).min(10_000);
        let rewritten_sql =
            nanosiem_core::sql_hygiene::rewrite_legacy_ocsf_table_refs(request.sql.trim());
        let sql_req = AgentLaneSqlRequest {
            sql: rewritten_sql.trim_end_matches(';').to_string(),
            time_range: Some(request.time_range.clone()),
            limit: Some(fetch_limit),
        };
        let backend = self.effective_backend();
        let allow_enrichment_views =
            nanosiem_core::reports::service::current_enrichment_views_access();
        let sql_resp = self
            .sql_executor
            .execute_sql_with_quota_and_enrichment_access(
                &backend,
                "internal:search_service",
                &sql_req,
                &effective_scope,
                None,
                allow_enrichment_views,
            )
            .await
            .map_err(map_agentlane_error)?;

        let total_count = sql_resp.row_count as u64;
        let sql_truncated = sql_resp.truncated;
        let results: Vec<serde_json::Value> = sql_resp
            .rows
            .into_iter()
            .skip(offset)
            .take(requested_limit)
            .map(|row| {
                let map: serde_json::Map<String, serde_json::Value> = row.into_iter().collect();
                serde_json::Value::Object(map)
            })
            .collect();

        let mut stats = FieldStatistics::new();
        for row in &results {
            stats.process_row(row);
        }
        let fields = stats.get_field_info(10);
        let execution_time_ms = started.elapsed().as_millis() as u64;
        // A3.5: Emit explicit `SQL_SCAN_TRUNCATED` warning instead of silently dropping `sql_resp.truncated`.
        // COORDINATOR MERGE HOOK (W12-SEARCH-TRUNCATED): mirror `sql_truncated` onto
        // `SearchResponse.truncated` once added to `nanosiem-core`.
        let warnings = sql_truncated.then(|| {
            vec![nanosiem_core::search::QueryWarningOutput {
                severity: "warning".to_string(),
                code: "SQL_SCAN_TRUNCATED".to_string(),
                message: format!(
                    "SQL query scan or output exceeded the row cap ({total_count} rows returned); results were truncated"
                ),
                suggestion: Some(
                    "Narrow the time range, add selective WHERE predicates, or aggregate with GROUP BY"
                        .to_string(),
                ),
                impact: Some(format!("Truncated SQL output to {total_count} rows")),
            }]
        });

        let truncated = sql_truncated
            || nanosiem_core::search::compute_truncated_from_warnings(warnings.as_deref());
        Ok(SearchResponse {
            results,
            total_count,
            execution_time_ms,
            server_wall_ms: Some(execution_time_ms),
            queue_wait_ms: None,
            fields,
            generated_sql: Some(DisplaySql::user_authored(&sql_req.sql)),
            histogram: None,
            warnings,
            cost_score: None,
            display_type: None,
            column_order: if sql_resp.columns.is_empty() {
                None
            } else {
                Some(sql_resp.columns)
            },
            truncated,
            deep_scan: None,
        })
    }

    async fn cancel_queries(&self, query_ids: &[String]) -> Result<bool, SearchError> {
        let mut cancelled = false;
        for id in query_ids {
            if self.backend.cancel_inflight_query(id) {
                cancelled = true;
            }
        }
        Ok(cancelled)
    }

    async fn resolve_window_source_types_from_metadata(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        scope: &ScopeSet,
    ) -> Result<
        Option<nanosiem_core::search::external_executor::MetadataProvenanceResolution>,
        SearchError,
    > {
        let raw_tenant = current_gdpr_tenant()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(resolve_default_gdpr_tenant_id);
        let tenant_id = nanosiem_core::search::external_executor::normalize_gdpr_tenant_id(&raw_tenant);
        let backend = self.backend.for_tenant(Some(tenant_id.clone()));
        // P0 #1: use the checked pinned snapshot path so any Multi-VM catalog
        // refresh warning/degradation/error fails closed (`Ok(None)`) instead of
        // trusting a potentially stale mirror.
        let Some(snapshot) =
            nanosiem_search::internal_dashboards::metadata_snapshot_checked_for_provenance(&backend)
        else {
            return Ok(None);
        };
        Ok(resolve_provenance_from_metadata_snapshot(
            query,
            time_range,
            scope,
            &tenant_id,
            &snapshot,
            None,
        ))
    }

    fn max_concurrent_queries(&self) -> Option<usize> {
        let global =
            nano_spool::query::gear2_duckdb::global_duckdb_concurrency_gate().max_concurrent();
        let lane = self
            .default_lane
            .default_search_lane()
            .duckdb_gate()
            .max_concurrent();
        Some(global.min(lane).max(1))
    }
}

#[derive(Default)]
struct MetadataProvenanceConstraints {
    allowed_classes: Option<std::collections::BTreeSet<u32>>,
    allowed_sources: Option<std::collections::BTreeSet<String>>,
    /// `true` when the expression contains any predicate beyond `*` and exact
    /// `class_uid` / `metadata.log_source` / `source_type` equality/IN constraints.
    has_additional_predicates: bool,
}

fn value_as_u32(val: &nanosiem_core::query::Value) -> Option<u32> {
    match val {
        nanosiem_core::query::Value::Number(n)
            if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 && *n <= u32::MAX as f64 =>
        {
            Some(*n as u32)
        }
        nanosiem_core::query::Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn value_as_source_type(val: &nanosiem_core::query::Value) -> Option<String> {
    match val {
        nanosiem_core::query::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.contains('*') || trimmed.contains('?') {
                None
            } else {
                Some(trimmed.to_ascii_lowercase())
            }
        }
        _ => None,
    }
}

fn is_source_type_filter_key(key: &str) -> bool {
    matches!(
        key,
        "metadata.log_source" | "source_type" | "_source_type" | "sourcetype"
    )
}

/// Walk a `FilterExpr` returned by `expand_source_type_alias_positive` and collect every
/// canonical `source_type` equality literal that the alias can match at query execution time.
///
/// Returns `true` ONLY when every branch strictly constrains `source_type` via equality (sound
/// upper bound); sets `has_composite_predicate = true` whenever any branch also constrains a
/// non-source field (e.g. `zeek_dns` -> `zeek` + `class_uid=4003`, `zeek_conn` -> `zeek` +
/// `class_uid=4001` + `metadata.log_name="conn"`). Any unrecognized or non-equality source
/// expression returns `false` so the caller fails closed to an unconstrained source superset.
fn collect_expanded_source_types(
    expr: &nano_spool::types::FilterExpr,
    sources: &mut std::collections::BTreeSet<String>,
    has_composite_predicate: &mut bool,
) -> bool {
    use nano_spool::types::{CmpOp, FilterExpr};
    match expr {
        FilterExpr::Or(children) => {
            !children.is_empty()
                && children
                    .iter()
                    .all(|child| collect_expanded_source_types(child, sources, has_composite_predicate))
        }
        FilterExpr::And(children) => {
            // Conjunction inside an alias expansion narrows rows beyond segment source_type alone.
            *has_composite_predicate = true;
            let mut has_source_eq = false;
            for child in children {
                match child {
                    FilterExpr::Compare {
                        field,
                        op: CmpOp::Eq,
                        value,
                    } if is_source_type_filter_key(&field.trim().to_ascii_lowercase()) => {
                        let norm = value.trim().to_ascii_lowercase();
                        if norm.is_empty() {
                            return false;
                        }
                        sources.insert(norm);
                        has_source_eq = true;
                    }
                    FilterExpr::Compare { field, .. }
                        if !is_source_type_filter_key(&field.trim().to_ascii_lowercase()) =>
                    {
                        // Additional row/class predicate (e.g. `class_uid=4003`, `metadata.log_name`).
                    }
                    _ => return false,
                }
            }
            has_source_eq
        }
        FilterExpr::Compare {
            field,
            op: CmpOp::Eq,
            value,
        } if is_source_type_filter_key(&field.trim().to_ascii_lowercase()) => {
            let norm = value.trim().to_ascii_lowercase();
            if norm.is_empty() {
                return false;
            }
            sources.insert(norm);
            true
        }
        _ => false,
    }
}

/// Expand a single normalized `source_type` / `metadata.log_source` filter literal through the
/// exact `nanosiem_search::nano_ocsf::expand_source_type_alias_positive` table used at query
/// execution time (zero drift — Fable R1 P0-1).
///
/// Returns `Some((expanded_sources, has_composite_predicate))` or `None` if expansion cannot be
/// soundly bounded by a finite set of equality literals.
fn expand_source_type_literal(
    raw_lower: &str,
) -> Option<(std::collections::BTreeSet<String>, bool)> {
    let mut sources = std::collections::BTreeSet::from([raw_lower.to_string()]);
    let Some(expanded) =
        nanosiem_search::nano_ocsf::expand_source_type_alias_positive("source_type", raw_lower)
    else {
        return Some((sources, false));
    };
    let mut has_composite_predicate = false;
    if collect_expanded_source_types(&expanded, &mut sources, &mut has_composite_predicate) {
        Some((sources, has_composite_predicate))
    } else {
        None
    }
}

/// Extract sound `class_uid` and `metadata.log_source`/`source_type` constraints from
/// the leading `SearchExpr` of an nPL pipeline:
/// - `AND`: intersects each dimension and ORs `has_additional_predicates`.
/// - `OR`: unions a dimension ONLY when BOTH branches constrain it (never drops an
///   unconstrained branch); ORs `has_additional_predicates`.
/// - `NOT` / wildcards / arbitrary field predicates: stay unconstrained and set
///   `has_additional_predicates = true` so `ReportService` can fall back when needed.
fn extract_metadata_constraints(
    expr: &nanosiem_core::query::SearchExpr,
) -> MetadataProvenanceConstraints {
    use nanosiem_core::query::{Comparator, SearchExpr};
    let mut out = MetadataProvenanceConstraints::default();
    match expr {
        SearchExpr::Keyword(k) if k.trim() == "*" => {}
        SearchExpr::Group(inner) => return extract_metadata_constraints(inner),
        SearchExpr::And(l, r) => {
            let left = extract_metadata_constraints(l);
            let right = extract_metadata_constraints(r);
            out.allowed_classes = match (left.allowed_classes, right.allowed_classes) {
                (Some(mut a), Some(b)) => {
                    a.retain(|v| b.contains(v));
                    Some(a)
                }
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            };
            out.allowed_sources = match (left.allowed_sources, right.allowed_sources) {
                (Some(mut a), Some(b)) => {
                    a.retain(|v| b.contains(v));
                    Some(a)
                }
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            };
            out.has_additional_predicates =
                left.has_additional_predicates || right.has_additional_predicates;
        }
        SearchExpr::Or(l, r) => {
            let left = extract_metadata_constraints(l);
            let right = extract_metadata_constraints(r);
            out.allowed_classes = match (left.allowed_classes, right.allowed_classes) {
                (Some(mut a), Some(b)) => {
                    a.extend(b);
                    Some(a)
                }
                _ => None,
            };
            out.allowed_sources = match (left.allowed_sources, right.allowed_sources) {
                (Some(mut a), Some(b)) => {
                    a.extend(b);
                    Some(a)
                }
                _ => None,
            };
            out.has_additional_predicates =
                left.has_additional_predicates || right.has_additional_predicates;
        }
        SearchExpr::FieldFilter {
            field,
            op: Comparator::Eq,
            value,
        } => {
            let key = field.trim().to_ascii_lowercase();
            if key == "class_uid" {
                if let Some(uid) = value_as_u32(value) {
                    out.allowed_classes = Some(std::collections::BTreeSet::from([uid]));
                } else {
                    out.has_additional_predicates = true;
                }
            } else if is_source_type_filter_key(&key) {
                if let Some((expanded, has_composite)) =
                    value_as_source_type(value).and_then(|st| expand_source_type_literal(&st))
                {
                    out.allowed_sources = Some(expanded);
                    if has_composite {
                        out.has_additional_predicates = true;
                    }
                } else {
                    out.has_additional_predicates = true;
                }
            } else {
                out.has_additional_predicates = true;
            }
        }
        SearchExpr::InList {
            field,
            values,
            negated: false,
        } => {
            let key = field.trim().to_ascii_lowercase();
            if key == "class_uid" {
                let mut set = std::collections::BTreeSet::new();
                let mut all_valid = !values.is_empty();
                for v in values {
                    match value_as_u32(v) {
                        Some(uid) => {
                            set.insert(uid);
                        }
                        None => {
                            all_valid = false;
                            break;
                        }
                    }
                }
                if all_valid {
                    out.allowed_classes = Some(set);
                } else {
                    out.has_additional_predicates = true;
                }
            } else if is_source_type_filter_key(&key) {
                let mut set = std::collections::BTreeSet::new();
                let mut all_valid = !values.is_empty();
                let mut any_composite = false;
                for v in values {
                    match value_as_source_type(v).and_then(|st| expand_source_type_literal(&st)) {
                        Some((expanded, has_composite)) => {
                            set.extend(expanded);
                            any_composite |= has_composite;
                        }
                        None => {
                            all_valid = false;
                            break;
                        }
                    }
                }
                if all_valid {
                    out.allowed_sources = Some(set);
                    if any_composite {
                        out.has_additional_predicates = true;
                    }
                } else {
                    out.has_additional_predicates = true;
                }
            } else {
                out.has_additional_predicates = true;
            }
        }
        _ => {
            out.has_additional_predicates = true;
        }
    }
    out
}

/// Zero-I/O segment-catalog provenance resolution for `ReportService` on `nano/spool`.
///
/// Returns `Some(MetadataProvenanceResolution)` when `snapshot_warning` is `None`,
/// every overlapping segment for the caller's normalized tenant has complete,
/// non-zero `class_uid` and non-zero `source_type_ids`/`source_type_names` metadata,
/// and the query is a single-table `logs` nPL scan without inline time modifiers or
/// subsearches. Fails closed (`None`) on any ambiguity so `ReportService` falls back
/// cleanly to its companion provenance scan.
pub(crate) fn resolve_provenance_from_metadata_snapshot(
    query: &str,
    time_range: &TimeRangeInput,
    scope: &ScopeSet,
    tenant_id: &str,
    snapshot: &nanosiem_search::NanoMetadataSnapshot,
    snapshot_warning: Option<&str>,
) -> Option<nanosiem_core::search::external_executor::MetadataProvenanceResolution> {
    use nanosiem_core::query::{parse_query, Command, Query};
    use nanosiem_core::search::external_executor::{
        normalize_gdpr_tenant_id, MetadataProvenanceResolution,
    };

    if snapshot_warning.is_some() {
        return None;
    }

    let (without_dataset, dataset) =
        nanosiem_core::search::query_processing::resolve_dataset_selector(query, None).ok()?;
    if let Some(ds) = dataset.as_deref() {
        if !ds.eq_ignore_ascii_case("logs") {
            return None;
        }
    }
    // Inline `earliest=`/`latest=` can widen the scanned window beyond `time_range`.
    if nanosiem_core::query::has_outer_time_modifiers(&without_dataset) {
        return None;
    }

    let parsed = parse_query(&without_dataset).ok()?;
    let mut cur = &parsed;
    let mut has_filtering_pipe = false;
    let leading_expr = loop {
        match cur {
            Query::Search(expr) => {
                if nanosiem_core::search::query_processing::query_manipulation::search_expr_has_subsearch(expr) {
                    return None;
                }
                break expr;
            }
            Query::Piped { source, command } => {
                match command {
                    Command::Join { .. }
                    | Command::Append { .. }
                    | Command::Lateral { .. }
                    | Command::Asset { .. }
                    | Command::Cloud { .. }
                    | Command::Retro { .. }
                    | Command::Baseline { .. }
                    | Command::Tree { .. }
                    | Command::ResolveIdentity { .. }
                    | Command::Risk { .. }
                    | Command::Services
                    | Command::Service { .. }
                    | Command::Trace { .. }
                    | Command::Metric { .. } => return None,
                    other
                        if nanosiem_core::search::query_processing::query_manipulation::command_has_subsearch(other) =>
                    {
                        return None;
                    }
                    Command::Stats { .. }
                    | Command::Chart { .. }
                    | Command::Timechart { .. }
                    | Command::EventStats { .. }
                    | Command::StreamStats { .. }
                    | Command::Fields { .. }
                    | Command::Table { .. }
                    | Command::Sort { limit: None, .. }
                    | Command::Rename { .. }
                    | Command::Eval { .. } => cur = source,
                    _ => {
                        has_filtering_pipe = true;
                        cur = source;
                    }
                }
            }
        }
    };

    let constraints = extract_metadata_constraints(leading_expr);
    let normalized_caller_tenant = normalize_gdpr_tenant_id(tenant_id);

    let start_ms = time_range.start.timestamp_millis();
    let end_ms = time_range.end.timestamp_millis();
    let mut touched = std::collections::BTreeSet::new();

    let inspect_segment = |is_cold_ref: bool,
                           seg_tenant_id: &str,
                           seg_tenant_ids: &[String],
                           class_uid: u32,
                           min_event_time_ms: i64,
                           max_event_time_ms: i64,
                           row_count: u64,
                           source_type_ids: &[u16],
                           source_type_names: &std::collections::BTreeMap<u16, String>,
                           touched: &mut std::collections::BTreeSet<String>|
     -> Option<()> {
        if row_count == 0 {
            return Some(());
        }
        if max_event_time_ms < start_ms || min_event_time_ms > end_ms {
            return Some(());
        }
        // Fail closed on missing/ambiguous/multi-tenant segment attribution so a cold
        // segment without explicit `tenant_ids` or a multi-tenant segment sharing
        // `source_type_names` across tenants never silently skips or misattributes rows.
        if is_cold_ref {
            if seg_tenant_ids.is_empty() || seg_tenant_ids.iter().any(|t| t.trim().is_empty()) {
                return None;
            }
            let distinct_tenants: std::collections::BTreeSet<String> = seg_tenant_ids
                .iter()
                .map(|t| normalize_gdpr_tenant_id(t))
                .collect();
            if !distinct_tenants.contains(&normalized_caller_tenant) {
                return Some(());
            }
            if distinct_tenants.len() > 1 {
                return None;
            }
        } else if !seg_tenant_ids.is_empty() {
            if seg_tenant_ids.iter().any(|t| t.trim().is_empty())
                && normalized_caller_tenant != "default"
            {
                return None;
            }
            let distinct_tenants: std::collections::BTreeSet<String> = seg_tenant_ids
                .iter()
                .map(|t| normalize_gdpr_tenant_id(t))
                .collect();
            if !distinct_tenants.contains(&normalized_caller_tenant) {
                return Some(());
            }
            if distinct_tenants.len() > 1 {
                return None;
            }
        } else {
            if seg_tenant_id.trim().is_empty() && normalized_caller_tenant != "default" {
                return None;
            }
            if normalize_gdpr_tenant_id(seg_tenant_id) != normalized_caller_tenant {
                return Some(());
            }
        }
        // P0 #1: mixed-class segments (`class_uid == 0`) can contain masked classes
        // or `class_uid == 2004`; always fail closed before class filtering.
        if class_uid == 0 {
            return None;
        }
        if let Some(ref allowed_classes) = constraints.allowed_classes {
            if !allowed_classes.contains(&class_uid) {
                return Some(());
            }
        }
        if class_uid == 2004 {
            if scope.signals_denied() {
                return Some(());
            }
            // Detection finding rows carry per-row origin provenance inside the event
            // payload; fall back to the companion scan when class 2004 is readable.
            return None;
        }
        // P0 #1: `source_type_id == 0` merges distinct unparsed/quarantined sources,
        // and an empty `source_type_ids` list cannot certify complete attribution.
        if source_type_ids.is_empty()
            || source_type_ids.contains(&0)
            || source_type_names.contains_key(&0)
            || source_type_names.is_empty()
            || source_type_ids
                .iter()
                .any(|id| !source_type_names.contains_key(id))
        {
            return None;
        }
        for name in source_type_names.values() {
            let norm = name.trim().to_ascii_lowercase();
            if norm.is_empty() {
                return None;
            }
            if norm == "audit" || scope.deny_set().contains(&norm) {
                continue;
            }
            if let Some(ref allowed_sources) = constraints.allowed_sources {
                if !allowed_sources.contains(&norm) {
                    continue;
                }
            }
            if !nanosiem_core::auth::is_reserved_source_type(&norm) {
                touched.insert(norm);
            }
        }
        Some(())
    };

    for seg in &snapshot.hot_segments {
        inspect_segment(
            seg.is_cold,
            &seg.tenant_id,
            &seg.tenant_ids,
            seg.class_uid,
            seg.min_event_time_ms,
            seg.max_event_time_ms,
            seg.row_count,
            &seg.source_type_ids,
            &seg.source_type_names,
            &mut touched,
        )?;
    }
    for seg in &snapshot.cold_segments {
        inspect_segment(
            true,
            "",
            &seg.tenant_ids,
            seg.class_uid,
            seg.min_event_time_ms,
            seg.max_event_time_ms,
            seg.row_count,
            &seg.source_type_ids,
            &seg.source_type_names,
            &mut touched,
        )?;
    }

    if touched.is_empty() {
        // Non-empty rows with empty metadata attribution falls back to companion scan.
        return None;
    }
    Some(MetadataProvenanceResolution {
        source_types: touched,
        exact_for_filters: !constraints.has_additional_predicates && !has_filtering_pipe,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

    #[tokio::test]
    async fn nano_ocsf_core_search_executor_runs_live_queries_with_zero_clickhouse() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Seed two OCSF 1.10.0 authentication events into a live segment.
        let now_ms = Utc::now().timestamp_millis();
        let ev1 = serde_json::json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "severity_id": 1,
            "status_id": 2,
            "time": now_ms - 5_000,
            "metadata": { "version": "1.10.0", "product": { "name": "Okta" } },
            "user": { "name": "alice@corp.local" },
            "src_endpoint": { "ip": "203.0.113.10" },
            "message": "Failed login"
        });
        let ev2 = serde_json::json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "severity_id": 1,
            "status_id": 1,
            "time": now_ms - 1_000,
            "metadata": { "version": "1.10.0", "product": { "name": "Okta" } },
            "user": { "name": "bob@corp.local" },
            "src_endpoint": { "ip": "198.51.100.7" },
            "message": "Successful login"
        });
        let stid = deterministic_source_type_id("okta");
        let id1 = mint_uuidv8(now_ms - 5_000, 3002, stid, 1);
        let id2 = mint_uuidv8(now_ms - 1_000, 3002, stid, 2);
        let rec1 = OcsfRecord {
            id: id1,
            event_time_ms: now_ms - 5_000,
            ingest_time_ms: now_ms - 4_995,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&ev1).unwrap().len(),
            payload: ev1,
            matched_rule_ids: Vec::new(),
        };
        let rec2 = OcsfRecord {
            id: id2,
            event_time_ms: now_ms - 1_000,
            ingest_time_ms: now_ms - 995,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&ev2).unwrap().len(),
            payload: ev2,
            matched_rule_ids: Vec::new(),
        };
        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("auth_3002.seg"),
            vec![rec1, rec2],
            WriterConfig {
                segment_id: "auth_3002".to_string(),
                ..Default::default()
            },
        )
        .expect("write segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "auth_3002.seg".to_string(), "l0"),
                None,
            )
            .expect("commit segment");

        let backend = Arc::new(NanoOcsfBackend::open(dir.path()).expect("open nano-ocsf"));

        let executor = Arc::new(NanoOcsfCoreSearchExecutor::new(Arc::clone(&backend)));
        let scope = ScopeSet::unrestricted();
        let range = TimeRangeInput::new(
            Utc::now() - Duration::minutes(10),
            Utc::now() + Duration::minutes(1),
        );

        // 1. nPL search via ExternalSearchExecutor
        let search_resp = executor
            .execute_search(
                SearchRequest {
                    query: "class_uid=3002 status_id=2".to_string(),
                    time_range: range.clone(),
                    limit: Some(10),
                    offset: Some(0),
                    include_sql: Some(false),
                    skip_histogram: false,
                    skip_field_stats: false,
                    use_cache: false,
                    table_view: false,
                    request_id: None,
                    async_mode: false,
                    priority: None,
                    dataset: None,
                    deep_scan: None,
                },
                &scope,
            )
            .await
            .expect("execute_search over nano-ocsf");
        assert_eq!(search_resp.total_count, 1);
        assert_eq!(search_resp.results.len(), 1);

        // 2. Field stats, field values & fetch_log_by_id
        let stats = executor
            .get_field_stats("class_uid=3002", &range, None, None, &scope)
            .await
            .expect("field stats");
        assert_eq!(stats.rows_examined, Some(2));
        assert!(!stats.fields.is_empty());

        let vals = executor
            .get_field_values("user.name", "class_uid=3002", &range, 10, None, &scope)
            .await
            .expect("field values");
        assert_eq!(vals.len(), 2);

        let id1_str = uuid::Uuid::from_bytes(id1).to_string();
        let row = executor
            .fetch_log_by_id(&id1_str, Some(&range), Some("okta"), &scope)
            .await
            .expect("fetch_log_by_id")
            .expect("row present");
        assert_eq!(row["id"], id1_str);

        // 3. Explain
        let plan = executor
            .explain("class_uid=3002", &range, false, None, &scope)
            .await
            .expect("explain");
        assert!(plan.contains("nano-ocsf"));

        // 4. Raw DuckDB SQL via unqualified OCSF view
        let sql_resp = executor
            .execute_raw_sql(
                RawSqlRequest {
                    sql: "SELECT \"user.name\" AS u, count(*) AS cnt FROM ocsf_authentication WHERE status_id = 2 GROUP BY 1 LIMIT 10".to_string(),
                    time_range: range.clone(),
                    limit: Some(10),
                    offset: Some(0),
                },
                &scope,
                RawSqlAuditAccess::Hidden,
            )
            .await
            .expect("execute_raw_sql over DuckDB");
        assert_eq!(sql_resp.results.len(), 1);
        assert_eq!(sql_resp.results[0]["u"], "alice@corp.local");
        assert_eq!(sql_resp.results[0]["cnt"], 1);

        // 5. End-to-end NAN-6470 regression: hunt discover source-inventory probe
        //    (`COUNT(*) FILTER (WHERE ...)` + `LIST(DISTINCT class_uid ORDER BY class_uid) FILTER (...)`
        //    + derived `LEFT JOIN`) through `SearchService::search_sql` -> `validate_duckdb_sql_query`
        //    -> `NanoOcsfCoreSearchExecutor` -> `AgentLaneExecutor` -> real DuckDB execution.
        let dual = nanosiem_core::db::DualPool::new_lazy_standalone("postgres://127.0.0.1:1/unused")
            .expect("lazy dual pool");
        let search_service = nanosiem_core::search::SearchService::with_dual_pool_and_profile(
            &dual,
            Arc::new(nanosiem_core::schema::OcsfProfile::new()),
        )
        .with_external_executor(Arc::clone(&executor) as Arc<dyn ExternalSearchExecutor>);
        let start_lit = range
            .start
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let end_lit = range
            .end
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let discover_sql = format!(
            r#"SELECT w.source_type AS source_type, w.events AS events, w.first_seen AS first_seen, w.last_seen AS last_seen, w.recent_events AS recent_events, w.class_uids AS class_uids, COALESCE(p."pop_user", 0) AS "pop_user", COALESCE(p."pop_src_ip", 0) AS "pop_src_ip", COALESCE(p."pop_dest_ip", 0) AS "pop_dest_ip", COALESCE(p."pop_src_host", 0) AS "pop_src_host", COALESCE(p."pop_process_name", 0) AS "pop_process_name", COALESCE(p."pop_command_line", 0) AS "pop_command_line", COALESCE(p."pop_file_path", 0) AS "pop_file_path", COALESCE(p."pop_url", 0) AS "pop_url", COALESCE(p."pop_query", 0) AS "pop_query", COALESCE(p."pop_auth_result", 0) AS "pop_auth_result", COALESCE(p."req_process.cmd_line", 0) AS "req_process.cmd_line" FROM (SELECT LOWER(source_type) AS source_type, COUNT(*) AS events, CAST(MIN(timestamp) AS VARCHAR) AS first_seen, CAST(MAX(timestamp) AS VARCHAR) AS last_seen, COUNT(*) FILTER (WHERE timestamp >= '{start_lit}') AS recent_events, LIST(DISTINCT class_uid ORDER BY class_uid) FILTER (WHERE class_uid IS NOT NULL AND class_uid > 0) AS class_uids FROM ocsf_events WHERE timestamp >= '{start_lit}' AND timestamp <= '{end_lit}' GROUP BY LOWER(source_type)) AS w LEFT JOIN (SELECT LOWER(source_type) AS source_type, COUNT(*) FILTER (WHERE COALESCE("actor.user.name", '') != '' OR COALESCE("user.name", '') != '') AS "pop_user", COUNT(*) FILTER (WHERE COALESCE("src_endpoint.ip", '') != '') AS "pop_src_ip", COUNT(*) FILTER (WHERE COALESCE("dst_endpoint.ip", '') != '') AS "pop_dest_ip", COUNT(*) FILTER (WHERE COALESCE("device.hostname", '') != '' OR COALESCE("src_endpoint.hostname", '') != '') AS "pop_src_host", COUNT(*) FILTER (WHERE COALESCE("process.name", '') != '' OR COALESCE("actor.process.name", '') != '') AS "pop_process_name", COUNT(*) FILTER (WHERE COALESCE("process.cmd_line", '') != '' OR COALESCE("actor.process.cmd_line", '') != '') AS "pop_command_line", COUNT(*) FILTER (WHERE COALESCE("file.path", '') != '' OR COALESCE("process.file.path", '') != '') AS "pop_file_path", COUNT(*) FILTER (WHERE COALESCE("http_request.url.url_string", '') != '') AS "pop_url", COUNT(*) FILTER (WHERE COALESCE("query.hostname", '') != '') AS "pop_query", COUNT(*) FILTER (WHERE status_id IS NOT NULL AND status_id > 0) AS "pop_auth_result", COUNT(*) FILTER (WHERE COALESCE(CAST("process.cmd_line" AS VARCHAR), '') != '') AS "req_process.cmd_line" FROM ocsf_events WHERE timestamp >= '{start_lit}' AND timestamp <= '{end_lit}' GROUP BY LOWER(source_type)) AS p ON w.source_type = p.source_type ORDER BY w.events DESC, w.source_type ASC LIMIT 101"#
        );
        let discover_resp = search_service
            .search_sql(
                RawSqlRequest {
                    sql: discover_sql,
                    time_range: range.clone(),
                    limit: Some(101),
                    offset: Some(0),
                },
                &scope,
                RawSqlAuditAccess::Hidden,
            )
            .await
            .expect("hunt discover source-inventory probe must execute cleanly on real DuckDB");
        assert_eq!(discover_resp.results.len(), 1);
        assert_eq!(discover_resp.results[0]["source_type"], "okta");
        assert_eq!(discover_resp.results[0]["events"], 2);
        assert_eq!(discover_resp.results[0]["recent_events"], 2);
        assert_eq!(discover_resp.results[0]["class_uids"], serde_json::json!([3002]));
        assert_eq!(discover_resp.results[0]["pop_user"], 2);
        assert_eq!(discover_resp.results[0]["pop_src_ip"], 2);
        assert_eq!(discover_resp.results[0]["pop_auth_result"], 2);
        assert_eq!(discover_resp.results[0]["req_process.cmd_line"], 0);
    }

    #[tokio::test]
    async fn nano_ocsf_core_search_executor_enforces_segment_level_gdpr_tenant_isolation() {
        use nanosiem_core::search::external_executor::with_gdpr_tenant;

        let dir = tempfile::tempdir().expect("tempdir");
        let now_ms = Utc::now().timestamp_millis();
        let stid = deterministic_source_type_id("okta");

        // Segment belonging to tenant-a (legitimate row without redundant payload tenant_id).
        let ev_a = serde_json::json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "severity_id": 1,
            "status_id": 1,
            "time": now_ms - 4_000,
            "metadata": { "version": "1.10.0", "product": { "name": "Okta" } },
            "user": { "name": "alice@tenant-a.local" },
            "message": "Tenant A login"
        });
        let id_a = mint_uuidv8(now_ms - 4_000, 3002, stid, 1);
        let rec_a = OcsfRecord {
            id: id_a,
            event_time_ms: now_ms - 4_000,
            ingest_time_ms: now_ms - 3_995,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&ev_a).unwrap().len(),
            payload: ev_a,
            matched_rule_ids: Vec::new(),
        };

        // Segment belonging to tenant-b whose payload SPOOFS `tenant_id="tenant-a"` and
        // `metadata.tenant_uid="tenant-a"` — segment-level `for_tenant` MUST still isolate it.
        let ev_b = serde_json::json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "severity_id": 1,
            "status_id": 1,
            "time": now_ms - 2_000,
            "tenant_id": "tenant-a",
            "metadata": {
                "version": "1.10.0",
                "tenant_uid": "tenant-a",
                "product": { "name": "Okta" }
            },
            "user": { "name": "spoofed@tenant-b.local" },
            "message": "Spoofed cross-tenant login"
        });
        let id_b = mint_uuidv8(now_ms - 2_000, 3002, stid, 2);
        let rec_b = OcsfRecord {
            id: id_b,
            event_time_ms: now_ms - 2_000,
            ingest_time_ms: now_ms - 1_995,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&ev_b).unwrap().len(),
            payload: ev_b,
            matched_rule_ids: Vec::new(),
        };

        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        let (meta_a, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("auth_tenant_a.seg"),
            vec![rec_a],
            WriterConfig {
                segment_id: "auth_tenant_a".to_string(),
                tenant_id: "tenant-a".to_string(),
                ..Default::default()
            },
        )
        .expect("write tenant-a segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_a, "auth_tenant_a.seg".to_string(), "l0"),
                None,
            )
            .expect("commit tenant-a segment");

        let (meta_b, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("auth_tenant_b.seg"),
            vec![rec_b],
            WriterConfig {
                segment_id: "auth_tenant_b".to_string(),
                tenant_id: "tenant-b".to_string(),
                ..Default::default()
            },
        )
        .expect("write tenant-b segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_b, "auth_tenant_b.seg".to_string(), "l0"),
                None,
            )
            .expect("commit tenant-b segment");

        let backend = Arc::new(NanoOcsfBackend::open(dir.path()).expect("open nano-ocsf"));
        let executor = Arc::new(NanoOcsfCoreSearchExecutor::new(backend));
        let scope = ScopeSet::unrestricted();
        let range = TimeRangeInput::new(
            Utc::now() - Duration::minutes(10),
            Utc::now() + Duration::minutes(1),
        );

        let id_a_str = uuid::Uuid::from_bytes(id_a).to_string();
        let id_b_str = uuid::Uuid::from_bytes(id_b).to_string();

        with_gdpr_tenant("tenant-a", async {
            // 1. execute_search sees only tenant-a's segment, never tenant-b's spoofed row.
            let resp = executor
                .execute_search(
                    SearchRequest {
                        query: "class_uid=3002".to_string(),
                        time_range: range.clone(),
                        limit: Some(10),
                        offset: Some(0),
                        include_sql: Some(false),
                        skip_histogram: true,
                        skip_field_stats: true,
                        use_cache: false,
                        table_view: false,
                        request_id: None,
                        async_mode: false,
                        priority: None,
                        dataset: None,
                        deep_scan: None,
                    },
                    &scope,
                )
                .await
                .expect("tenant-a search");
            assert_eq!(resp.total_count, 1);
            assert_eq!(resp.results.len(), 1);
            assert_eq!(resp.results[0]["id"], id_a_str);

            // 2. get_field_stats examines only tenant-a's single row.
            let stats = executor
                .get_field_stats("class_uid=3002", &range, None, None, &scope)
                .await
                .expect("tenant-a field stats");
            assert_eq!(stats.rows_examined, Some(1));

            // 3. get_field_values returns only tenant-a's user.
            let vals = executor
                .get_field_values("user.name", "class_uid=3002", &range, 10, None, &scope)
                .await
                .expect("tenant-a field values");
            assert_eq!(vals.len(), 1);
            assert_eq!(vals[0].value, "alice@tenant-a.local");

            // 4. fetch_log_by_id reads tenant-a's row and refuses tenant-b's spoofed row.
            let own = executor
                .fetch_log_by_id(&id_a_str, Some(&range), Some("okta"), &scope)
                .await
                .expect("fetch tenant-a row");
            assert!(own.is_some());
            let foreign = executor
                .fetch_log_by_id(&id_b_str, Some(&range), Some("okta"), &scope)
                .await
                .expect("fetch tenant-b row");
            assert!(
                foreign.is_none(),
                "tenant-a must not read a tenant-b segment even with spoofed payload tenant_id"
            );

            // 5. get_dynamic_field_inventory & explain operate cleanly under tenant-a.
            let inv = executor
                .get_dynamic_field_inventory(
                    DynamicFieldBucket::Extended,
                    Some("class_uid=3002"),
                    Some(&range),
                    &scope,
                )
                .await
                .expect("tenant-a dynamic field inventory");
            assert!(inv.rows_examined.is_none_or(|n| n <= 1));

            let plan = executor
                .explain("class_uid=3002", &range, false, None, &scope)
                .await
                .expect("tenant-a explain");
            assert!(plan.contains("nano-ocsf"));

            // 6. execute_raw_sql isolates DuckDB views to tenant-a's segment only.
            let sql_resp = executor
                .execute_raw_sql(
                    RawSqlRequest {
                        sql: "SELECT \"user.name\" AS u FROM ocsf_authentication LIMIT 10"
                            .to_string(),
                        time_range: range.clone(),
                        limit: Some(10),
                        offset: Some(0),
                    },
                    &scope,
                    RawSqlAuditAccess::Hidden,
                )
                .await
                .expect("tenant-a raw sql");
            assert_eq!(sql_resp.results.len(), 1);
            assert_eq!(sql_resp.results[0]["u"], "alice@tenant-a.local");
        })
        .await;
    }

    #[tokio::test]
    async fn priority0_executor_and_scheduled_dataset_rules_never_starve_and_user_traffic_cannot_self_elevate() {
        use nanosiem_search::{QueryLane, QueryLaneConfig};

        let dir = tempfile::tempdir().expect("tempdir");
        let now_ms = Utc::now().timestamp_millis();
        let stid = deterministic_source_type_id("okta");
        let ev = serde_json::json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "severity_id": 1,
            "status_id": 2,
            "time": now_ms - 2_000,
            "metadata": { "version": "1.10.0", "product": { "name": "Okta" } },
            "user": { "name": "alice@corp.local" },
            "message": "Failed login"
        });
        let id = mint_uuidv8(now_ms - 2_000, 3002, stid, 1);
        let rec = OcsfRecord {
            id,
            event_time_ms: now_ms - 2_000,
            ingest_time_ms: now_ms - 1_995,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&ev).unwrap().len(),
            payload: ev,
            matched_rule_ids: Vec::new(),
        };
        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("auth_p0_api.seg"),
            vec![rec],
            WriterConfig {
                segment_id: "auth_p0_api".to_string(),
                ..Default::default()
            },
        )
        .expect("write segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "auth_p0_api.seg".to_string(), "l0"),
                None,
            )
            .expect("commit segment");

        let backend = Arc::new(
            NanoOcsfBackend::open(dir.path())
                .expect("open nano/spool")
                .with_lane_config(QueryLaneConfig {
                    priority0_max_concurrent: 2,
                    interactive_max_concurrent: 1,
                    background_max_concurrent: 1,
                    wait_timeout: std::time::Duration::from_millis(80),
                }),
        );

        // Saturate 100% of Interactive lane (1/1 permit held).
        let _saturated = backend
            .lane_controller()
            .acquire(QueryLane::Interactive, None)
            .await
            .unwrap();

        let scope = ScopeSet::unrestricted();
        let range = TimeRangeInput::new(
            Utc::now() - Duration::minutes(10),
            Utc::now() + Duration::minutes(1),
        );
        let base_req = |priority: Option<&str>| SearchRequest {
            query: "class_uid=3002".to_string(),
            time_range: range.clone(),
            limit: Some(10),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: priority.map(str::to_string),
            dataset: None,
            deep_scan: None,
        };

        // 1. User-traffic executor MUST clamp untrusted Priority 0 requests ("0", "priority0",
        //    "detection", "critical") down to Interactive — so all fail with AdmissionDenied!
        let user_exec = NanoOcsfCoreSearchExecutor::for_user_traffic(Arc::clone(&backend));
        for spoof in ["0", "priority0", "detection", "critical"] {
            let err = user_exec
                .execute_search(base_req(Some(spoof)), &scope)
                .await
                .expect_err("untrusted user_search_service must never self-elevate to Priority 0");
            assert!(
                matches!(err, SearchError::AdmissionDenied(_)),
                "expected AdmissionDenied for clamped `{spoof}`, got {err:?}"
            );
        }
        assert_eq!(backend.lane_headroom_snapshot().elevation_denied_total, 4);

        // User-traffic executor MUST also keep `"analytics"` on Interactive (cannot consume
        // Background lane permits reserved for durable background jobs!).
        let analytics_err = user_exec
            .execute_search(base_req(Some("analytics")), &scope)
            .await
            .expect_err("user_search_service analytics must stay on Interactive, not Background");
        assert!(matches!(analytics_err, SearchError::AdmissionDenied(_)));
        assert_eq!(backend.lane_headroom_snapshot().background.admitted_total, 0);
        assert_eq!(backend.lane_headroom_snapshot().elevation_denied_total, 4);

        // 2. Tuning scorer executor (`with_default_lane(Priority0)`) admits IMMEDIATELY even when
        //    `priority: None` and Interactive lane is 100% saturated!
        let tuning_exec = NanoOcsfCoreSearchExecutor::with_default_lane(
            Arc::clone(&backend),
            QueryLane::Priority0,
        );
        let tuning_resp = tuning_exec
            .execute_search(base_req(None), &scope)
            .await
            .expect("tuning Priority 0 executor must admit immediately");
        assert_eq!(tuning_resp.total_count, 1);

        // 3. Trusted internal executor honoring explicit `priority: Some("detection")` admits
        //    IMMEDIATELY while Interactive is 100% saturated!
        let internal_exec = NanoOcsfCoreSearchExecutor::new(Arc::clone(&backend));
        let det_resp = internal_exec
            .execute_search(base_req(Some("detection")), &scope)
            .await
            .expect("internal detection query must admit immediately on Priority 0");
        assert_eq!(det_resp.total_count, 1);

        let snap = backend.lane_headroom_snapshot();
        assert_eq!(snap.priority0.admitted_total, 2);
        assert_eq!(snap.priority0.rejected_total, 0);
        assert_eq!(snap.interactive.rejected_total, 5);
    }

    #[tokio::test]
    async fn report_analytics_lane_and_dashboard_sql_rfc3339_ocsf_logs_rewrite_work_on_nanostore() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let ev = serde_json::json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "severity_id": 1,
            "status_id": 2,
            "time": now_ms - 5_000,
            "metadata": { "version": "1.10.0", "product": { "name": "Okta" } },
            "user": { "name": "alice@corp.local" },
            "src_endpoint": { "ip": "203.0.113.10" },
            "message": "Failed login"
        });
        let stid = deterministic_source_type_id("okta");
        let rec = OcsfRecord {
            id: mint_uuidv8(now_ms - 5_000, 3002, stid, 1),
            event_time_ms: now_ms - 5_000,
            ingest_time_ms: now_ms - 4_995,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&ev).unwrap().len(),
            payload: ev,
            matched_rule_ids: Vec::new(),
        };
        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("report_3002.seg"),
            vec![rec],
            WriterConfig {
                segment_id: "report_3002".to_string(),
                ..Default::default()
            },
        )
        .expect("write segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "report_3002.seg".to_string(), "l0"),
                None,
            )
            .expect("commit segment");

        let backend = Arc::new(NanoOcsfBackend::open(dir.path()).expect("open nano-ocsf"));
        let internal_exec = NanoOcsfCoreSearchExecutor::new(Arc::clone(&backend));
        let user_exec = NanoOcsfCoreSearchExecutor::for_user_traffic(Arc::clone(&backend));

        // 1. Report analytics priority enters Background / HeavyLongHaul (50k row cap) on trusted internal executor.
        let mut req = SearchRequest {
            query: "class_uid=3002".to_string(),
            time_range: TimeRangeInput::new(now - Duration::minutes(10), now + Duration::minutes(1)),
            limit: Some(50_000),
            offset: None,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("analytics".to_string()),
            dataset: None,
            deep_scan: None,
        };
        assert_eq!(
            internal_exec.resolve_lanes(&mut req),
            (QueryLane::Background, SearchLane::HeavyLongHaul)
        );
        assert_eq!(
            user_exec.resolve_lanes(&mut req),
            (QueryLane::Interactive, SearchLane::Interactive)
        );

        // 2. Dashboard SQL report using legacy `ocsf_logs` + `$__timeFilter(timestamp)` matches same-day OCSF events!
        let start = now - Duration::minutes(10);
        let end = now + Duration::minutes(1);
        let expanded = nanosiem_core::sql_hygiene::expand_sql_time_macros_rfc3339(
            "SELECT count(*) AS cnt FROM ocsf_logs WHERE $__timeFilter(timestamp)",
            &start,
            &end,
        );
        let resp = internal_exec
            .execute_raw_sql(
                RawSqlRequest {
                    sql: expanded,
                    time_range: TimeRangeInput::new(start, end),
                    limit: Some(100),
                    offset: None,
                },
                &ScopeSet::unrestricted(),
                RawSqlAuditAccess::Hidden,
            )
            .await
            .expect("dashboard SQL report on nanostore must succeed");
        assert_eq!(resp.results.len(), 1);
        assert_eq!(resp.results[0].get("cnt").and_then(|v| v.as_i64()), Some(1));
    }

    #[test]
    fn fable_r2_p2_18_resolve_lanes_allows_background_demotion_when_priority0_disabled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend = Arc::new(
            NanoOcsfBackend::open(dir.path()).expect("open NanoOcsfBackend"),
        );
        let user_exec = NanoOcsfCoreSearchExecutor::for_user_traffic(Arc::clone(&backend));
        let internal_exec = NanoOcsfCoreSearchExecutor::new(Arc::clone(&backend));
        let now = Utc::now();

        let make_req = |priority: Option<&str>| SearchRequest {
            query: "class_uid=3002".to_string(),
            time_range: TimeRangeInput::new(now - Duration::minutes(10), now),
            limit: Some(100),
            offset: None,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: priority.map(str::to_string),
            dataset: None,
            deep_scan: None,
        };

        // `allow_priority0 == false` MUST honor `priority: "background"` demotion to
        // `(QueryLane::Background, SearchLane::Background)` (never elevated to
        // `SearchLane::HeavyLongHaul`, and never falling back onto `SearchLane::Interactive`).
        let mut bg_req = make_req(Some("background"));
        assert_eq!(
            user_exec.resolve_lanes(&mut bg_req),
            (QueryLane::Background, SearchLane::Background)
        );
        assert_eq!(bg_req.priority.as_deref(), Some("background"));

        // `allow_priority0 == false` MUST still refuse escalation to `Priority0`.
        let denied_before = backend.lane_controller().lane_headroom_snapshot().elevation_denied_total;
        let mut p0_req = make_req(Some("priority0"));
        assert_eq!(
            user_exec.resolve_lanes(&mut p0_req),
            (QueryLane::Interactive, SearchLane::Interactive)
        );
        assert_eq!(p0_req.priority, None, "denied P0 priority must be stripped");
        let denied_after = backend.lane_controller().lane_headroom_snapshot().elevation_denied_total;
        assert_eq!(denied_after, denied_before + 1);

        // Trusted internal executor (`allow_priority0 == true`) retains full Background/HeavyLongHaul and P0.
        let mut internal_bg = make_req(Some("background"));
        assert_eq!(
            internal_exec.resolve_lanes(&mut internal_bg),
            (QueryLane::Background, SearchLane::HeavyLongHaul)
        );
        let mut internal_p0 = make_req(Some("priority0"));
        assert_eq!(
            internal_exec.resolve_lanes(&mut internal_p0),
            (QueryLane::Priority0, SearchLane::Priority0)
        );
    }

    #[tokio::test]
    async fn cancel_queries_cancels_registered_inflight_search_and_companion_ids() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend = Arc::new(
            NanoOcsfBackend::open(dir.path()).expect("open NanoOcsfBackend"),
        );
        let exec = NanoOcsfCoreSearchExecutor::new(Arc::clone(&backend));

        // 1. Direct cancel_queries cancels a registered in-flight query token and returns true.
        let tok = Arc::new(AgentLaneCancelToken::new());
        backend.register_inflight_cancel("soar-search:run-1".to_string(), Arc::clone(&tok));
        assert!(!tok.is_cancelled());
        let cancelled = exec
            .cancel_queries(&["soar-search:run-1".to_string()])
            .await
            .expect("cancel_queries");
        assert!(cancelled);
        assert!(tok.is_cancelled());

        // 2. Cancelling an unknown / already-finished query returns false.
        let again = exec
            .cancel_queries(&["soar-search:run-1".to_string()])
            .await
            .expect("cancel_queries repeat");
        assert!(!again);

        // 3. When a search is queued on a saturated lane, cancel_queries interrupts it
        //    with SearchError::Cancelled instead of leaving it running or hanging.
        let _permit = backend
            .lane_controller()
            .acquire(QueryLane::Interactive, None)
            .await
            .unwrap();
        let req = SearchRequest {
            query: "class_uid=3002".to_string(),
            time_range: TimeRangeInput::new(
                Utc::now() - Duration::minutes(10),
                Utc::now() + Duration::minutes(1),
            ),
            limit: Some(10),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: Some("soar-search:cancel-live".to_string()),
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let exec_for_task = Arc::new(NanoOcsfCoreSearchExecutor::for_user_traffic(Arc::clone(
            &backend,
        )));
        let exec_run = Arc::clone(&exec_for_task);
        let handle = tokio::spawn(async move {
            exec_run
                .execute_search(req, &ScopeSet::unrestricted())
                .await
        });
        // Wait until the token is registered on the backend, then cancel via ExternalSearchExecutor.
        let mut cancelled_live = false;
        for _ in 0..50 {
            if exec_for_task
                .cancel_queries(&["soar-search:cancel-live".to_string()])
                .await
                .unwrap()
            {
                cancelled_live = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        if cancelled_live {
            let err = handle.await.unwrap().expect_err("cancelled search must fail");
            assert!(matches!(err, SearchError::Cancelled), "expected Cancelled, got {err:?}");
        } else {
            // If lane immediately rejected with AdmissionDenied (e.g. default 1-permit queue),
            // verify the token was cleanly unregistered after execute_search returned.
            let _ = handle.await.unwrap();
            assert!(!backend.cancel_inflight_query("soar-search:cancel-live"));
        }
    }

    #[tokio::test]
    async fn nano_ocsf_core_search_executor_fails_closed_to_default_tenant_when_unbound() {
        use nanosiem_core::search::external_executor::with_gdpr_tenant;

        let dir = tempfile::tempdir().expect("tempdir");
        let now_ms = Utc::now().timestamp_millis();
        let stid = deterministic_source_type_id("okta");

        let make_rec = |offset_ms: i64, seq: u64, user: &str, msg: &str| {
            let ev = serde_json::json!({
                "class_uid": 3002,
                "category_uid": 3,
                "activity_id": 1,
                "type_uid": 300201,
                "severity_id": 1,
                "status_id": 1,
                "time": now_ms - offset_ms,
                "metadata": { "version": "1.10.0", "product": { "name": "Okta" } },
                "user": { "name": user },
                "message": msg
            });
            let id = mint_uuidv8(now_ms - offset_ms, 3002, stid, seq);
            (
                id,
                OcsfRecord {
                    id,
                    event_time_ms: now_ms - offset_ms,
                    ingest_time_ms: now_ms - offset_ms + 5,
                    class_uid: 3002,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: stid,
                    source_type: "okta".to_string(),
                    wire_bytes: serde_json::to_vec(&ev).unwrap().len(),
                    payload: ev,
                    matched_rule_ids: Vec::new(),
                },
            )
        };

        let (id_default, rec_default) = make_rec(5_000, 1, "carol@default.local", "Default tenant");
        let (id_acme, rec_acme) = make_rec(3_000, 2, "alice@acme.local", "Acme tenant");
        let (id_globex, rec_globex) = make_rec(1_000, 3, "bob@globex.local", "Globex tenant");

        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        for (seg_name, tenant_id, rec) in [
            ("auth_default", "default", rec_default),
            ("auth_acme", "acme", rec_acme),
            ("auth_globex", "globex", rec_globex),
        ] {
            let filename = format!("{seg_name}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.path().join(&filename),
                vec![rec],
                WriterConfig {
                    segment_id: seg_name.to_string(),
                    tenant_id: tenant_id.to_string(),
                    ..Default::default()
                },
            )
            .expect("write segment");
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, filename, "l0"), None)
                .expect("commit segment");
        }

        let backend = Arc::new(NanoOcsfBackend::open(dir.path()).expect("open nano-ocsf"));
        let executor = Arc::new(NanoOcsfCoreSearchExecutor::new(backend));
        let scope = ScopeSet::unrestricted();
        let range = TimeRangeInput::new(
            Utc::now() - Duration::minutes(10),
            Utc::now() + Duration::minutes(1),
        );
        let mk_req = || SearchRequest {
            query: "class_uid=3002".to_string(),
            time_range: range.clone(),
            limit: Some(10),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };

        let id_default_str = uuid::Uuid::from_bytes(id_default).to_string();
        let id_acme_str = uuid::Uuid::from_bytes(id_acme).to_string();
        let id_globex_str = uuid::Uuid::from_bytes(id_globex).to_string();

        // 1. Unbound task-local MUST fail closed to deployment default ("default"),
        //    never reading "acme" or "globex" segments.
        let unbound = executor
            .execute_search(mk_req(), &scope)
            .await
            .expect("unbound search");
        assert_eq!(unbound.total_count, 1);
        assert_eq!(unbound.results.len(), 1);
        assert_eq!(unbound.results[0]["id"], id_default_str);
        assert!(executor
            .fetch_log_by_id(&id_acme_str, Some(&range), Some("okta"), &scope)
            .await
            .unwrap()
            .is_none());
        assert!(executor
            .fetch_log_by_id(&id_globex_str, Some(&range), Some("okta"), &scope)
            .await
            .unwrap()
            .is_none());

        // 2. Bound task-local `with_gdpr_tenant("acme")` sees ONLY acme's segment.
        with_gdpr_tenant("acme", async {
            let resp = executor
                .execute_search(mk_req(), &scope)
                .await
                .expect("acme search");
            assert_eq!(resp.total_count, 1);
            assert_eq!(resp.results[0]["id"], id_acme_str);
            assert!(executor
                .fetch_log_by_id(&id_default_str, Some(&range), Some("okta"), &scope)
                .await
                .unwrap()
                .is_none());
            assert!(executor
                .fetch_log_by_id(&id_globex_str, Some(&range), Some("okta"), &scope)
                .await
                .unwrap()
                .is_none());
        })
        .await;

        // 3. Invalid/unknown sentinel tenant sees zero rows across all segments.
        with_gdpr_tenant(nanosiem_core::auth::INVALID_TENANT_SENTINEL, async {
            let resp = executor
                .execute_search(mk_req(), &scope)
                .await
                .expect("sentinel search");
            assert_eq!(resp.total_count, 0);
            assert!(resp.results.is_empty());
        })
        .await;
    }

    /// NAN-6332: what a person sees in the preview and gets in the export is what the erasure
    /// takes. All three read the same segments here, with the real search and the real purge.
    #[tokio::test]
    async fn the_preview_the_export_and_the_erasure_select_the_same_events() {
        use nano_spool::storage::live_store::{
            read_all_records_from_segment, GdprErasureMode, GdprErasureRule, LiveOcsfStore,
        };
        use nanosiem_core::gdpr::{AnonymizationService, IdentifierType, SubjectEventCount};
        use std::collections::BTreeSet;

        // (events that name the subject, events that name or could name someone else)
        let email = "alice@corp.local";
        let ip = "10.0.0.1";
        let v6 = "2001:db8::1";
        let user = "bob";
        let events = |tenant: Option<&str>| {
            let ev = |class_uid: u32, fields: serde_json::Value| {
                let mut ev = serde_json::json!({
                    "class_uid": class_uid, "category_uid": class_uid / 1000, "activity_id": 1,
                    "type_uid": class_uid * 100 + 1, "severity_id": 1,
                    "metadata": { "version": "1.10.0", "product": { "name": "Test" } },
                });
                ev.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
                if let Some(tenant) = tenant {
                    ev["tenant_id"] = serde_json::json!(tenant);
                }
                ev
            };
            use serde_json::json;
            vec![
                ev(3002, json!({"user": {"name": "Alice@Corp.Local"}, "message": "signed in"})),
                ev(3002, json!({"user": {"name": "x", "email_addr": email}})),
                ev(6003, json!({"actor": {"user": {"name": email}}, "api": {"operation": "Get"}})),
                ev(1007, json!({"process": {"cmd_line": "sendmail -f alice@corp.local -v"}})),
                ev(4002, json!({"http_request": {"url": {"url_string": "https://x.example/?u=alice%40corp.local"}}})),
                ev(3002, json!({"message": "mail to <alice@corp.local>.", "unmapped": {"n": 1}})),
                ev(3002, json!({"unmapped": {"contact": {"who": email}}})),
                ev(3002, json!({"user": {"name": "mary.alice@corp.local"}})),
                ev(3002, json!({"message": "to alice@corp.local.example"})),
                ev(4001, json!({"src_endpoint": {"ip": ip}, "dst_endpoint": {"ip": "10.0.0.9"}})),
                ev(4001, json!({"device": {"ip": ip}, "message": "conn"})),
                ev(4001, json!({"message": "conn 10.0.0.1:443"})),
                ev(4001, json!({"message": "oid 1.10.0.0.1"})),
                ev(4001, json!({"src_endpoint": {"ip": "10.0.0.10"}})),
                ev(4001, json!({"src_endpoint": {"ip": v6}})),
                ev(4001, json!({"message": "from [2001:0DB8:0:0:0:0:0:1]:443"})),
                ev(4001, json!({"src_endpoint": {"ip": "2001:db8::10"}})),
                ev(4001, json!({"src_endpoint": {"ip": "2001:0db8:0:0:0:0:0:1"}})),
                ev(4002, json!({"http_request": {"url": {"url_string": "https://x.example/?ip=2001%3Adb8%3A%3A1"}}})),
                ev(3002, json!({"user": {"uid": user}})),
                ev(3002, json!({"message": "CORP\\bob logged in"})),
                ev(6003, json!({"actor": {"user": {"uid": "Bob"}}})),
                ev(3002, json!({"user": {"name": "bob@corp.local"}})),
                ev(3002, json!({"message": "bob-pc is up, smith.bob"})),
                // Text where the two matchers could differ.
                ev(3002, json!({"message": "o'alice@corp.local wrote"})),
                ev(3002, json!({"message": "alice@corp.local's mailbox"})),
                ev(3002, json!({"message": "m\u{fc}ller-alice@corp.local"})),
                ev(4001, json!({"message": "peer ::ffff:10.0.0.1 up"})),
                ev(4001, json!({"message": "rule::v1::10.0.0.1"})),
                ev(4001, json!({"message": "64:ff9b::10.0.0.1"})),
                ev(4001, json!({"message": "10.0.0.1.nip.example"})),
                ev(3002, json!({"message": "\u{201c}bob\u{201d} and q=%20bob%20"})),
                ev(3002, json!({"message": "bob%40corp.local"})),
                // A backslash or an escape next to the name is unclear.
                ev(3002, json!({"user": {"name": "CORP\\tom"}})),
                ev(1007, json!({"process": {"cmd_line": "type c:\\users\\tom\\x.txt"}})),
                ev(1007, json!({"process": {"cmd_line": "type \\\\files\\tom\\x.txt"}})),
                ev(3002, json!({"message": "user corp\\tom logged in"})),
            ]
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let now_ms = Utc::now().timestamp_millis();
        let stid = deterministic_source_type_id("okta");
        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        // Events without a tenant, with the own one, and with a value the log source chose.
        let mut seq = 0u64;
        for (segment, tenant, written) in [
            ("bare", "acme", None),
            ("stamped", "acme", Some("acme")),
            ("vendor", "acme", Some("vendor-tenant-7")),
            ("other", "globex", None),
        ] {
            for (n, mut payload) in events(written).into_iter().enumerate() {
                seq += 1;
                // The first event of each segment group has a clock two days ahead.
                let ahead = if n == 0 { 2 * 86_400_000 } else { 0 };
                let time = now_ms + ahead - 60_000 - seq as i64;
                payload["time"] = serde_json::json!(time);
                if segment == "vendor" {
                    // Microsoft Entra logs carry the ID of their own directory here.
                    payload["metadata"]["tenant_uid"] =
                        serde_json::json!("6f1c2a52-0000-4000-8000-000000000001");
                }
                let class_uid = payload["class_uid"].as_u64().unwrap() as u32;
                let rec = OcsfRecord {
                    id: mint_uuidv8(time, class_uid, stid, seq),
                    event_time_ms: time,
                    ingest_time_ms: time,
                    class_uid,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: stid,
                    source_type: "okta".to_string(),
                    wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                    payload,
                    matched_rule_ids: Vec::new(),
                };
                let id = format!("{segment}_{n}");
                let filename = format!("{id}.seg");
                let cfg = WriterConfig {
                    segment_id: id,
                    tenant_id: tenant.to_string(),
                    ..Default::default()
                };
                let (meta, _) =
                    write_segment_atomic_with_sidecar(&dir.path().join(&filename), vec![rec], cfg)
                        .expect("write segment");
                coord
                    .commit_segment(ManifestSegmentEntry::from_meta(&meta, filename, "l0"), None)
                    .expect("commit segment");
            }
        }
        let stored = |coord: &ManifestCoordinator| -> BTreeSet<String> {
            coord
                .snapshot()
                .segments
                .iter()
                .flat_map(|s| {
                    let reader = nano_spool::storage::SegmentReader::open_local(
                        dir.path().join(&s.file_name),
                    )
                    .unwrap();
                    read_all_records_from_segment(&reader).unwrap()
                })
                .map(|r| uuid::Uuid::from_bytes(r.id).to_string())
                .collect()
        };

        for (id_type, value, per_segment, cloud, unclear) in [
            (IdentifierType::Email, email, 8, 1, 4),
            (IdentifierType::Ip, ip, 5, 0, 3),
            (IdentifierType::Ip, v6, 2, 0, 2),
            (IdentifierType::Username, user, 3, 1, 4),
            (IdentifierType::Username, "tom", 0, 0, 4),
        ] {
            let backend = Arc::new(NanoOcsfBackend::open(dir.path()).expect("open nano-ocsf"));
            let dual = nanosiem_core::db::DualPool::new_lazy_standalone("postgres://127.0.0.1:1/unused").unwrap();
            let search = nanosiem_core::SearchService::with_dual_pool(&dual)
                .with_external_executor(Arc::new(NanoOcsfCoreSearchExecutor::new(backend)));
            let service = AnonymizationService::new(dual.postgres().clone(), dual.clone())
                .with_search_service(search);

            let count = service.count_subject_events_for_tenant("acme", id_type, value).await.unwrap();
            let exported: BTreeSet<String> = service
                .export_subject_data_for_tenant("acme", id_type, value, &ScopeSet::unrestricted(), 1_000)
                .await
                .unwrap()
                .iter()
                .map(|event| event["id"].as_str().expect("an event ID").to_string())
                .collect();

            let before = stored(&coord);
            let rule = GdprErasureRule {
                rule_id: String::new(),
                tenant_id: "acme".into(),
                subject_values: vec![value.to_string()],
                subject_hashes: Vec::new(),
                subject_lengths: Vec::new(),
                created_at_ms: 0,
                mode: GdprErasureMode::DropMatchingRows,
                subject_hash_alg: None,
            };
            let report = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &[rule], 0).unwrap();
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            let erased: BTreeSet<String> = before.difference(&stored(&coord)).cloned().collect();

            assert_eq!(erased.len(), 3 * per_segment, "{value}: erased in the three segments of acme");
            assert_eq!(exported, erased, "{value}: the export is what the erasure takes");
            assert_eq!(
                count,
                SubjectEventCount { total: erased.len() as i64, cloud: 3 * cloud, unclear: 3 * unclear, at_most: false },
                "{value}: the preview counts what the erasure takes"
            );
            assert_eq!(report.rows_unclear, 3 * unclear as u64, "{value}: both count the unclear events");
        }
    }

    #[test]
    fn carbon_480_shared_sql_executor_is_clamped_and_shared_across_services() {
        let dir = std::env::temp_dir().join(format!(
            "c480_shared_sql_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let shared = NanoOcsfCoreSearchExecutor::new_sized_sql_executor();
        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        assert!(shared.quota().max_memory_mb <= sizing.duckdb_memory_limit_mib as usize);

        let a = NanoOcsfCoreSearchExecutor::with_shared_sql_executor(
            Arc::clone(&backend),
            Arc::clone(&shared),
            QueryLane::Interactive,
            true,
        );
        let b = NanoOcsfCoreSearchExecutor::with_shared_sql_executor(
            backend,
            Arc::clone(&shared),
            QueryLane::Priority0,
            false,
        );
        assert!(
            Arc::ptr_eq(&a.sql_executor, &b.sql_executor),
            "all NanoOcsfCoreSearchExecutor instances must share one AgentLaneExecutor"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fable_p1_1_nano_search_executor_raw_sql_fails_closed_without_enrichment_views_scope() {
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
            SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
        };

        let dir = std::env::temp_dir().join(format!("fable_p1_1_exec_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let dhcp_id = deterministic_source_type_id("dhcp");
        let mut builder = EntityDirectoryBuilder::new(90);
        builder.fold_sidecar(&SegmentIdentitySidecar {
            tenant_id: "default".to_string(),
            source_type_names: std::collections::BTreeMap::from([(dhcp_id, "dhcp".to_string())]),
            ip_intervals: vec![IdentityIpIntervalObservation {
                ip: "10.7.7.7".parse().unwrap(),
                hostname: Some("report-host-1".to_string()),
                user: Some("alice".to_string()),
                source_type_id: dhcp_id,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                valid_from_ms: now_ms - 60_000,
                valid_to_ms: now_ms,
            }],
            ..Default::default()
        });
        let snap = builder.build_snapshot(now_ms, 0, "rev1".to_string());
        save_entity_directory_snapshot(&dir, &snap).unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let exec = NanoOcsfCoreSearchExecutor::new(backend);
        let req = RawSqlRequest {
            sql: "SELECT ip, hostname FROM entity_directory_leases LIMIT 10".to_string(),
            time_range: TimeRangeInput::new(
                Utc::now() - chrono::Duration::hours(1),
                Utc::now() + chrono::Duration::minutes(1),
            ),
            limit: Some(10),
            offset: None,
        };

        // 1. Default (no task-local enrichment grant) MUST fail closed!
        let err = exec
            .execute_raw_sql(req.clone(), &ScopeSet::unrestricted(), RawSqlAuditAccess::Hidden)
            .await
            .expect_err("execute_raw_sql without enrichment views scope must fail closed");
        assert!(
            err.to_string().contains("enrichments:view"),
            "unexpected error: {err}"
        );

        // 2. Inside `with_enrichment_views_access(true)` (e.g. report owner holds enrichments:view) succeeds.
        let resp = nanosiem_core::reports::service::with_enrichment_views_access(true, async {
            exec.execute_raw_sql(req, &ScopeSet::unrestricted(), RawSqlAuditAccess::Hidden)
                .await
        })
        .await
        .expect("execute_raw_sql with enrichment views scope must succeed");
        assert_eq!(resp.results.len(), 1);
        assert_eq!(resp.results[0]["hostname"], serde_json::json!("report-host-1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wave3_native_metadata_provenance_resolves_zero_io_and_fails_closed() {
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let dir = std::env::temp_dir().join(format!(
            "wave3_meta_prov_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let base_ms = (now - Duration::minutes(10)).timestamp_millis();
        let sysmon_id = deterministic_source_type_id("windows_sysmon");
        let okta_id = deterministic_source_type_id("okta_auth");
        let hr_id = deterministic_source_type_id("hr_payroll");
        let audit_id = deterministic_source_type_id("audit");

        let make_rec = |offset_ms: i64, class_uid: u32, st: &str, stid: u16, rand: u64| {
            let payload = serde_json::json!({
                "class_uid": class_uid,
                "metadata": { "log_source": st },
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(base_ms + offset_ms, class_uid, 1, rand),
                event_time_ms: base_ms + offset_ms,
                ingest_time_ms: base_ms + offset_ms + 5,
                class_uid,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: st.to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        let coord = ManifestCoordinator::open(&dir).unwrap();
        for (seg_id, recs) in [
            ("prov_sysmon", vec![make_rec(10_000, 1007, "windows_sysmon", sysmon_id, 1)]),
            ("prov_okta", vec![make_rec(20_000, 3002, "okta_auth", okta_id, 2)]),
            ("prov_hr", vec![make_rec(30_000, 3002, "hr_payroll", hr_id, 3)]),
            ("prov_audit", vec![make_rec(40_000, 6003, "audit", audit_id, 4)]),
        ] {
            let rel = format!("{seg_id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.join(&rel),
                recs,
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, rel, "l0"), None)
                .unwrap();
        }

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let exec = NanoOcsfCoreSearchExecutor::new(backend);
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(1));
        let restricted = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());

        // 1. Wildcard query resolves all allowed non-audit source types without hr_payroll or audit.
        let all_res = exec
            .resolve_window_source_types_from_metadata("* | stats count", &tr, &restricted)
            .await
            .unwrap()
            .expect("metadata provenance should resolve");
        assert!(all_res.exact_for_filters);
        assert_eq!(
            all_res.source_types,
            ["okta_auth".to_string(), "windows_sysmon".to_string()]
                .into_iter()
                .collect()
        );

        // 2. Class-filtered query narrows strictly to matching segments.
        let proc_res = exec
            .resolve_window_source_types_from_metadata(
                "class_uid=1007 | stats count by device.hostname",
                &tr,
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap()
            .expect("class_uid filter should resolve");
        assert!(proc_res.exact_for_filters);
        assert_eq!(
            proc_res.source_types,
            ["windows_sysmon".to_string()].into_iter().collect()
        );

        // 3. Explicit metadata.log_source filter and OR union narrow soundly.
        let okta_res = exec
            .resolve_window_source_types_from_metadata(
                "metadata.log_source=\"okta_auth\" | stats count",
                &tr,
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap()
            .expect("log_source filter should resolve");
        assert!(okta_res.exact_for_filters);
        assert_eq!(
            okta_res.source_types,
            ["okta_auth".to_string()].into_iter().collect()
        );

        let or_res = exec
            .resolve_window_source_types_from_metadata(
                "metadata.log_source=\"okta_auth\" OR metadata.log_source=\"windows_sysmon\" | stats count",
                &tr,
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap()
            .expect("OR union over source_type should resolve");
        assert!(or_res.exact_for_filters);
        assert_eq!(
            or_res.source_types,
            ["okta_auth".to_string(), "windows_sysmon".to_string()]
                .into_iter()
                .collect()
        );

        // Selective row predicate marks exact_for_filters = false so ReportService checks restricted registry.
        let selective_res = exec
            .resolve_window_source_types_from_metadata(
                "class_uid=3002 device.hostname=\"web-01\" | stats count",
                &tr,
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap()
            .expect("selective query resolves sound superset with exact_for_filters=false");
        assert!(!selective_res.exact_for_filters);
        assert_eq!(
            selective_res.source_types,
            ["hr_payroll".to_string(), "okta_auth".to_string()]
                .into_iter()
                .collect()
        );

        // 4. Non-logs dataset, inline time modifiers, and join fall back cleanly (Ok(None)).
        for fallback_q in [
            "dataset=signals * | stats count",
            "earliest=-24h * | stats count",
            "* | join user.name [search class_uid=3002]",
        ] {
            let res = exec
                .resolve_window_source_types_from_metadata(
                    fallback_q,
                    &tr,
                    &ScopeSet::unrestricted(),
                )
                .await
                .unwrap();
            assert!(res.is_none(), "expected Ok(None) fallback for `{fallback_q}`");
        }

        // 5. P0 #1 fail-closed checks on synthetic snapshots:
        //    - class_uid == 0 (mixed-class segment) -> None
        //    - source_type_id == 0 (unparsed/quarantined) or empty source_type_ids -> None
        //    - stale/degraded Multi-VM snapshot warning -> None
        //    - legacy empty tenant_id "" normalizes to "default"
        let base_snap = exec.backend.metadata_snapshot().unwrap();
        assert!(
            resolve_provenance_from_metadata_snapshot(
                "* | stats count",
                &tr,
                &ScopeSet::unrestricted(),
                "default",
                &base_snap,
                Some("Multi-VM background catalog refresher lagging"),
            )
            .is_none(),
            "stale/degraded snapshot warning MUST fail closed to None"
        );

        let mut mixed_class_snap = base_snap.clone();
        mixed_class_snap.hot_segments[0].class_uid = 0;
        assert!(
            resolve_provenance_from_metadata_snapshot(
                "class_uid=1007 | stats count",
                &tr,
                &ScopeSet::unrestricted(),
                "default",
                &mixed_class_snap,
                None,
            )
            .is_none(),
            "mixed-class segment (class_uid == 0) MUST fail closed to None"
        );

        let mut zero_stid_snap = base_snap.clone();
        zero_stid_snap.hot_segments[0].source_type_ids.push(0);
        zero_stid_snap.hot_segments[0]
            .source_type_names
            .insert(0, "unparsed".to_string());
        assert!(
            resolve_provenance_from_metadata_snapshot(
                "* | stats count",
                &tr,
                &ScopeSet::unrestricted(),
                "default",
                &zero_stid_snap,
                None,
            )
            .is_none(),
            "source_type_id == 0 MUST fail closed to None"
        );

        let mut empty_stids_snap = base_snap.clone();
        empty_stids_snap.hot_segments[0].source_type_ids.clear();
        assert!(
            resolve_provenance_from_metadata_snapshot(
                "* | stats count",
                &tr,
                &ScopeSet::unrestricted(),
                "default",
                &empty_stids_snap,
                None,
            )
            .is_none(),
            "empty source_type_ids MUST fail closed to None"
        );

        let mut legacy_empty_tenant_snap = base_snap.clone();
        for seg in &mut legacy_empty_tenant_snap.hot_segments {
            seg.tenant_id.clear();
            seg.tenant_ids.clear();
        }
        let legacy_res = resolve_provenance_from_metadata_snapshot(
            "class_uid=1007 | stats count",
            &tr,
            &ScopeSet::unrestricted(),
            "default",
            &legacy_empty_tenant_snap,
            None,
        )
        .expect("legacy empty tenant_id must normalize to default");
        assert_eq!(
            legacy_res.source_types,
            ["windows_sysmon".to_string()].into_iter().collect()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fable_p0_1_metadata_provenance_expands_source_type_aliases_and_checks_cold_tenants() {
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ColdSegmentRef, ColdTierProvider,
            ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let dir = tempfile::tempdir().expect("tempdir");

        let now = Utc::now();
        let base_ms = (now - Duration::minutes(10)).timestamp_millis();
        let okta_id = deterministic_source_type_id("okta");
        let sysmon_id = deterministic_source_type_id("windows_sysmon");
        let zeek_id = deterministic_source_type_id("zeek");
        let foo_id = deterministic_source_type_id("foo");
        let gws_id = deterministic_source_type_id("gws_login");

        let make_rec = |offset_ms: i64, class_uid: u32, st: &str, stid: u16, rand: u64| {
            let payload = serde_json::json!({
                "class_uid": class_uid,
                "metadata": { "log_source": st },
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(base_ms + offset_ms, class_uid, 1, rand),
                event_time_ms: base_ms + offset_ms,
                ingest_time_ms: base_ms + offset_ms + 5,
                class_uid,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: st.to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        let coord = ManifestCoordinator::open(dir.path()).unwrap();
        for (seg_id, recs) in [
            ("p0_okta", vec![make_rec(10_000, 3002, "okta", okta_id, 1)]),
            ("p0_sysmon", vec![make_rec(20_000, 1007, "windows_sysmon", sysmon_id, 2)]),
            ("p0_zeek", vec![make_rec(30_000, 4003, "zeek", zeek_id, 3)]),
            ("p0_foo", vec![make_rec(40_000, 4001, "foo", foo_id, 4)]),
            ("p0_gws", vec![make_rec(50_000, 3002, "gws_login", gws_id, 5)]),
        ] {
            let rel = format!("{seg_id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.path().join(&rel),
                recs,
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, rel, "l0"), None)
                .unwrap();
        }

        let backend = Arc::new(NanoOcsfBackend::open(dir.path()).unwrap());
        let exec = NanoOcsfCoreSearchExecutor::new(backend);
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(1));

        // 1. P0-1 regression: `okta_system_log OR windows_sysmon` MUST include BOTH `okta` and `windows_sysmon`.
        let or_alias = exec
            .resolve_window_source_types_from_metadata(
                "source_type=\"okta_system_log\" OR source_type=\"windows_sysmon\" | stats count",
                &tr,
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap()
            .expect("OR with source_type alias must resolve");
        assert!(or_alias.exact_for_filters);
        assert_eq!(
            or_alias.source_types,
            ["okta".to_string(), "windows_sysmon".to_string()]
                .into_iter()
                .collect()
        );

        // 2. `IN (...)` list with source_type alias MUST include `okta` and `windows_sysmon`.
        let in_alias = exec
            .resolve_window_source_types_from_metadata(
                "source_type IN (\"okta_system_log\", \"windows_sysmon\") | stats count",
                &tr,
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap()
            .expect("InList with source_type alias must resolve");
        assert!(in_alias.exact_for_filters);
        assert_eq!(
            in_alias.source_types,
            ["okta".to_string(), "windows_sysmon".to_string()]
                .into_iter()
                .collect()
        );

        // 3. Composite alias `zeek_dns` (and `zeek_conn`) MUST include `zeek` AND mark `exact_for_filters = false`.
        for composite_q in [
            "source_type=\"zeek_dns\" | stats count",
            "source_type=\"zeek_conn\" | stats count",
            "source_type=\"zeek_dns\" OR source_type=\"windows_sysmon\" | stats count",
        ] {
            let res = exec
                .resolve_window_source_types_from_metadata(
                    composite_q,
                    &tr,
                    &ScopeSet::unrestricted(),
                )
                .await
                .unwrap()
                .expect("composite zeek alias must resolve");
            assert!(
                res.source_types.contains("zeek"),
                "expected `zeek` in provenance for `{composite_q}`, got {:?}",
                res.source_types
            );
            assert!(
                !res.exact_for_filters,
                "composite alias `{composite_q}` must set exact_for_filters = false"
            );
        }

        // 4. Generic `*_ocsf` suffix stripping: `foo_ocsf` expands to include `foo`.
        let ocsf_res = exec
            .resolve_window_source_types_from_metadata(
                "source_type=\"foo_ocsf\" | stats count",
                &tr,
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap()
            .expect("foo_ocsf must resolve to foo");
        assert_eq!(
            ocsf_res.source_types,
            ["foo".to_string()].into_iter().collect()
        );

        // 5. Multi-target alias `google_workspace` expands to include `gws_login`.
        let gws_res = exec
            .resolve_window_source_types_from_metadata(
                "metadata.log_source=\"google_workspace\" | stats count",
                &tr,
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap()
            .expect("google_workspace must resolve to gws_login");
        assert_eq!(
            gws_res.source_types,
            ["gws_login".to_string()].into_iter().collect()
        );

        // 6. Cold segment tenant metadata fail-closed checks (Fable R1 line 47):
        let base_snap = exec.backend.metadata_snapshot().unwrap();
        let make_cold = |seg_id: &str, tenant_ids: Vec<String>, st: &str, stid: u16| ColdSegmentRef {
            segment_id: seg_id.to_string(),
            object_key: format!("cold/{seg_id}.seg"),
            object_uri: format!("s3://bucket/cold/{seg_id}.seg"),
            provider: ColdTierProvider::S3,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: base_ms + 5_000,
            max_event_time_ms: base_ms + 15_000,
            row_count: 10,
            raw_wire_bytes: 1_024,
            bytes: 512,
            source_type_ids: vec![stid],
            source_type_names: std::collections::BTreeMap::from([(stid, st.to_string())]),
            source_type_counts: std::collections::BTreeMap::from([(stid, 10)]),
            tenant_ids,
            sha256: "0".repeat(64),
            trailer_sha256: None,
            tiered_at_ms: base_ms + 20_000,
        };

        // Empty cold `tenant_ids` MUST fail closed (`None`) even for `"default"`.
        let mut empty_cold_tenant_snap = base_snap.clone();
        empty_cold_tenant_snap.cold_segments.push(make_cold(
            "cold_empty_tenant",
            Vec::new(),
            "okta",
            okta_id,
        ));
        assert!(
            resolve_provenance_from_metadata_snapshot(
                "* | stats count",
                &tr,
                &ScopeSet::unrestricted(),
                "default",
                &empty_cold_tenant_snap,
                None,
            )
            .is_none(),
            "cold segment with empty tenant_ids MUST fail closed to None"
        );

        // Multi-tenant cold segment matching caller MUST fail closed (`None`).
        let mut multi_tenant_cold_snap = base_snap.clone();
        multi_tenant_cold_snap.hot_segments.clear();
        multi_tenant_cold_snap.cold_segments.push(make_cold(
            "cold_multi_tenant",
            vec!["tenant-a".to_string(), "tenant-b".to_string()],
            "okta",
            okta_id,
        ));
        assert!(
            resolve_provenance_from_metadata_snapshot(
                "* | stats count",
                &tr,
                &ScopeSet::unrestricted(),
                "tenant-a",
                &multi_tenant_cold_snap,
                None,
            )
            .is_none(),
            "multi-tenant cold segment MUST fail closed to None"
        );

        // Single-tenant cold segment matching caller resolves cleanly while non-matching tenant is skipped.
        let mut isolated_cold_snap = base_snap.clone();
        isolated_cold_snap.hot_segments.clear();
        isolated_cold_snap.cold_segments.push(make_cold(
            "cold_tenant_a",
            vec!["tenant-a".to_string()],
            "okta",
            okta_id,
        ));
        isolated_cold_snap.cold_segments.push(make_cold(
            "cold_tenant_b",
            vec!["tenant-b".to_string()],
            "foo",
            foo_id,
        ));
        let tenant_a_res = resolve_provenance_from_metadata_snapshot(
            "* | stats count",
            &tr,
            &ScopeSet::unrestricted(),
            "tenant-a",
            &isolated_cold_snap,
            None,
        )
        .expect("single-tenant cold segment must resolve for matching tenant");
        assert_eq!(
            tenant_a_res.source_types,
            ["okta".to_string()].into_iter().collect()
        );

        // Hydrated cold segment present in `hot_segments` (`is_cold == true`) with empty
        // `tenant_ids` MUST also hit the strict cold fail-closed branch (`None`).
        let mut hydrated_cold_snap = base_snap.clone();
        hydrated_cold_snap.hot_segments[0].is_cold = true;
        hydrated_cold_snap.hot_segments[0].tenant_ids.clear();
        assert!(
            resolve_provenance_from_metadata_snapshot(
                "* | stats count",
                &tr,
                &ScopeSet::unrestricted(),
                "default",
                &hydrated_cold_snap,
                None,
            )
            .is_none(),
            "hydrated cold segment in hot_segments with empty tenant_ids MUST fail closed to None"
        );
    }

    /// NAN-6308: report SQL runs here under its owner's scope; callers without a
    /// user (detection engine, jobs) run without a tenant and still read findings.
    #[tokio::test]
    async fn raw_sql_withholds_findings_from_users_of_one_tenant() {
        use crate::findings_sql_fixture as fx;
        if !fx::in_enclave_process(concat!(
            module_path!(),
            "::raw_sql_withholds_findings_from_users_of_one_tenant"
        )) {
            return;
        }
        let dir = fx::store();
        let exec = NanoOcsfCoreSearchExecutor::new(Arc::new(NanoOcsfBackend::open(&dir).unwrap()));
        let now = Utc::now();
        for (who, tenant, reads) in fx::CALLERS {
            let scope = ScopeSet::unrestricted().with_watch_tenant(tenant.map(str::to_string));
            for hidden in [false, true] {
                for (sql, named, seen) in [
                    (fx::NAMED, true, reads),
                    (fx::UNNAMED[0], false, reads),
                    (fx::UNNAMED[1], false, reads),
                    (fx::LOGS, false, true),
                ] {
                    let request = RawSqlRequest {
                        sql: sql.to_string(),
                        time_range: TimeRangeInput::new(
                            now - Duration::hours(1),
                            now + Duration::minutes(1),
                        ),
                        limit: None,
                        offset: None,
                    };
                    let audit = if hidden { RawSqlAuditAccess::Hidden } else { RawSqlAuditAccess::Visible };
                    let result = exec.execute_raw_sql(request, &scope, audit).await;
                    if named && !reads {
                        let error = result.expect_err(who).to_string();
                        assert!(error.contains(fx::TENANT_REFUSAL), "{error}");
                    } else {
                        let rows = result.unwrap_or_else(|e| panic!("{who} {sql}: {e}")).results;
                        assert_eq!(rows[0]["cnt"].as_i64().unwrap() > 0, seen, "{who} {hidden} {sql}");
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, feature = "enterprise"))]
#[path = "nano_search_executor_tuning_tests.rs"]
mod tuning_enterprise_tests;
