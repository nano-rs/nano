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
                // isolated heavy DuckDB pool. Untrusted user-facing traffic stays on
                // `Interactive` so user searches can never starve background jobs.
                if self.allow_priority0 {
                    return (QueryLane::Background, SearchLane::HeavyLongHaul);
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
        AgentLaneError::RateLimited { .. } | AgentLaneError::PoolBusy { .. } => {
            SearchError::AdmissionDenied(err.to_string())
        }
        AgentLaneError::SqlRejected(msg) | AgentLaneError::BadRequest(msg) => {
            SearchError::SqlValidationError(msg)
        }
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
                .with_signals_denied(scope.signals_denied()),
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
}

#[cfg(all(test, feature = "enterprise"))]
#[path = "nano_search_executor_tuning_tests.rs"]
mod tuning_enterprise_tests;
