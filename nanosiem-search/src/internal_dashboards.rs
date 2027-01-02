// SPDX-License-Identifier: AGPL-3.0-or-later

//! Internal service-to-service dashboard panel query RPC endpoints on `nanosiem-search`.
//!
//! In Multi-VM `nano/spool` topologies, `nanosiem-api` runs as a lightweight API pod
//! while `nanosiem-search` owns the sized DuckDB pool, NVMe segment cache, and shared
//! `InFlight` coalescer. These `/internal/dashboards/*` routes let `nanosiem-api`
//! delegate both single and batched dashboard panel queries to `nanosiem-search` with:
//! - Lossless per-source RBAC (`InternalScopePayload`), tenant boundary, `enrichments:view`,
//!   and `QueryClass` (`human`/`agent`) forwarding;
//! - Dedicated `TierA` / `FastWave` / `Primary` admission & query lanes;
//! - Process-wide `InFlight` coalescing across concurrent viewers / API replicas;
//! - Settled-window `3600s` / live `300s` Valkey result caching;
//! - Dynamic cgroup-sized DuckDB SQL quotas.
//!
//! Security boundary:
//! - Edge nginx blocks `/internal` and `/internal/*` with `404` across every Compose
//!   and Helm topology.
//! - Every route requires a single `X-Nano-Internal-Token` header matching
//!   `NANO_INTERNAL_CONTROL_TOKEN` via constant-time comparison (fail-closed `401`
//!   when unset, empty, missing, duplicated, or mismatched).

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use futures::stream::{self, StreamExt};
use nanosiem_core::auth::service_credential::constant_time_eq;
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::query::parse_query;
use nanosiem_core::search::admission::{
    with_query_class, AdmissionController, AdmissionLane, QueryClass, QueryPriority,
};
use nanosiem_core::{SearchRequest, SearchResponse, TimeRangeInput};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cache::{response_has_uncacheable_warnings, SearchResultCache};
use crate::error::SearchError;
use crate::inflight::{names_denied_source_parsed, share_eligible_parsed, InFlight};
use crate::internal_observability::{InternalScopePayload, INTERNAL_CONTROL_TOKEN_HEADER};
use crate::nano_ocsf::agentlane::{
    AgentLaneCancelToken, AgentLaneError, AgentLaneExecutor,
    AgentLaneQuota, AgentLaneSqlRequest,
};
use crate::nano_ocsf::backend::InteractiveFastClass;
use crate::nano_ocsf::duckdb_pushdown::SearchLane;
use crate::nano_ocsf::{CancelTokenDropGuard, NanoOcsfBackend, QueryLane};

pub use crate::handlers::search::nano_query_ast_cacheable;

/// Canonical cacheability predicate for `nano/spool` dashboard panels (matches
/// `/api/search` cache rules): rejects identity-enrichment pipes, outer relative
/// time modifiers (`earliest=`/`latest=`), denied-source probes (NAN-3222), and
/// non-deterministic / stateful AST nodes (`| sample`, `random()`, `uuid()`,
/// `now()`, `| lookup`, `| prevalence`, `| ioc_match`, etc.).
pub fn dashboard_panel_cache_eligible(
    parsed: &nanosiem_core::query::Query,
    has_outer_time_modifiers: bool,
    deny_set: &std::collections::BTreeSet<String>,
) -> bool {
    !crate::nano_ocsf::backend::query_ast_uses_identity_enrichment(parsed)
        && !has_outer_time_modifiers
        && !names_denied_source_parsed(Some(parsed), deny_set)
        && nano_query_ast_cacheable(parsed)
}

/// Canonical `InFlight` sharing predicate for `nano/spool` dashboard panels:
/// prevents coalescing across callers for non-deterministic queries (`| sample`,
/// `random()`, `uuid()`, `now()`), outer relative time modifiers, identity
/// enrichment, or denied-source probes.
pub fn dashboard_panel_share_eligible(
    parsed: &nanosiem_core::query::Query,
    has_outer_time_modifiers: bool,
    deny_set: &std::collections::BTreeSet<String>,
) -> bool {
    dashboard_panel_cache_eligible(parsed, has_outer_time_modifiers, deny_set)
        && share_eligible_parsed(Some(parsed), has_outer_time_modifiers, deny_set)
}

/// Checked metadata snapshot loader for zero-I/O report provenance.
///
/// Uses [`NanoOcsfBackend::metadata_snapshot_checked_pinned`] and returns `None`
/// on ANY catalog refresh error or stale/degraded mirror warning so report
/// provenance never trusts a potentially incomplete snapshot.
pub fn metadata_snapshot_checked_for_provenance(
    backend: &NanoOcsfBackend,
) -> Option<crate::NanoMetadataSnapshot> {
    match backend.metadata_snapshot_checked_pinned() {
        Ok((snapshot, _pinned, None)) => Some(snapshot),
        Ok((_snapshot, _pinned, Some(_warning))) => None,
        Err(_) => None,
    }
}

/// Hard panel row cap (mirrors `nanosiem-api/src/handlers/dashboards/query.rs`).
pub const PANEL_ROW_LIMIT: usize = 10_000;

/// Maximum panels accepted in a single internal batch request.
pub const MAX_BATCH_PANELS: usize = 50;

/// Wire request for `POST /internal/dashboards/panel/query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalDashboardPanelQueryRequest {
    /// True when executing raw DuckDB SQL instead of an nPL pipeline.
    #[serde(default)]
    pub is_sql: bool,
    /// Normalized piped search request (populated when `!is_sql`).
    #[serde(default)]
    pub search_request: Option<SearchRequest>,
    /// Pre-validated, macro-expanded, table-rewritten SQL query (populated when `is_sql`).
    #[serde(default)]
    pub sql_query: Option<String>,
    /// Effective time range for the panel query.
    pub time_range: TimeRangeInput,
    /// Row limit (clamped to `1..=PANEL_ROW_LIMIT`).
    #[serde(default = "default_panel_limit")]
    pub limit: usize,
    /// Lossless RBAC scope (`artifact_denied`, `row_filter_only`, `signals_denied`, `watch_tenant`).
    #[serde(default)]
    pub scope: InternalScopePayload,
    /// Explicit caller tenant boundary (`None` => deployment default tenant).
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Authenticated caller user ID (for per-user admission & actor attribution).
    pub user_id: Uuid,
    /// Principal label for SQL rate limiting (`dashboard-sql:<principal>`).
    #[serde(default)]
    pub principal: String,
    /// Cost-classified priority (`Interactive` / `Analytics`).
    pub priority: QueryPriority,
    /// Caller query class (`"human"` or `"agent"`, NAN-4703).
    #[serde(default = "default_query_class")]
    pub query_class: String,
    /// Caller `enrichments:view` grant (for identity enrichment & entity-directory views).
    #[serde(default)]
    pub allow_identity_enrichment: bool,
    /// When true, bypass cache reads and recompute live.
    #[serde(default)]
    pub bypass_cache: bool,
}

fn default_panel_limit() -> usize {
    PANEL_ROW_LIMIT
}

fn default_query_class() -> String {
    "human".to_string()
}

/// Wire response for `POST /internal/dashboards/panel/query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalDashboardPanelQueryResponse {
    pub response: SearchResponse,
    #[serde(default)]
    pub cached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_age_secs: Option<u64>,
    #[serde(default)]
    pub sql_truncated: bool,
}

/// Structured error body returned by `/internal/dashboards/*` so `nanosiem-api`
/// maps every status and error class 1:1 back onto `ApiError`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalDashboardPanelError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

/// One panel item inside `POST /internal/dashboards/panels/batch-query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalBatchDashboardPanelItem {
    pub panel_id: String,
    pub request: InternalDashboardPanelQueryRequest,
}

/// Request body for `POST /internal/dashboards/panels/batch-query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalBatchDashboardPanelRequest {
    pub panels: Vec<InternalBatchDashboardPanelItem>,
}

/// One panel outcome inside `InternalBatchDashboardPanelResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalBatchDashboardPanelResult {
    pub panel_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<InternalDashboardPanelQueryResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub err: Option<InternalDashboardPanelError>,
}

/// Response body for `POST /internal/dashboards/panels/batch-query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalBatchDashboardPanelResponse {
    pub results: Vec<InternalBatchDashboardPanelResult>,
    pub execution_time_ms: u64,
}

/// TTL in seconds for `nano/spool` dashboard panel caching: `3600s` for settled
/// historical windows (`end <= now - 5m`), `300s` for live / still-settling windows.
pub fn nano_panel_cache_ttl_secs(end: DateTime<Utc>, now: DateTime<Utc>) -> u64 {
    if nanosiem_core::search::settled_reuse::is_settled_end(end, now) {
        3_600
    } else {
        300
    }
}

/// Build the dashboard panel Valkey cache key including the caller's `enrichments:view`
/// grant bit (`ev0`/`ev1`) so privileged and unprivileged viewers never collide.
pub fn dashboard_panel_cache_key(
    request: &SearchRequest,
    scope: &ScopeSet,
    tenant_id: Option<&str>,
    allow_identity_enrichment: bool,
) -> String {
    let base = SearchResultCache::cache_key_for_tenant(request, scope, tenant_id);
    format!("{base}:ev{}", u8::from(allow_identity_enrichment))
}

/// Build a strictly isolated `InFlight` coalescing key for concurrent identical
/// dashboard panel queries, incorporating tenant, RBAC `ScopeSet`, `enrichments:view`,
/// `QueryPriority`, and `QueryClass` (`human`/`agent`).
pub fn dashboard_panel_inflight_key(
    request: &SearchRequest,
    scope: &ScopeSet,
    tenant_id: Option<&str>,
    allow_identity_enrichment: bool,
    priority: QueryPriority,
    query_class: QueryClass,
) -> String {
    let authority = format!(
        "dash:{}:{}:ev{}",
        priority,
        query_class.label(),
        u8::from(allow_identity_enrichment)
    );
    SearchResultCache::inflight_key_for_tenant(request, scope, authority.as_bytes(), tenant_id)
}

/// Classify a piped dashboard panel on `nano/spool` into isolated Gate 1
/// (`AdmissionLane`) and Gate 2 (`QueryLane`) lanes (`TierA` / `FastWave` / `Primary`).
///
/// Unlike ClickHouse, zero-I/O Tier-A metadata panels (e.g., 30-day `* | stats count()
/// by class_uid`) and bounded Gear-1 fast-wave panels remain eligible for `TierA` / `Fast`
/// even when the dashboard window exceeds 7 days (`QueryPriority::Analytics`), preventing
/// fast KPI cards from being head-of-line blocked behind Gear-2 scans.
pub fn resolve_dashboard_panel_lanes(
    nano: &NanoOcsfBackend,
    request: &SearchRequest,
    parsed: &nanosiem_core::Query,
    scope: &ScopeSet,
    tenant_id: Option<&str>,
) -> (AdmissionLane, QueryLane) {
    match nano.classify_interactive_fast_class(request, parsed, scope, tenant_id) {
        InteractiveFastClass::TierAMetadata => (AdmissionLane::TierA, QueryLane::InteractiveTierA),
        InteractiveFastClass::FastWave => (AdmissionLane::Fast, QueryLane::InteractiveFastWave),
        InteractiveFastClass::Standard => (AdmissionLane::Primary, QueryLane::Interactive),
    }
}

/// Dynamically size the `nano/spool` dashboard SQL sandbox quota from container
/// cgroup / host sizing instead of legacy hardcoded 512 MiB / 30s caps, while
/// still clamping strictly inside `sizing` so small 2–4 GiB containers stay safe.
pub fn panel_sql_quota_for_sizing(
    sizing: &nano_spool::sizing::AutoSizedOcsfConfig,
) -> AgentLaneQuota {
    let mem_mib = sizing.profile.memory_mib();
    let timeout_secs = if mem_mib <= 2_560 {
        30
    } else if mem_mib <= 5_120 {
        45
    } else if mem_mib <= 10_240 {
        60
    } else {
        90
    };
    let target_mem_mb = (sizing.duckdb_memory_limit_mib as usize).clamp(128, 4_096);
    let mut quota = AgentLaneQuota::custom(
        sizing.max_concurrent_duckdb.clamp(1, 16),
        600,
        PANEL_ROW_LIMIT,
        timeout_secs,
        target_mem_mb,
    );
    quota.duckdb_threads = sizing.duckdb_threads.clamp(1, 8);
    quota.max_scan_rows = AgentLaneQuota::max_scan_rows_for_mem_mib(mem_mib);
    quota.clamped_to_sizing(sizing)
}

/// Bounded panel concurrency for `POST /api/dashboards/panels/batch-query` on `nano/spool`.
pub fn batch_panel_concurrency_for_sizing(
    sizing: &nano_spool::sizing::AutoSizedOcsfConfig,
) -> usize {
    sizing
        .max_concurrent_duckdb
        .saturating_mul(2)
        .max(sizing.query_cpu_threads)
        .clamp(4, 12)
}

fn shared_sql_executor() -> &'static AgentLaneExecutor {
    static EXECUTOR: OnceLock<AgentLaneExecutor> = OnceLock::new();
    EXECUTOR.get_or_init(|| {
        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        let quota = panel_sql_quota_for_sizing(&sizing);
        let global_conc = AgentLaneQuota::sized_global_sql_concurrency(32, &sizing);
        AgentLaneExecutor::with_global_concurrency(quota, global_conc)
    })
}

fn dashboard_panel_inflight(
) -> &'static InFlight<Arc<SearchResponse>, InternalDashboardPanelError> {
    static INFLIGHT: OnceLock<InFlight<Arc<SearchResponse>, InternalDashboardPanelError>> =
        OnceLock::new();
    INFLIGHT.get_or_init(InFlight::default)
}

fn is_low_disk_breaker(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("free space") && lower.contains("circuit breaker")
}

fn map_search_error(err: SearchError) -> InternalDashboardPanelError {
    match err {
        SearchError::ParseError(message) => InternalDashboardPanelError {
            status: StatusCode::BAD_REQUEST.as_u16(),
            code: "parse_error".to_string(),
            message,
        },
        SearchError::StructuredParseError { formatted, .. } => InternalDashboardPanelError {
            status: StatusCode::BAD_REQUEST.as_u16(),
            code: "parse_error".to_string(),
            message: formatted,
        },
        SearchError::BadRequest(message) => InternalDashboardPanelError {
            status: StatusCode::BAD_REQUEST.as_u16(),
            code: "bad_request".to_string(),
            message,
        },
        SearchError::Forbidden(message) => InternalDashboardPanelError {
            status: StatusCode::FORBIDDEN.as_u16(),
            code: "forbidden".to_string(),
            message,
        },
        SearchError::NotFound(message) => InternalDashboardPanelError {
            status: StatusCode::NOT_FOUND.as_u16(),
            code: "not_found".to_string(),
            message,
        },
        SearchError::AdmissionDenied(message) => InternalDashboardPanelError {
            status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
            code: "too_many_requests".to_string(),
            message,
        },
        SearchError::ResourceExhausted(message) if is_low_disk_breaker(&message) => {
            InternalDashboardPanelError {
                status: StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                code: "service_unavailable".to_string(),
                message,
            }
        }
        SearchError::ResourceExhausted(message) | SearchError::ViewMemoryBusy(message) => {
            InternalDashboardPanelError {
                status: StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                code: "backpressure".to_string(),
                message,
            }
        }
        SearchError::Cancelled | SearchError::QueryTimeout(_) => InternalDashboardPanelError {
            status: StatusCode::REQUEST_TIMEOUT.as_u16(),
            code: "timeout".to_string(),
            message: err.to_string(),
        },
        other => InternalDashboardPanelError {
            status: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
            code: "internal_error".to_string(),
            message: other.to_string(),
        },
    }
}

fn map_agentlane_error(err: AgentLaneError) -> InternalDashboardPanelError {
    match err {
        AgentLaneError::SqlRejected(message) | AgentLaneError::BadRequest(message) => {
            InternalDashboardPanelError {
                status: StatusCode::BAD_REQUEST.as_u16(),
                code: "sql_validation_error".to_string(),
                message,
            }
        }
        AgentLaneError::RateLimited { .. }
        | AgentLaneError::PoolBusy { .. }
        | AgentLaneError::SqlCheckerBusy => {
            InternalDashboardPanelError {
                status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                code: "too_many_requests".to_string(),
                message: err.to_string(),
            }
        }
        AgentLaneError::PermissionDenied(message) => InternalDashboardPanelError {
            status: StatusCode::FORBIDDEN.as_u16(),
            code: "forbidden".to_string(),
            message,
        },
        AgentLaneError::QueryTimeout { timeout_secs } => InternalDashboardPanelError {
            status: StatusCode::REQUEST_TIMEOUT.as_u16(),
            code: "timeout".to_string(),
            message: format!("Query timeout after {}ms", timeout_secs.saturating_mul(1000)),
        },
        AgentLaneError::QueryFailed(message) => InternalDashboardPanelError {
            status: StatusCode::BAD_REQUEST.as_u16(),
            code: "bad_request".to_string(),
            message,
        },
        AgentLaneError::BackendUnavailable => InternalDashboardPanelError {
            status: StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            code: "service_unavailable".to_string(),
            message: err.to_string(),
        },
        AgentLaneError::Internal(message) => InternalDashboardPanelError {
            status: StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
            code: "internal_error".to_string(),
            message,
        },
    }
}

/// Share only query-determined failures with coalesced followers; transient or
/// caller-specific errors (`too_many_requests`, `service_unavailable`, `backpressure`,
/// `internal_error`) return `None` so one waiting follower takes over cleanly.
fn shareable_panel_error(err: &InternalDashboardPanelError) -> Option<InternalDashboardPanelError> {
    match err.code.as_str() {
        "parse_error" | "bad_request" | "sql_validation_error" | "forbidden" | "timeout" => {
            Some(err.clone())
        }
        _ => None,
    }
}

fn spawn_cache_set_with_ttl(
    cache: &SearchResultCache,
    cache_key: String,
    response: &SearchResponse,
    ttl_secs: u64,
) {
    if response.results.is_empty()
        || response_has_uncacheable_warnings(response.warnings.as_deref())
    {
        return;
    }
    let cache = cache.clone();
    let resp = response.clone();
    tokio::spawn(async move {
        cache.set_cached_with_ttl_owned(cache_key, resp, ttl_secs).await;
    });
}

#[derive(Clone)]
struct InternalDashboardsState {
    nano_ocsf: Option<Arc<NanoOcsfBackend>>,
    admission: Option<Arc<AdmissionController>>,
    result_cache: Option<SearchResultCache>,
    expected_token: Option<Arc<str>>,
}

/// Build the internal dashboards RPC router using `NANO_INTERNAL_CONTROL_TOKEN` from env.
pub fn router(
    nano_ocsf: Option<Arc<NanoOcsfBackend>>,
    admission: Option<Arc<AdmissionController>>,
    result_cache: Option<SearchResultCache>,
) -> Router {
    let expected = std::env::var("NANO_INTERNAL_CONTROL_TOKEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    router_with_token(nano_ocsf, admission, result_cache, expected)
}

/// Build the internal dashboards RPC router with an explicit token (tests).
pub fn router_with_token(
    nano_ocsf: Option<Arc<NanoOcsfBackend>>,
    admission: Option<Arc<AdmissionController>>,
    result_cache: Option<SearchResultCache>,
    expected_token: Option<String>,
) -> Router {
    let state = InternalDashboardsState {
        nano_ocsf,
        admission,
        result_cache,
        expected_token: expected_token
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(Arc::from),
    };
    Router::new()
        .route("/internal/dashboards/panel/query", post(handle_panel_query))
        .route(
            "/internal/dashboards/panels/batch-query",
            post(handle_batch_panel_query),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            internal_token_auth_middleware,
        ))
        .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(nanosiem_api_lib::panic_isolation::catch_panic_layer())
        .layer(axum::middleware::from_fn(
            nanosiem_api_lib::api_cache_control::api_default_cache_control,
        ))
        .with_state(state)
}

async fn internal_token_auth_middleware(
    State(state): State<InternalDashboardsState>,
    request: Request,
    next: Next,
) -> Response {
    if let Err(status) = verify_internal_token(request.headers(), state.expected_token.as_deref()) {
        return (status, "unauthorized").into_response();
    }
    next.run(request).await
}

fn verify_internal_token(headers: &HeaderMap, expected: Option<&str>) -> Result<(), StatusCode> {
    let Some(expected) = expected.filter(|s| !s.is_empty()) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let mut values = headers.get_all(INTERNAL_CONTROL_TOKEN_HEADER).iter();
    let presented = match (values.next(), values.next()) {
        (Some(v), None) => v.to_str().ok().map(str::trim).filter(|s| !s.is_empty()),
        _ => None,
    };
    match presented {
        Some(tok) if constant_time_eq(tok.as_bytes(), expected.as_bytes()) => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

async fn execute_internal_panel(
    state: &InternalDashboardsState,
    req: InternalDashboardPanelQueryRequest,
) -> Result<InternalDashboardPanelQueryResponse, InternalDashboardPanelError> {
    let Some(ref nano) = state.nano_ocsf else {
        return Err(InternalDashboardPanelError {
            status: StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            code: "service_unavailable".to_string(),
            message: "nanostore backend unavailable".to_string(),
        });
    };

    let scope = req.scope.into_scope_set();
    let tenant_id = req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let query_class =
        nanosiem_core::search::admission::parse_query_class_header(Some(&req.query_class));
    let limit = req.limit.clamp(1, PANEL_ROW_LIMIT);

    if req.is_sql {
        let Some(sql) = req.sql_query.filter(|s| !s.trim().is_empty()) else {
            return Err(InternalDashboardPanelError {
                status: StatusCode::BAD_REQUEST.as_u16(),
                code: "bad_request".to_string(),
                message: "sql_query is required when is_sql=true".to_string(),
            });
        };
        // Source-scoped principals fail closed on raw SQL, as in `nanosiem-api`. The executor
        // checks `detections:view` and `enrichments:view`.
        if !scope.artifact_deny_set().is_empty() {
            return Err(InternalDashboardPanelError {
                status: StatusCode::BAD_REQUEST.as_u16(),
                code: "sql_validation_error".to_string(),
                message: "Raw SQL dashboard panels are disabled for source-scoped principals"
                    .to_string(),
            });
        }
        let scoped_nano = nano
            .for_tenant(tenant_id.clone())
            .with_identity_enrichment(req.allow_identity_enrichment);
        let principal = if req.principal.trim().is_empty() {
            format!("dashboard-sql:{}", req.user_id)
        } else {
            req.principal
        };
        let sql_req = AgentLaneSqlRequest {
            sql,
            time_range: Some(req.time_range),
            limit: Some(limit),
        };
        let sql_resp = with_query_class(query_class, async {
            shared_sql_executor()
                .execute_sql_with_quota_and_enrichment_access(
                    &scoped_nano,
                    &principal,
                    &sql_req,
                    &scope,
                    None,
                    req.allow_identity_enrichment,
                )
                .await
        })
        .await
        .map_err(map_agentlane_error)?;

        let total_count = sql_resp.rows.len() as u64;
        let sql_truncated = sql_resp.truncated;
        let results: Vec<serde_json::Value> = sql_resp
            .rows
            .into_iter()
            .take(limit)
            .map(|row| serde_json::Value::Object(row.into_iter().collect()))
            .collect();
        let mut resp = SearchResponse {
            results,
            total_count,
            execution_time_ms: sql_resp.execution_time_ms.round().max(0.0) as u64,
            server_wall_ms: None,
            queue_wait_ms: None,
            fields: Vec::new(),
            generated_sql: None,
            histogram: None,
            warnings: None,
            cost_score: None,
            display_type: None,
            column_order: (!sql_resp.columns.is_empty()).then_some(sql_resp.columns),
            truncated: sql_truncated,
            deep_scan: None,
        };
        nanosiem_core::search::external_executor::redact_search_response_for_tenant(
            &mut resp,
            tenant_id.as_deref(),
        )
        .await;
        return Ok(InternalDashboardPanelQueryResponse {
            response: resp,
            cached: false,
            cache_age_secs: None,
            sql_truncated,
        });
    }

    let Some(mut search_request) = req.search_request else {
        return Err(InternalDashboardPanelError {
            status: StatusCode::BAD_REQUEST.as_u16(),
            code: "bad_request".to_string(),
            message: "search_request is required when is_sql=false".to_string(),
        });
    };
    search_request.limit = Some(search_request.limit.unwrap_or(limit).clamp(1, PANEL_ROW_LIMIT));

    // Defense-in-depth dataset RBAC check before cache lookup or execution.
    if let Err(err) = nanosiem_core::search::service::check_dataset_access(
        &scope,
        search_request.dataset.as_deref(),
        &search_request.query,
    ) {
        return Err(InternalDashboardPanelError {
            status: StatusCode::FORBIDDEN.as_u16(),
            code: "forbidden".to_string(),
            message: err.to_string(),
        });
    }

    let parsed = parse_query(&search_request.query).map_err(|e| InternalDashboardPanelError {
        status: StatusCode::BAD_REQUEST.as_u16(),
        code: "parse_error".to_string(),
        message: e.to_string(),
    })?;
    // The API checks this before it sends the panel here; this holds for any other sender too.
    with_query_class(query_class, async {
        nanosiem_core::search::ai_command_policy::enforce(
            &search_request.query,
            &parsed,
            &[],
            "dashboard_panel",
        )
    })
    .await
    .map_err(|e| InternalDashboardPanelError {
        status: StatusCode::BAD_REQUEST.as_u16(),
        code: "bad_request".to_string(),
        message: e.to_string(),
    })?;
    let has_time_mods = nanosiem_core::query::has_outer_time_modifiers(&search_request.query);
    let cache_eligible =
        search_request.use_cache && dashboard_panel_cache_eligible(&parsed, has_time_mods, scope.deny_set());
    let ttl_secs = nano_panel_cache_ttl_secs(search_request.time_range.end, Utc::now());
    let cache_key = dashboard_panel_cache_key(
        &search_request,
        &scope,
        tenant_id.as_deref(),
        req.allow_identity_enrichment,
    );

    if cache_eligible && !req.bypass_cache {
        if let Some(ref cache) = state.result_cache {
            if let Some(mut hit) = cache.get_cached::<SearchResponse>(&cache_key).await {
                nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                    &mut hit,
                    tenant_id.as_deref(),
                )
                .await;
                let age = cache.age_secs_for_ttl(&cache_key, ttl_secs).await;
                return Ok(InternalDashboardPanelQueryResponse {
                    response: hit,
                    cached: true,
                    cache_age_secs: age,
                    sql_truncated: false,
                });
            }
        }
    }

    let scoped_nano = nano
        .for_tenant(tenant_id.clone())
        .with_identity_enrichment(req.allow_identity_enrichment);
    let (admission_lane, query_lane) = resolve_dashboard_panel_lanes(
        &scoped_nano,
        &search_request,
        &parsed,
        &scope,
        tenant_id.as_deref(),
    );

    let share_eligible =
        !req.bypass_cache && dashboard_panel_share_eligible(&parsed, has_time_mods, scope.deny_set());
    let inflight_key = share_eligible.then(|| {
        dashboard_panel_inflight_key(
            &search_request,
            &scope,
            tenant_id.as_deref(),
            req.allow_identity_enrichment,
            req.priority,
            query_class,
        )
    });

    let admission = state.admission.clone();
    let user_id = req.user_id;
    let priority = req.priority;
    let run_live = || {
        let scoped_nano = Arc::clone(&scoped_nano);
        let search_request = search_request.clone();
        let scope = scope.clone();
        let tenant_id = tenant_id.clone();
        let admission = admission.clone();
        async move {
            with_query_class(query_class, async move {
                let _adm_permit = if let Some(controller) = admission {
                    let adm_id = format!("dashboard-panel-{}", Uuid::now_v7());
                    Some(
                        controller
                            .acquire_in_lane(&adm_id, user_id, priority, admission_lane)
                            .await
                            .map_err(|e| InternalDashboardPanelError {
                                status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                                code: "too_many_requests".to_string(),
                                message: e.to_string(),
                            })?,
                    )
                } else {
                    None
                };
                let cancel = Arc::new(AgentLaneCancelToken::new());
                let mut drop_cancel = CancelTokenDropGuard::new(Some(Arc::clone(&cancel)));
                let resp = nanosiem_core::search::request_actor::with_request_actor(
                    user_id,
                    scoped_nano.execute_search_with_cancel_tenant_lanes_and_progress(
                        &search_request,
                        &scope,
                        Some(cancel),
                        tenant_id.as_deref(),
                        query_lane,
                        SearchLane::Interactive,
                        None,
                    ),
                )
                .await
                .map_err(map_search_error)?;
                drop_cancel.disarm();
                Ok(Arc::new(resp))
            })
            .await
        }
    };

    let (resp_arc, is_leader) = match inflight_key.as_deref() {
        Some(key) => {
            let (res, role) = dashboard_panel_inflight()
                .run(key, run_live, shareable_panel_error)
                .await;
            (res?, role == crate::inflight::Role::Leader)
        }
        None => (run_live().await?, true),
    };

    // Apply current tenant GDPR tombstones at return time for BOTH leader and every
    // InFlight follower (O(1) no-op when tombstone registry is empty) before caching.
    let mut response = Arc::try_unwrap(resp_arc).unwrap_or_else(|arc| (*arc).clone());
    nanosiem_core::search::external_executor::redact_search_response_for_tenant(
        &mut response,
        tenant_id.as_deref(),
    )
    .await;

    if is_leader && cache_eligible {
        if let Some(ref cache) = state.result_cache {
            spawn_cache_set_with_ttl(cache, cache_key, &response, ttl_secs);
        }
    }

    Ok(InternalDashboardPanelQueryResponse {
        response,
        cached: false,
        cache_age_secs: None,
        sql_truncated: false,
    })
}

async fn handle_panel_query(
    State(state): State<InternalDashboardsState>,
    Json(req): Json<InternalDashboardPanelQueryRequest>,
) -> Response {
    match execute_internal_panel(&state, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => {
            let status =
                StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(err)).into_response()
        }
    }
}

async fn handle_batch_panel_query(
    State(state): State<InternalDashboardsState>,
    Json(req): Json<InternalBatchDashboardPanelRequest>,
) -> Response {
    if req.panels.is_empty() || req.panels.len() > MAX_BATCH_PANELS {
        let err = InternalDashboardPanelError {
            status: StatusCode::BAD_REQUEST.as_u16(),
            code: "bad_request".to_string(),
            message: format!(
                "batch panel count must be between 1 and {MAX_BATCH_PANELS} (got {})",
                req.panels.len()
            ),
        };
        return (StatusCode::BAD_REQUEST, Json(err)).into_response();
    }

    let started = Instant::now();
    let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
    let concurrency = batch_panel_concurrency_for_sizing(&sizing);

    let mut indexed_results: Vec<(usize, InternalBatchDashboardPanelResult)> =
        stream::iter(req.panels.into_iter().enumerate())
            .map(|(idx, item)| {
                let state = state.clone();
                async move {
                    let result = match execute_internal_panel(&state, item.request).await {
                        Ok(ok) => InternalBatchDashboardPanelResult {
                            panel_id: item.panel_id,
                            ok: Some(ok),
                            err: None,
                        },
                        Err(err) => InternalBatchDashboardPanelResult {
                            panel_id: item.panel_id,
                            ok: None,
                            err: Some(err),
                        },
                    };
                    (idx, result)
                }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;

    indexed_results.sort_by_key(|(idx, _)| *idx);
    let results = indexed_results.into_iter().map(|(_, r)| r).collect();
    (
        StatusCode::OK,
        Json(InternalBatchDashboardPanelResponse {
            results,
            execution_time_ms: started.elapsed().as_millis() as u64,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request as HttpRequest;
    use chrono::Duration;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use serde_json::json;
    use tower::util::ServiceExt;

    #[test]
    fn nano_panel_cache_ttl_uses_3600s_for_settled_and_300s_for_live() {
        let now = Utc::now();
        assert_eq!(nano_panel_cache_ttl_secs(now - Duration::minutes(10), now), 3_600);
        assert_eq!(nano_panel_cache_ttl_secs(now - Duration::minutes(1), now), 300);
    }

    #[test]
    fn panel_sql_quota_scales_dynamically_from_sizing() {
        let small = nano_spool::sizing::resolve_auto_sized_config(
            nano_spool::sizing::ContainerResourceProfile {
                memory_bytes: 2 * 1024 * 1024 * 1024,
                memory_from_cgroup: true,
                effective_cpus: 2,
                cpus_from_cgroup: true,
            },
            |_| None,
        );
        let large = nano_spool::sizing::resolve_auto_sized_config(
            nano_spool::sizing::ContainerResourceProfile {
                memory_bytes: 32 * 1024 * 1024 * 1024,
                memory_from_cgroup: true,
                effective_cpus: 16,
                cpus_from_cgroup: true,
            },
            |_| None,
        );
        let q_small = panel_sql_quota_for_sizing(&small);
        let q_large = panel_sql_quota_for_sizing(&large);

        assert!(q_small.max_memory_mb <= small.duckdb_memory_limit_mib as usize);
        assert_eq!(q_small.timeout_secs, 30);
        assert!(q_large.max_memory_mb > 512, "large pod must unlock >512 MiB SQL memory: {q_large:?}");
        assert!(q_large.max_memory_mb <= large.duckdb_memory_limit_mib as usize);
        assert_eq!(q_large.timeout_secs, 90);
        assert!(q_large.max_scan_rows > q_small.max_scan_rows);
    }

    #[test]
    fn dashboard_panel_inflight_key_isolates_tenant_scope_enrichment_and_class() {
        let now = Utc::now();
        let req = SearchRequest {
            query: "* | stats count by device.hostname".to_string(),
            time_range: TimeRangeInput::new(now - Duration::hours(1), now),
            limit: Some(100),
            offset: None,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: true,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let open = ScopeSet::unrestricted();
        let denied = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());

        let k_a = dashboard_panel_inflight_key(
            &req,
            &open,
            Some("tenant_a"),
            false,
            QueryPriority::Interactive,
            QueryClass::Human,
        );
        let k_b = dashboard_panel_inflight_key(
            &req,
            &open,
            Some("tenant_b"),
            false,
            QueryPriority::Interactive,
            QueryClass::Human,
        );
        let k_denied = dashboard_panel_inflight_key(
            &req,
            &denied,
            Some("tenant_a"),
            false,
            QueryPriority::Interactive,
            QueryClass::Human,
        );
        let k_enrich = dashboard_panel_inflight_key(
            &req,
            &open,
            Some("tenant_a"),
            true,
            QueryPriority::Interactive,
            QueryClass::Human,
        );
        let k_agent = dashboard_panel_inflight_key(
            &req,
            &open,
            Some("tenant_a"),
            false,
            QueryPriority::Interactive,
            QueryClass::Agent,
        );

        assert_ne!(k_a, k_b, "tenant isolation failed");
        assert_ne!(k_a, k_denied, "RBAC scope isolation failed");
        assert_ne!(k_a, k_enrich, "enrichments:view isolation failed");
        assert_ne!(k_a, k_agent, "QueryClass isolation failed");
    }

    #[tokio::test]
    async fn internal_dashboards_router_enforces_token_rbac_and_batch_execution() {
        let dir = std::env::temp_dir().join(format!("nano_int_dash_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let base_ms = (now - Duration::minutes(15)).timestamp_millis();
        let sysmon_id = deterministic_source_type_id("windows_sysmon");
        let secret_id = deterministic_source_type_id("hr_payroll");

        let make_rec = |offset_ms: i64, st: &str, stid: u16, host: &str, rand: u64| {
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": host },
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(base_ms + offset_ms, 1007, 1, rand),
                event_time_ms: base_ms + offset_ms,
                ingest_time_ms: base_ms + offset_ms + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: st.to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("dash_seg.seg"),
            vec![
                make_rec(10_000, "windows_sysmon", sysmon_id, "wk-1", 1),
                make_rec(20_000, "windows_sysmon", sysmon_id, "wk-2", 2),
                make_rec(30_000, "hr_payroll", secret_id, "pay-1", 3),
            ],
            WriterConfig {
                segment_id: "dash_seg".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "dash_seg.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let app = router_with_token(Some(Arc::clone(&nano)), None, None, Some("secret-tok".into()));
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(1));

        // 1. Missing internal token -> 401 before body parsing.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::post("/internal/dashboards/panel/query")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 2. Valid token + restricted scope hides hr_payroll.
        let restricted = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());
        let make_panel_req = |q: &str| InternalDashboardPanelQueryRequest {
            is_sql: false,
            search_request: Some(SearchRequest {
                query: q.to_string(),
                time_range: tr.clone(),
                limit: Some(100),
                offset: None,
                include_sql: Some(false),
                skip_histogram: true,
                skip_field_stats: true,
                use_cache: true,
                table_view: false,
                request_id: None,
                async_mode: false,
                priority: None,
                dataset: None,
                deep_scan: None,
            }),
            sql_query: None,
            time_range: tr.clone(),
            limit: 100,
            scope: InternalScopePayload::from(&restricted),
            tenant_id: None,
            user_id: Uuid::now_v7(),
            principal: "test".to_string(),
            priority: QueryPriority::Interactive,
            query_class: "human".to_string(),
            allow_identity_enrichment: false,
            bypass_cache: false,
        };

        let single_body = serde_json::to_vec(&make_panel_req("* | stats count")).unwrap();
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::post("/internal/dashboards/panel/query")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .body(Body::from(single_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let parsed: InternalDashboardPanelQueryResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.response.results[0]["count"], 2);

        // 3. Batch endpoint executes multiple panels in order and isolates per-panel errors.
        let batch_req = InternalBatchDashboardPanelRequest {
            panels: vec![
                InternalBatchDashboardPanelItem {
                    panel_id: "kpi-total".to_string(),
                    request: make_panel_req("* | stats count"),
                },
                InternalBatchDashboardPanelItem {
                    panel_id: "by-host".to_string(),
                    request: make_panel_req("* | stats count by device.hostname"),
                },
            ],
        };
        let batch_resp = app
            .clone()
            .oneshot(
                HttpRequest::post("/internal/dashboards/panels/batch-query")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .body(Body::from(serde_json::to_vec(&batch_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(batch_resp.status(), StatusCode::OK);
        let batch_bytes = to_bytes(batch_resp.into_body(), 1024 * 1024).await.unwrap();
        let batch_parsed: InternalBatchDashboardPanelResponse =
            serde_json::from_slice(&batch_bytes).unwrap();
        assert_eq!(batch_parsed.results.len(), 2);
        assert_eq!(batch_parsed.results[0].panel_id, "kpi-total");
        assert_eq!(batch_parsed.results[0].ok.as_ref().unwrap().response.results[0]["count"], 2);
        assert_eq!(batch_parsed.results[1].panel_id, "by-host");
        assert_eq!(batch_parsed.results[1].ok.as_ref().unwrap().response.results.len(), 2);

        // 4. Defense-in-depth RBAC checks on internal endpoint:
        //    - Source-scoped raw SQL -> 400 sql_validation_error
        //    - signals_denied querying ocsf_detection_finding -> 403 forbidden
        //    - signals_denied querying piped dataset=signals -> 403 forbidden
        let scoped_sql_req = InternalDashboardPanelQueryRequest {
            is_sql: true,
            search_request: None,
            sql_query: Some("SELECT COUNT(*) FROM ocsf_events".to_string()),
            time_range: tr.clone(),
            limit: 100,
            scope: InternalScopePayload::from(&restricted),
            tenant_id: None,
            user_id: Uuid::now_v7(),
            principal: "test".to_string(),
            priority: QueryPriority::Interactive,
            query_class: "human".to_string(),
            allow_identity_enrichment: false,
            bypass_cache: true,
        };
        let r_scoped_sql = app
            .clone()
            .oneshot(
                HttpRequest::post("/internal/dashboards/panel/query")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .body(Body::from(serde_json::to_vec(&scoped_sql_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_scoped_sql.status(), StatusCode::BAD_REQUEST);

        let no_signals_scope = ScopeSet::unrestricted().with_signals_denied(true);
        let findings_sql_req = InternalDashboardPanelQueryRequest {
            scope: InternalScopePayload::from(&no_signals_scope),
            sql_query: Some("SELECT COUNT(*) FROM ocsf_detection_finding".to_string()),
            ..scoped_sql_req
        };
        let r_findings = app
            .clone()
            .oneshot(
                HttpRequest::post("/internal/dashboards/panel/query")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .body(Body::from(serde_json::to_vec(&findings_sql_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_findings.status(), StatusCode::FORBIDDEN);

        let mut signals_piped = make_panel_req("* | stats count");
        signals_piped.scope = InternalScopePayload::from(&no_signals_scope);
        signals_piped.search_request.as_mut().unwrap().dataset = Some("signals".to_string());
        let r_signals_piped = app
            .oneshot(
                HttpRequest::post("/internal/dashboards/panel/query")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .body(Body::from(serde_json::to_vec(&signals_piped).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_signals_piped.status(), StatusCode::FORBIDDEN);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_and_share_eligibility_rejects_time_modifiers_nondeterministic_and_denied_probes() {
        let empty_deny = std::collections::BTreeSet::new();
        let hr_deny: std::collections::BTreeSet<String> =
            ["hr_payroll".to_string()].into_iter().collect();

        // Plain deterministic aggregation is both cacheable and InFlight-shareable.
        let plain = "* | stats count() by class_uid";
        let ast_plain = parse_query(plain).unwrap();
        assert!(dashboard_panel_cache_eligible(
            &ast_plain,
            nanosiem_core::query::has_outer_time_modifiers(plain),
            &empty_deny
        ));
        assert!(dashboard_panel_share_eligible(
            &ast_plain,
            nanosiem_core::query::has_outer_time_modifiers(plain),
            &empty_deny
        ));

        // Relative time modifiers, non-deterministic pipes/functions, and identity enrichment
        // must be neither cached nor InFlight-coalesced.
        for q in [
            "earliest=-15m * | stats count()",
            "* | sample 10",
            "* | eval r=random()",
            "* | eval u=uuid()",
            "* | eval t=now()",
            "* | resolve_identity src_endpoint.ip",
        ] {
            let has_tm = nanosiem_core::query::has_outer_time_modifiers(q);
            let ast = parse_query(q).unwrap_or_else(|e| panic!("failed parsing `{q}`: {e}"));
            assert!(
                !dashboard_panel_cache_eligible(&ast, has_tm, &empty_deny),
                "query `{q}` must NOT be cache_eligible"
            );
            assert!(
                !dashboard_panel_share_eligible(&ast, has_tm, &empty_deny),
                "query `{q}` must NOT be share_eligible"
            );
        }

        // Denied-source probe (NAN-3222) must never hit cache or share InFlight.
        let probe = "source_type=hr_payroll | stats count()";
        let ast_probe = parse_query(probe).unwrap();
        assert!(!dashboard_panel_cache_eligible(&ast_probe, false, &hr_deny));
        assert!(!dashboard_panel_share_eligible(&ast_probe, false, &hr_deny));
    }

    /// NAN-6308: the API sends the viewer's scope, and it decides here too.
    #[tokio::test]
    async fn sql_panels_withhold_findings_from_users_of_one_tenant() {
        use crate::findings_sql_fixture as fx;
        if !fx::in_enclave_process(concat!(
            module_path!(),
            "::sql_panels_withhold_findings_from_users_of_one_tenant"
        )) {
            return;
        }
        let dir = fx::store();
        let nano = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let app = router_with_token(Some(nano), None, None, Some("secret-tok".into()));
        let now = Utc::now();
        for (who, tenant, reads) in fx::CALLERS {
            let scope = ScopeSet::unrestricted().with_watch_tenant(tenant.map(str::to_string));
            let send = |sql: &str| {
                let request = InternalDashboardPanelQueryRequest {
                    is_sql: true,
                    search_request: None,
                    sql_query: Some(sql.to_string()),
                    time_range: TimeRangeInput::new(
                        now - Duration::hours(1),
                        now + Duration::minutes(1),
                    ),
                    limit: 100,
                    scope: InternalScopePayload::from(&scope),
                    tenant_id: tenant.map(str::to_string),
                    user_id: Uuid::now_v7(),
                    principal: "test".to_string(),
                    priority: QueryPriority::Interactive,
                    query_class: "human".to_string(),
                    allow_identity_enrichment: false,
                    bypass_cache: true,
                };
                let request = HttpRequest::post("/internal/dashboards/panel/query")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap();
                let app = app.clone();
                async move {
                    let resp = app.oneshot(request).await.unwrap();
                    let status = resp.status();
                    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
                    (status, String::from_utf8(bytes.to_vec()).unwrap())
                }
            };
            let (status, body) = send(fx::NAMED).await;
            assert_eq!(status == StatusCode::OK, reads, "{who}: {body}");
            assert_eq!(body.contains(fx::TENANT_REFUSAL), !reads, "{who}: {body}");
            for (sql, seen) in [(fx::UNNAMED[0], reads), (fx::UNNAMED[1], reads), (fx::LOGS, true)] {
                let (status, body) = send(sql).await;
                assert_eq!(status, StatusCode::OK, "{who} {sql}: {body}");
                let parsed: InternalDashboardPanelQueryResponse =
                    serde_json::from_str(&body).unwrap();
                let count = parsed.response.results[0]["cnt"].as_i64().unwrap();
                assert_eq!(count > 0, seen, "{who} {sql}: {body}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_user_of_one_tenant_shares_no_cached_panel_with_a_wider_user() {
        let now = Utc::now();
        let request: SearchRequest = serde_json::from_value(json!({
            "query": "dataset=signals | stats count by finding_info.title",
            "time_range": { "start": now - Duration::hours(1), "end": now },
        }))
        .unwrap();
        let wide = ScopeSet::unrestricted();
        let limited = ScopeSet::unrestricted().with_watch_tenant(Some("acme".into()));
        let key = |scope| dashboard_panel_cache_key(&request, scope, Some("acme"), false);
        assert_ne!(key(&wide), key(&limited));
    }
}
