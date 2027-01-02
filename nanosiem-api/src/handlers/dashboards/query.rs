// SPDX-License-Identifier: AGPL-3.0-or-later

//! Panel query execution and variable substitution helpers

use axum::{extract::State, Extension, Json};
use futures::stream::{self, StreamExt};
use nanosiem_core::{
    auth::permissions,
    query::parse_query,
    search::query_processing::{
        classify_query_cost, validate_panel_query_commands,
        validate_panel_query_unscoped_prevalence,
    },
    SearchRequest, SearchResponse,
};
use nanosiem_search::cache::SearchResultCache;
use nanosiem_search::inflight::{InFlight, Role as InflightRole};
use nanosiem_search::internal_dashboards::{
    batch_panel_concurrency_for_sizing, dashboard_panel_cache_eligible,
    dashboard_panel_inflight_key, dashboard_panel_share_eligible, nano_panel_cache_ttl_secs,
    panel_sql_quota_for_sizing, resolve_dashboard_panel_lanes, InternalBatchDashboardPanelItem,
    InternalBatchDashboardPanelRequest, InternalBatchDashboardPanelResponse,
    InternalDashboardPanelError, InternalDashboardPanelQueryRequest,
    InternalDashboardPanelQueryResponse,
};
use nanosiem_search::internal_observability::{InternalScopePayload, INTERNAL_CONTROL_TOKEN_HEADER};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use super::types::{
    BatchPanelQueryError, BatchPanelQueryRequest, BatchPanelQueryResponse, BatchPanelQueryResult,
    PanelQueryRequest, PanelQueryResponse, MAX_PANELS,
};
use crate::handlers::observability_search_proxy::resolve_search_base_url;
use crate::handlers::parsers_forge::{nanostore_client_builder, resolve_internal_control_token};
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// Hard row cap for panel queries (both arms). A result that hits this cap when
/// more rows matched is flagged `truncated` in the response (DSH40).
const PANEL_ROW_LIMIT: usize = 10_000;

/// Conservative batch concurrency cap preserved for ClickHouse deployments.
const CLICKHOUSE_BATCH_PANEL_CONCURRENCY: usize = 4;

/// Timeout for Multi-VM internal dashboard panel RPC calls to `nanosiem-search`.
const DASHBOARD_PROXY_TIMEOUT_SECS: u64 = 120;

/// Execute a panel query
///
/// Supports both piped query syntax and raw SQL mode.
/// Variables in the query (e.g., $field) are substituted with provided values.
#[utoipa::path(
    post,
    path = "/api/dashboards/panel/query",
    tag = "dashboards",
    request_body = PanelQueryRequest,
    responses(
        (status = 200, description = "Query executed successfully", body = PanelQueryResponse),
        (status = 400, description = "Invalid query"),
        (status = 403, description = "Forbidden - missing dashboards:view permission"),
    ),
    security(("api_key" = []))
)]
pub async fn panel_query(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<PanelQueryRequest>,
) -> Result<Json<PanelQueryResponse>, ApiError> {
    ensure_permission(&auth, permissions::DASHBOARDS_VIEW)?;
    let resp = execute_single_panel_query(&state, &auth, request).await?;
    Ok(Json(resp))
}

/// Execute a batch of dashboard panel queries in one request.
///
/// Enforces identical per-panel RBAC (`dashboards:view`, `search:execute` / `search:sql`,
/// `detections:view`, `enrichments:view`), tenant boundaries, and variable escaping as
/// `POST /api/dashboards/panel/query`. On `nano/spool` Multi-VM deployments, non-cached
/// panels forward in one RPC batch to `nanosiem-search` (sharing warm segment readers and
/// `InFlight` coalescing). Per-panel failures are isolated in each entry's `error` field
/// so one failing panel never aborts the rest of the dashboard.
#[utoipa::path(
    post,
    path = "/api/dashboards/panels/batch-query",
    tag = "dashboards",
    request_body = BatchPanelQueryRequest,
    responses(
        (status = 200, description = "Batch panel queries completed (per-panel errors are reported inline)", body = BatchPanelQueryResponse),
        (status = 400, description = "Invalid batch request (empty or exceeds maximum panel count)"),
        (status = 403, description = "Forbidden - missing dashboards:view permission"),
    ),
    security(("api_key" = []))
)]
pub async fn batch_panel_query(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<BatchPanelQueryRequest>,
) -> Result<Json<BatchPanelQueryResponse>, ApiError> {
    ensure_permission(&auth, permissions::DASHBOARDS_VIEW)?;
    if request.panels.is_empty() || request.panels.len() > MAX_PANELS {
        return Err(ApiError::BadRequest(format!(
            "Batch panel query requires between 1 and {MAX_PANELS} panels (got {})",
            request.panels.len()
        )));
    }

    let started = Instant::now();

    // Multi-VM `nano/spool` fast path: validate RBAC/queries and serve local Valkey
    // cache hits up front, then send all live misses in ONE batch RPC to `nanosiem-search`.
    if let Some(ref nano) = state.nano_ocsf {
        if let Some((base_url, internal_token)) = resolve_dashboard_search_proxy(nano) {
            return execute_batch_via_multi_vm_proxy(
                &state,
                &auth,
                nano,
                &base_url,
                &internal_token,
                request,
                started,
            )
            .await
            .map(Json);
        }
    }

    let concurrency = if state.nano_ocsf.is_some() {
        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        batch_panel_concurrency_for_sizing(&sizing)
    } else {
        CLICKHOUSE_BATCH_PANEL_CONCURRENCY
    };

    let mut indexed: Vec<(usize, BatchPanelQueryResult)> =
        stream::iter(request.panels.into_iter().enumerate())
            .map(|(idx, item)| {
                let state = state.clone();
                let auth = auth.clone();
                async move {
                    let panel_id = item.panel_id;
                    let single_req = PanelQueryRequest {
                        query: item.query,
                        query_mode: item.query_mode,
                        time_range: item.time_range,
                        variables: item.variables,
                        bypass_cache: item.bypass_cache,
                        dataset: item.dataset,
                    };
                    let result = match execute_single_panel_query(&state, &auth, single_req).await {
                        Ok(response) => BatchPanelQueryResult {
                            panel_id,
                            response: Some(response),
                            error: None,
                        },
                        Err(err) => BatchPanelQueryResult {
                            panel_id,
                            response: None,
                            error: Some(api_error_to_batch_error(&err)),
                        },
                    };
                    (idx, result)
                }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;

    indexed.sort_by_key(|(idx, _)| *idx);
    let results = indexed.into_iter().map(|(_, r)| r).collect();
    Ok(Json(BatchPanelQueryResponse {
        results,
        execution_time_ms: started.elapsed().as_millis() as u64,
    }))
}

fn build_panel_query_response(
    response: SearchResponse,
    cached: bool,
    cache_age_secs: Option<u64>,
    extra_truncated: bool,
) -> PanelQueryResponse {
    // DSH40: a result is truncated only when it hits the hard row cap AND more
    // rows matched (or when the nanostore DuckDB SQL sandbox hit its scan/row cap).
    // Aggregations that return fewer rows than the underlying record count are NOT truncated.
    let shown = response.results.len();
    let truncated =
        extra_truncated || (shown == PANEL_ROW_LIMIT && response.total_count > shown as u64);

    PanelQueryResponse {
        results: response.results,
        // DSH53: forward column_order so numeric group-by columns render as
        // labels, not values, on the client.
        column_order: response.column_order,
        total_count: response.total_count,
        execution_time_ms: response.execution_time_ms,
        truncated,
        cached,
        cache_age_secs,
    }
}

fn api_error_to_batch_error(err: &ApiError) -> BatchPanelQueryError {
    let details = match err {
        ApiError::UnscopedPrevalence(fields) => Some(serde_json::json!({
            "wildcard_fields": fields,
        })),
        ApiError::UnprocessableWithDetails { details, .. }
        | ApiError::BadRequestWithDetails { details, .. }
        | ApiError::ConflictWithDetails { details, .. } => Some(details.clone()),
        _ => None,
    };
    let message = match err {
        ApiError::UnscopedPrevalence(fields) if fields.is_empty() => {
            "This panel uses `| prevalence` and won't run without a filter. Apply at least one variable (e.g. a hostname or username) and click Run.".to_string()
        }
        ApiError::UnscopedPrevalence(fields) => format!(
            "This panel uses `| prevalence` and won't run with all wildcards ({}). Set at least one to a specific value and click Run.",
            fields.iter().map(|f| format!("{}=*", f)).collect::<Vec<_>>().join(", ")
        ),
        _ => err.to_string(),
    };
    BatchPanelQueryError {
        status: err.status_code().as_u16(),
        code: err.code().to_string(),
        message,
        details,
    }
}

async fn execute_single_panel_query(
    state: &AppState,
    auth: &AuthContext,
    request: PanelQueryRequest,
) -> Result<PanelQueryResponse, ApiError> {
    let is_sql = request.query_mode.as_str() == "sql";

    // DSH19 + Carbon-90 P0 + NAN-6252 P0-1: substitution escapes per target
    // language and SQL dialect (DuckDB for nano/spool vs ClickHouse) and caps
    // expanded length to prevent quadratic variable-expansion OOM DoS.
    let sql_dialect = if state.nano_ocsf.is_some() {
        nanosiem_core::reports::service::SqlDialect::DuckDb
    } else {
        nanosiem_core::reports::service::SqlDialect::ClickHouse
    };
    let query = substitute_variables(&request.query, &request.variables, is_sql, sql_dialect)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    // NAN-1799: compose the effective deny-set once for the PIPED arm — the
    // service injects it into the nPL query AST (per-source RBAC + the audit-log
    // gate). Union the `audit` source into the caller's per-source deny set
    // unless they hold `audit:view`; an unrestricted caller with `audit:view`
    // yields a byte-identical query (empty deny set => unrestricted scope).
    // NAN-2001: this audit-folded scope is the PIPED arm's audit mechanism ONLY.
    // The raw-SQL arm must NOT use it (it would fail closed for every non-audit
    // caller); the SQL arm builds a source-only scope + an explicit
    // RawSqlAuditAccess below, and the ClickHouse row policy hides audit rows.
    // NAN-2219: use the canonical composer rather than re-inlining it — a
    // hand-built `ScopeSet::from_denied(..)` loses the row-filter/artifact
    // split, which silently re-restricts a `| prevalence` panel for every
    // caller without `audit:view`.
    let scope = auth.effective_viewer_scope();
    // Resolve the authoritative effective tenant ID before branching on `is_sql`
    // so Hosted MSSP Enclave pinning (`current_gdpr_tenant()`) ALWAYS wins over
    // role claims across ClickHouse SQL and piped paths.
    let effective_tenant = auth.effective_tenant_id();

    // Execute based on query mode. Each arm yields
    // `(response, cached, cache_age_secs, extra_truncated)` so the caller can
    // report cache transparency (DSH8, CONTRACT 1) and nanostore SQL scan
    // truncation accurately.
    let (response, cached, cache_age_secs, extra_truncated): (
        SearchResponse,
        bool,
        Option<u64>,
        bool,
    ) = if is_sql {
        // DSH1: raw SQL is a privileged surface. `panel_query` previously
        // gated only on `dashboards:view`, letting a dashboards-viewer (incl.
        // demo users, who are granted `dashboards:view` + `search:execute` but
        // deliberately NOT `search:sql`) run arbitrary SELECTs over the full
        // logs table, 10k rows/call, with no admission control. Require the
        // dedicated permission here, mirroring `nanosiem-search`'s /api/search/sql
        // handler ("Raw SQL queries require the search:sql permission").
        ensure_permission(auth, permissions::SEARCH_SQL)?;

        // Raw SQL is neither cached nor routed through admission control here.
        if let Some(ref nano) = state.nano_ocsf {
            let (resp, sql_truncated) = execute_sql_panel_nano_ocsf(
                nano,
                auth,
                &query,
                &request.time_range,
                &scope,
            )
            .await?;
            (resp, false, None, sql_truncated)
        } else {
            // DSH60: bind SQL panels to the dashboard time picker via opt-in
            // Grafana-style macros — `$__timeFilter(col)`, `$__timeFrom`,
            // `$__timeTo` — expanded against the dashboard window. This must run
            // BEFORE the SQL reaches the service, whose `validate_sql` parses it and
            // cannot tolerate an un-expanded macro. SQL with no macro is unchanged
            // (and still scans all time, as before); authors opt in with e.g.
            // `... WHERE $__timeFilter(timestamp) ...`. The injected literals come
            // from the dashboard window, not user input — no injection surface.
            let query = nanosiem_core::sql_hygiene::expand_sql_time_macros(
                &query,
                &request.time_range.start,
                &request.time_range.end,
            );

            // Execute raw SQL query.
            //
            // NAN-2001: the SQL arm must NOT fold `audit` into the scope — the shared
            // audit-folded `scope` above would trip search_sql's per-source
            // fail-closed guard (`scope.is_restricted()`) and REFUSE every caller
            // without `audit:view`, instead of hiding audit rows. So pass a
            // SOURCE-ONLY scope (per-source denials still fail closed via NAN-1799)
            // plus an explicit RawSqlAuditAccess: audit rows are hidden by the
            // ClickHouse `nanosiem_rawsql_noaudit` identity's RESTRICTIVE row policy.
            // The audit-folded `scope` remains the PIPED arm's mechanism (unchanged).
            let sql_scope =
                nanosiem_core::auth::ScopeSet::from_denied(auth.denied_sources.deny_set().clone());
            let audit_access = if auth.has_permission(permissions::AUDIT_VIEW) {
                nanosiem_core::search::RawSqlAuditAccess::Visible
            } else {
                nanosiem_core::search::RawSqlAuditAccess::Hidden
            };
            let allow_enrichment_views = auth.has_permission(permissions::ENRICHMENTS_VIEW);
            let sql_request = nanosiem_core::RawSqlRequest {
                sql: query,
                time_range: request.time_range,
                limit: Some(PANEL_ROW_LIMIT),
                offset: None,
            };
            let mut resp = nanosiem_core::reports::service::with_enrichment_views_access(
                allow_enrichment_views,
                state
                    .user_search_service
                    .search_sql(sql_request, &sql_scope, audit_access),
            )
            .await?;
            redact_clickhouse_panel_response(&mut resp, &effective_tenant).await;
            (resp, false, None, false)
        }
    } else {
        let is_nanostore = state.nano_ocsf.is_some();
        let prepared = prepare_piped_panel_request(
            auth,
            &query,
            request.dataset.as_deref(),
            request.time_range,
            &scope,
            is_nanostore,
        )?;
        let bypass = request.bypass_cache.unwrap_or(false);
        let caller_tenant = auth.explicit_tenant_id();
        let allow_enrichment_views = auth.has_permission(permissions::ENRICHMENTS_VIEW);
        let (resp, cached, age) = if let Some(ref nano) = state.nano_ocsf {
            let scoped_nano = nano
                .for_tenant(caller_tenant.clone())
                .with_identity_enrichment(allow_enrichment_views);
            let panel_cache = if prepared.cache_eligible {
                state.search_result_cache.as_ref()
            } else {
                None
            };
            execute_piped_panel_nano_ocsf_with_ast(
                &scoped_nano,
                &prepared.search_request,
                Some(&prepared.parsed),
                &scope,
                caller_tenant.as_deref(),
                allow_enrichment_views,
                panel_cache,
                state.user_search_service.admission_controller(),
                auth.claims.sub,
                prepared.priority,
                bypass,
            )
            .await?
        } else {
            // NAN-702: reuse the same compressed cache the search HTTP handler
            // populates. DSH8/CONTRACT 1: we inline the get/set that
            // `SearchResultCache::execute_or_cache` does (rather than call it) so we
            // can report hit-vs-miss and the entry age to the client, and honor a
            // user-initiated `bypass_cache` (the panel Refresh affordance). Falls
            // through to a plain `search_with_admission` when REDIS_URL is unset.
            let user_id = auth.claims.sub;
            let search_service = state.user_search_service.clone();
            let priority = prepared.priority;
            // NAN-1799: move a clone of the effective scope into the admission
            // closure so the original `scope` stays available for the scoped
            // cache-key computation below.
            let run_scope = scope.clone();
            let run = move |req: SearchRequest| async move {
                nanosiem_core::reports::service::with_enrichment_views_access(
                    allow_enrichment_views,
                    search_service.search_with_admission(req, user_id, priority, &run_scope),
                )
                .await
            };

            let panel_cache = if prepared.uses_identity_pipe {
                None
            } else {
                state.search_result_cache.as_ref()
            };
            let cache_key = dashboard_panel_cache_key(
                &prepared.search_request,
                &scope,
                Some(effective_tenant.as_str()),
                allow_enrichment_views,
            );
            execute_clickhouse_piped_panel_with_cache(
                panel_cache.is_some(),
                bypass,
                &effective_tenant,
                || async {
                    let cache = panel_cache?;
                    let hit = cache.get_cached::<SearchResponse>(&cache_key).await?;
                    let age = cache.age_secs(&cache_key).await;
                    Some((hit, age))
                },
                || async {
                    run(prepared.search_request.clone())
                        .await
                        .map_err(ApiError::from)
                },
                |resp| {
                    if let Some(cache) = panel_cache {
                        spawn_cache_set(cache, cache_key.clone(), resp);
                    }
                },
            )
            .await?
        };
        (resp, cached, age, false)
    };

    Ok(build_panel_query_response(
        response,
        cached,
        cache_age_secs,
        extra_truncated,
    ))
}

/// Apply active GDPR Art. 17 tombstones for `effective_tenant` to a ClickHouse
/// dashboard panel response (piped or SQL).
async fn redact_clickhouse_panel_response(resp: &mut SearchResponse, effective_tenant: &str) {
    nanosiem_core::search::external_executor::redact_search_response_for_tenant(
        resp,
        Some(effective_tenant),
    )
    .await;
}

/// Execute a ClickHouse piped panel query with optional result-cache lookup,
/// applying active GDPR Art. 17 tombstones for `effective_tenant` on ALL
/// outcomes (cache hit, cache miss before populating Valkey, `bypass_cache`,
/// and uncached execution when `panel_cache == None`).
async fn execute_clickhouse_piped_panel_with_cache<GetHit, GetHitFut, Run, RunFut, Put>(
    has_cache: bool,
    bypass: bool,
    effective_tenant: &str,
    get_cached_with_age: GetHit,
    run_live: Run,
    put_cache: Put,
) -> Result<(SearchResponse, bool, Option<u64>), ApiError>
where
    GetHit: FnOnce() -> GetHitFut,
    GetHitFut: std::future::Future<Output = Option<(SearchResponse, Option<u64>)>>,
    Run: FnOnce() -> RunFut,
    RunFut: std::future::Future<Output = Result<SearchResponse, ApiError>>,
    Put: FnOnce(&SearchResponse),
{
    if has_cache && !bypass {
        if let Some((mut hit, age)) = get_cached_with_age().await {
            redact_clickhouse_panel_response(&mut hit, effective_tenant).await;
            return Ok((hit, true, age));
        }
    }

    let mut resp = run_live().await?;
    // Redact BEFORE populating the cache so unredacted PII is never written to Valkey.
    redact_clickhouse_panel_response(&mut resp, effective_tenant).await;
    if has_cache {
        put_cache(&resp);
    }
    Ok((resp, false, None))
}

/// Validated, normalized piped panel query ready for single, batch, or local-fallback execution.
struct PreparedPipedPanel {
    search_request: SearchRequest,
    parsed: nanosiem_core::Query,
    priority: nanosiem_core::search::QueryPriority,
    uses_identity_pipe: bool,
    cache_eligible: bool,
}

/// Shared piped-panel validation, RBAC, dataset gating, NAN-3222 denied-source probe
/// audit emission (when `observe_audit` is true on `nano/spool`), cost classification,
/// and cacheability evaluation — shared by single, Multi-VM batch, and local fallback
/// paths so they can never drift (Wave 3 P1 #2/#3, P2 #11).
fn prepare_piped_panel_request(
    auth: &AuthContext,
    substituted_query: &str,
    explicit_dataset: Option<&str>,
    time_range: nanosiem_core::TimeRangeInput,
    scope: &nanosiem_core::auth::ScopeSet,
    observe_audit: bool,
) -> Result<PreparedPipedPanel, ApiError> {
    // DSH1: require `search:execute` in addition to `dashboards:view`.
    ensure_permission(auth, permissions::SEARCH_EXECUTE)?;

    // NAN-5612: resolve leading `dataset=<name>` and enforce dataset access BEFORE any cache lookup.
    let (query, dataset) = nanosiem_core::search::query_processing::resolve_dataset_selector(
        substituted_query,
        explicit_dataset,
    )?;
    nanosiem_core::search::service::check_dataset_access(scope, dataset.as_deref(), &query)?;

    // NAN-701: skip unused histogram/field_stats subqueries and enable server-side cache.
    let search_request = SearchRequest {
        query,
        time_range,
        limit: Some(PANEL_ROW_LIMIT),
        offset: None,
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: true,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: None,
        dataset,
        deep_scan: None,
    };

    // NAN-708 / NAN-712: parse once, reject surface-bound commands and unscoped prevalence.
    let parsed = parse_query(&search_request.query)
        .map_err(|e| ApiError::ParseError(format!("{e}")))?;
    // The embedded `nano/spool` path runs the panel without the search service, which would check
    // an AI caller's query itself.
    nanosiem_core::search::ai_command_policy::enforce(
        &search_request.query,
        &parsed,
        &[],
        "dashboard_panel",
    )?;
    if let Err(blocked) = validate_panel_query_commands(&parsed) {
        return Err(ApiError::ValidationError(format!(
            "The `| {}` command isn't supported in dashboard panels — {}.",
            blocked.keyword(),
            blocked.redirect_hint()
        )));
    }
    if let Err(wildcard_fields) = validate_panel_query_unscoped_prevalence(&parsed) {
        return Err(ApiError::UnscopedPrevalence(wildcard_fields));
    }

    // NAN-3222 (P1 #3): record denied-source probe audit events on `nanosiem-api` (where
    // `DeniedSourceAuditScope` is bound) BEFORE cache lookup or Multi-VM RPC forwarding.
    if observe_audit {
        nanosiem_core::search::denied_source_audit::observe_gated_query(
            &search_request.query,
            &parsed,
            scope.deny_set(),
        );
    }

    let priority = classify_query_cost(&parsed, &search_request.time_range);
    let uses_identity_pipe = query_uses_resolve_identity(&parsed);
    let has_time_mods = nanosiem_core::query::has_outer_time_modifiers(&search_request.query);
    let cache_eligible = !uses_identity_pipe
        && dashboard_panel_cache_eligible(&parsed, has_time_mods, scope.deny_set());

    Ok(PreparedPipedPanel {
        search_request,
        parsed,
        priority,
        uses_identity_pipe,
        cache_eligible,
    })
}

/// Convert an `AgentLaneSqlResponse` into `(SearchResponse, sql_truncated)` capped at `limit`.
fn agentlane_sql_to_search_response(
    sql_resp: nanosiem_search::nano_ocsf::agentlane::AgentLaneSqlResponse,
    limit: usize,
) -> (SearchResponse, bool) {
    let total_count = sql_resp.rows.len() as u64;
    let sql_truncated = sql_resp.truncated;
    let results: Vec<serde_json::Value> = sql_resp
        .rows
        .into_iter()
        .take(limit)
        .map(|row| serde_json::Value::Object(row.into_iter().collect()))
        .collect();
    let resp = SearchResponse {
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
    (resp, sql_truncated)
}

/// Build the dashboard panel Valkey cache key, including the caller's `enrichments:view`
/// grant bit (`allow_identity_enrichment`) for defense in depth (Fable R2-7) so privileged
/// and unprivileged viewers can never collide on a cached panel entry.
fn dashboard_panel_cache_key(
    request: &SearchRequest,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
    allow_identity_enrichment: bool,
) -> String {
    let base = SearchResultCache::cache_key_for_tenant(request, scope, tenant_id);
    format!("{base}:ev{}", u8::from(allow_identity_enrichment))
}

fn eval_uses_resolve_identity(expr: &nanosiem_core::query::EvalExpression) -> bool {
    use nanosiem_core::query::EvalExpression;
    match expr {
        EvalExpression::FunctionCall { name, args } => {
            name.eq_ignore_ascii_case("resolve_identity")
                || args.iter().any(eval_uses_resolve_identity)
        }
        EvalExpression::BinaryOp { left, right, .. } => {
            eval_uses_resolve_identity(left) || eval_uses_resolve_identity(right)
        }
        EvalExpression::Field(_) | EvalExpression::Literal(_) => false,
    }
}

fn search_expr_uses_resolve_identity(expr: &nanosiem_core::query::SearchExpr) -> bool {
    use nanosiem_core::query::SearchExpr;
    match expr {
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            search_expr_uses_resolve_identity(l) || search_expr_uses_resolve_identity(r)
        }
        SearchExpr::Not(i) | SearchExpr::Group(i) => search_expr_uses_resolve_identity(i),
        SearchExpr::InSubsearch { subsearch, .. } => query_uses_resolve_identity(subsearch),
        SearchExpr::FunctionFilter { function, .. }
        | SearchExpr::FieldFunctionFilter { function, .. }
        | SearchExpr::BooleanFunction(function)
        | SearchExpr::EvalPredicate(function) => eval_uses_resolve_identity(function),
        _ => false,
    }
}

/// True if a parsed nPL pipeline includes `| resolve_identity` / `| resolve-identity`,
/// `| asset`, or `resolve_identity(...)` anywhere in the AST — including `| join`, `| append`,
/// `field IN [search ...]`, `| where` subsearches, `| eval`, aggregations, `| transaction`,
/// `| sequence`, `| funnel`, and `| risk` (Fable R2-7, matching `handlers/search.rs:627-680`) —
/// so its results are never shared across callers with differing `enrichments:view` grants.
fn query_uses_resolve_identity(query: &nanosiem_core::query::Query) -> bool {
    use nanosiem_core::query::{Command, Query, RiskScoreExpr};
    match query {
        Query::Search(expr) => search_expr_uses_resolve_identity(expr),
        Query::Piped { source, command } => {
            let cmd_uses = match command {
                Command::ResolveIdentity { .. } | Command::Asset { .. } => true,
                Command::Where { condition } => search_expr_uses_resolve_identity(condition),
                Command::Eval { assignments } => assignments
                    .iter()
                    .any(|a| eval_uses_resolve_identity(&a.expression)),
                Command::Stats { aggregations, .. }
                | Command::EventStats { aggregations, .. }
                | Command::StreamStats { aggregations, .. }
                | Command::Chart { aggregations, .. }
                | Command::Timechart { aggregations, .. } => aggregations.iter().any(|a| {
                    a.field_expr
                        .as_ref()
                        .is_some_and(eval_uses_resolve_identity)
                        || a.condition
                            .as_ref()
                            .is_some_and(eval_uses_resolve_identity)
                }),
                Command::Join { subsearch, .. } | Command::Append { subsearch, .. } => {
                    query_uses_resolve_identity(subsearch)
                }
                Command::Transaction {
                    startswith,
                    endswith,
                    ..
                } => {
                    startswith
                        .as_ref()
                        .is_some_and(search_expr_uses_resolve_identity)
                        || endswith
                            .as_ref()
                            .is_some_and(search_expr_uses_resolve_identity)
                }
                Command::Sequence { conditions, .. } => {
                    conditions.iter().any(search_expr_uses_resolve_identity)
                }
                Command::Funnel { steps, .. } => steps
                    .iter()
                    .any(|(_, cond)| search_expr_uses_resolve_identity(cond)),
                Command::Risk { score, factor, .. } => {
                    matches!(score, RiskScoreExpr::Dynamic(e) if eval_uses_resolve_identity(e))
                        || factor.as_ref().is_some_and(eval_uses_resolve_identity)
                }
                _ => false,
            };
            cmd_uses || query_uses_resolve_identity(source)
        }
    }
}

/// Shared bounded DuckDB SQL sandbox executor for nanostore dashboard SQL panels.
/// Sizes `max_memory_mb`, `timeout_secs`, `duckdb_threads`, `max_scan_rows`, per-principal
/// concurrency, and global concurrency dynamically from the container's cgroup/host sizing
/// (`nano_spool::sizing`, Carbon #480 #1 + Wave 3 dynamic SQL quotas).
fn panel_sql_executor() -> &'static nanosiem_search::nano_ocsf::agentlane::AgentLaneExecutor {
    static EXECUTOR: OnceLock<nanosiem_search::nano_ocsf::agentlane::AgentLaneExecutor> =
        OnceLock::new();
    EXECUTOR.get_or_init(|| {
        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        let quota = panel_sql_quota_for_sizing(&sizing);
        let global_conc =
            nanosiem_search::nano_ocsf::agentlane::AgentLaneQuota::sized_global_sql_concurrency(
                32, &sizing,
            );
        nanosiem_search::nano_ocsf::agentlane::AgentLaneExecutor::with_global_concurrency(
            quota,
            global_conc,
        )
    })
}

fn shared_dashboard_proxy_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        nanostore_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(DASHBOARD_PROXY_TIMEOUT_SECS))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// Returns `(search_base_url, internal_token)` when `nanosiem-api` should route
/// Multi-VM `nano/spool` dashboard panel queries to `nanosiem-search` (using the
/// search pool's DuckDB / NVMe segment cache and shared `InFlight` coalescer)
/// instead of running in-process on the lightweight `nanosiem-api` pod.
fn resolve_dashboard_search_proxy(
    nano: &nanosiem_search::NanoOcsfBackend,
) -> Option<(String, String)> {
    if !nano.is_multi_vm() {
        return None;
    }
    if std::env::var("NANO_DASHBOARD_SEARCH_PROXY_ENABLED")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
    {
        return None;
    }
    let base = resolve_search_base_url()?;
    let token = resolve_internal_control_token()?;
    Some((base, token))
}

#[derive(Debug)]
enum DashboardProxyError {
    /// Endpoint not yet deployed (`401`/`403`/`404`/`405` unstructured responses during an N-1
    /// rolling upgrade or internal token mismatch) or search endpoint unreachable at connect
    /// time — safe to fall back locally while logging a warning.
    Fallback(String),
    /// Authoritative error returned by `nanosiem-search` (structured 400/403/408/429/500/503,
    /// 413 payload too large, timeout, or unstructured 5xx).
    Remote(ApiError),
}

fn classify_dashboard_proxy_error_response(
    endpoint: &str,
    status: reqwest::StatusCode,
    body: &str,
) -> DashboardProxyError {
    if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
        return DashboardProxyError::Remote(ApiError::BadRequest(format!(
            "Dashboard query payload for {endpoint} exceeds the internal 4 MiB RPC limit"
        )));
    }
    // Authoritative errors from the new `/internal/dashboards/*` handler always serialize as
    // `InternalDashboardPanelError` (`{ status, code, message }`), whereas N-1 `nanosiem-search`
    // auth/allowlist/fallback layers and internal-token mismatches return plain text or
    // `AuthErrorResponse` (`{ error, message }`).
    if let Ok(structured) = serde_json::from_str::<InternalDashboardPanelError>(body) {
        if status != reqwest::StatusCode::UNAUTHORIZED {
            return DashboardProxyError::Remote(map_internal_dashboard_error(structured));
        }
    }
    let snippet: String = body.chars().take(256).collect();
    if matches!(
        status,
        reqwest::StatusCode::UNAUTHORIZED
            | reqwest::StatusCode::FORBIDDEN
            | reqwest::StatusCode::NOT_FOUND
            | reqwest::StatusCode::METHOD_NOT_ALLOWED
    ) {
        let reason = if snippet.is_empty() {
            format!(
                "nanosiem-search returned unstructured HTTP {} for {endpoint} \
                 (N-1 rolling upgrade or internal control token mismatch)",
                status.as_u16()
            )
        } else {
            format!(
                "nanosiem-search returned unstructured HTTP {} for {endpoint} \
                 (N-1 rolling upgrade or internal control token mismatch): {snippet}",
                status.as_u16()
            )
        };
        return DashboardProxyError::Fallback(reason);
    }
    DashboardProxyError::Remote(map_internal_dashboard_error(
        InternalDashboardPanelError {
            status: status.as_u16(),
            code: "remote_error".to_string(),
            message: if snippet.is_empty() {
                format!("nanosiem-search returned HTTP {}", status.as_u16())
            } else {
                snippet
            },
        },
    ))
}

fn map_internal_dashboard_error(err: InternalDashboardPanelError) -> ApiError {
    match err.code.as_str() {
        "parse_error" => ApiError::ParseError(err.message),
        "bad_request" => ApiError::BadRequest(err.message),
        "sql_validation_error" => ApiError::SqlValidationError(err.message),
        "forbidden" => ApiError::Forbidden(err.message),
        "not_found" => ApiError::NotFound(err.message),
        "too_many_requests" => ApiError::TooManyRequests(err.message),
        "backpressure" => ApiError::backpressure(err.message),
        "service_unavailable" => ApiError::ServiceUnavailable(err.message),
        "timeout" => ApiError::Timeout(err.message),
        _ => match err.status {
            400 | 413 => ApiError::BadRequest(err.message),
            403 => ApiError::Forbidden(err.message),
            404 => ApiError::NotFound(err.message),
            408 | 504 => ApiError::Timeout(err.message),
            429 => ApiError::TooManyRequests(err.message),
            503 => ApiError::ServiceUnavailable(err.message),
            _ => ApiError::InternalError(err.message),
        },
    }
}

async fn proxy_dashboard_panel_query(
    base_url: &str,
    internal_token: &str,
    req: &InternalDashboardPanelQueryRequest,
) -> Result<InternalDashboardPanelQueryResponse, DashboardProxyError> {
    let url = format!(
        "{}/internal/dashboards/panel/query",
        base_url.trim_end_matches('/')
    );
    let resp = match shared_dashboard_proxy_client()
        .post(&url)
        .header(INTERNAL_CONTROL_TOKEN_HEADER, internal_token)
        .json(req)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(err) if err.is_connect() => {
            return Err(DashboardProxyError::Fallback(format!(
                "connect to nanosiem-search failed: {err}"
            )));
        }
        Err(err) if err.is_timeout() => {
            return Err(DashboardProxyError::Remote(ApiError::Timeout(format!(
                "Dashboard panel RPC to nanosiem-search timed out: {err}"
            ))));
        }
        Err(err) => {
            return Err(DashboardProxyError::Remote(ApiError::ServiceUnavailable(
                format!("Dashboard panel RPC to nanosiem-search failed: {err}"),
            )));
        }
    };

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(classify_dashboard_proxy_error_response(
            "/internal/dashboards/panel/query",
            status,
            &body,
        ));
    }

    resp.json::<InternalDashboardPanelQueryResponse>()
        .await
        .map_err(|e| {
            DashboardProxyError::Remote(ApiError::InternalError(format!(
                "Failed to decode nanosiem-search dashboard panel response: {e}"
            )))
        })
}

async fn proxy_dashboard_batch_panel_query(
    base_url: &str,
    internal_token: &str,
    req: &InternalBatchDashboardPanelRequest,
) -> Result<InternalBatchDashboardPanelResponse, DashboardProxyError> {
    let url = format!(
        "{}/internal/dashboards/panels/batch-query",
        base_url.trim_end_matches('/')
    );
    let resp = match shared_dashboard_proxy_client()
        .post(&url)
        .header(INTERNAL_CONTROL_TOKEN_HEADER, internal_token)
        .json(req)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(err) if err.is_connect() => {
            return Err(DashboardProxyError::Fallback(format!(
                "connect to nanosiem-search batch endpoint failed: {err}"
            )));
        }
        Err(err) if err.is_timeout() => {
            return Err(DashboardProxyError::Remote(ApiError::Timeout(format!(
                "Dashboard batch RPC to nanosiem-search timed out: {err}"
            ))));
        }
        Err(err) => {
            return Err(DashboardProxyError::Remote(ApiError::ServiceUnavailable(
                format!("Dashboard batch RPC to nanosiem-search failed: {err}"),
            )));
        }
    };

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(classify_dashboard_proxy_error_response(
            "/internal/dashboards/panels/batch-query",
            status,
            &body,
        ));
    }

    resp.json::<InternalBatchDashboardPanelResponse>()
        .await
        .map_err(|e| {
            DashboardProxyError::Remote(ApiError::InternalError(format!(
                "Failed to decode nanosiem-search batch response: {e}"
            )))
        })
}

#[derive(Debug, Clone)]
enum CoalescedPanelError {
    Parse(String),
    BadRequest(String),
    SqlValidation(String),
    Forbidden(String),
    NotFound(String),
    TooManyRequests(String),
    Backpressure(String),
    ServiceUnavailable(String),
    Timeout(String),
    Internal(String),
}

impl From<ApiError> for CoalescedPanelError {
    fn from(err: ApiError) -> Self {
        match err {
            ApiError::ParseError(m) => Self::Parse(m),
            ApiError::BadRequest(m) => Self::BadRequest(m),
            ApiError::SqlValidationError(m) => Self::SqlValidation(m),
            ApiError::Forbidden(m) => Self::Forbidden(m),
            ApiError::NotFound(m) => Self::NotFound(m),
            ApiError::TooManyRequests(m) => Self::TooManyRequests(m),
            ApiError::Backpressure { message, .. } => Self::Backpressure(message),
            ApiError::ServiceUnavailable(m) => Self::ServiceUnavailable(m),
            ApiError::Timeout(m) => Self::Timeout(m),
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<CoalescedPanelError> for ApiError {
    fn from(err: CoalescedPanelError) -> Self {
        match err {
            CoalescedPanelError::Parse(m) => ApiError::ParseError(m),
            CoalescedPanelError::BadRequest(m) => ApiError::BadRequest(m),
            CoalescedPanelError::SqlValidation(m) => ApiError::SqlValidationError(m),
            CoalescedPanelError::Forbidden(m) => ApiError::Forbidden(m),
            CoalescedPanelError::NotFound(m) => ApiError::NotFound(m),
            CoalescedPanelError::TooManyRequests(m) => ApiError::TooManyRequests(m),
            CoalescedPanelError::Backpressure(m) => ApiError::backpressure(m),
            CoalescedPanelError::ServiceUnavailable(m) => ApiError::ServiceUnavailable(m),
            CoalescedPanelError::Timeout(m) => ApiError::Timeout(m),
            CoalescedPanelError::Internal(m) => ApiError::InternalError(m),
        }
    }
}

/// Share only query-determined failures across coalesced followers; transient /
/// caller-specific errors (`TooManyRequests`, `Backpressure`, `ServiceUnavailable`,
/// `Internal`) return `None` so one waiting follower takes over cleanly.
fn shareable_coalesced_panel_error(err: &CoalescedPanelError) -> Option<CoalescedPanelError> {
    match err {
        CoalescedPanelError::Parse(_)
        | CoalescedPanelError::BadRequest(_)
        | CoalescedPanelError::SqlValidation(_)
        | CoalescedPanelError::Forbidden(_)
        | CoalescedPanelError::Timeout(_) => Some(err.clone()),
        CoalescedPanelError::NotFound(_)
        | CoalescedPanelError::TooManyRequests(_)
        | CoalescedPanelError::Backpressure(_)
        | CoalescedPanelError::ServiceUnavailable(_)
        | CoalescedPanelError::Internal(_) => None,
    }
}

#[derive(Clone)]
struct CoalescedPanelOutput {
    response: Arc<SearchResponse>,
    cached: bool,
    cache_age_secs: Option<u64>,
    /// True when executed via `nanosiem-search` Multi-VM RPC (which already populates Valkey).
    proxied: bool,
}

fn api_dashboard_panel_inflight(
) -> &'static InFlight<CoalescedPanelOutput, CoalescedPanelError> {
    static INFLIGHT: OnceLock<InFlight<CoalescedPanelOutput, CoalescedPanelError>> =
        OnceLock::new();
    INFLIGHT.get_or_init(InFlight::default)
}

/// Map `AgentLaneError` from nanostore DuckDB SQL execution onto `ApiError`.
fn map_agentlane_sql_error(err: nanosiem_search::nano_ocsf::agentlane::AgentLaneError) -> ApiError {
    use nanosiem_search::nano_ocsf::agentlane::AgentLaneError;
    match err {
        AgentLaneError::SqlRejected(msg) | AgentLaneError::BadRequest(msg) => {
            ApiError::SqlValidationError(msg)
        }
        AgentLaneError::PermissionDenied(msg) => ApiError::Forbidden(msg),
        AgentLaneError::RateLimited { .. }
        | AgentLaneError::PoolBusy { .. }
        | AgentLaneError::SqlCheckerBusy => {
            ApiError::TooManyRequests(err.to_string())
        }
        AgentLaneError::QueryTimeout { timeout_secs } => ApiError::Timeout(format!(
            "Query timeout after {}ms",
            timeout_secs.saturating_mul(1000)
        )),
        AgentLaneError::QueryFailed(msg) => ApiError::BadRequest(msg),
        AgentLaneError::BackendUnavailable => ApiError::ServiceUnavailable(err.to_string()),
        AgentLaneError::Internal(msg) => ApiError::InternalError(msg),
    }
}

/// Prepare and validate a `nano/spool` raw SQL panel request, returning
/// `(cleaned_sql, allow_enrichment_views, caller_tenant, principal)`.
async fn prepare_sql_panel_nano_ocsf(
    auth: &AuthContext,
    raw_sql: &str,
    time_range: &nanosiem_core::TimeRangeInput,
) -> Result<(String, bool, Option<String>, String), ApiError> {
    ensure_permission(auth, permissions::SEARCH_SQL)?;

    if auth.denied_sources.is_restricted() {
        nanosiem_core::search::denied_source_audit::observe_raw_sql_refused(raw_sql);
        return Err(ApiError::SqlValidationError(
            "Raw SQL is not permitted for source-scoped principals".to_string(),
        ));
    }

    time_range.validate().map_err(ApiError::from)?;

    let expanded = nanosiem_core::sql_hygiene::expand_sql_time_macros_rfc3339(
        raw_sql,
        &time_range.start,
        &time_range.end,
    );
    let rewritten_sql =
        nanosiem_core::sql_hygiene::rewrite_legacy_ocsf_table_refs(expanded.trim());
    let cleaned_sql = rewritten_sql.trim().to_string();

    // The executor checks the SQL, `detections:view` and `enrichments:view`, after its rate limit.
    let allow_enrichment_views = auth.has_permission(permissions::ENRICHMENTS_VIEW);
    let caller_tenant = auth.explicit_tenant_id();
    let principal = format!("dashboard-sql:{}", auth.source_scope_principal());
    Ok((cleaned_sql, allow_enrichment_views, caller_tenant, principal))
}

/// Execute a read-only DuckDB SQL dashboard panel against `nanosiem-search` (in Multi-VM
/// `nano/spool` mode) or directly against `NanoOcsfBackend` (embedded mode), enforcing
/// identical security guards to `nanosiem-search`'s `POST /api/search/sql`:
/// - `search:sql` permission
/// - Fail-closed refusal for source-scoped principals (`auth.denied_sources.is_restricted()`)
/// - `detections:view` (`!scope.signals_denied()`) guard on `ocsf_detection_finding` & class 2004
/// - `audit:view` enforcement via the audit-folded `scope`
/// - Strict tenant isolation (`nano.for_tenant`) and GDPR tombstone redaction
/// - RFC3339 millisecond macro expansion + legacy `ocsf_logs` → `ocsf_events` alias rewrite
async fn execute_sql_panel_nano_ocsf(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    auth: &AuthContext,
    raw_sql: &str,
    time_range: &nanosiem_core::TimeRangeInput,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<(SearchResponse, bool), ApiError> {
    use nanosiem_search::nano_ocsf::agentlane::AgentLaneSqlRequest;

    let (cleaned_sql, allow_enrichment_views, caller_tenant, principal) =
        prepare_sql_panel_nano_ocsf(auth, raw_sql, time_range).await?;

    if let Some((base_url, internal_token)) = resolve_dashboard_search_proxy(nano) {
        let query_class = nanosiem_core::search::admission::current_query_class();
        let rpc_req = InternalDashboardPanelQueryRequest {
            is_sql: true,
            search_request: None,
            sql_query: Some(cleaned_sql.clone()),
            time_range: time_range.clone(),
            limit: PANEL_ROW_LIMIT,
            scope: InternalScopePayload::from(scope),
            tenant_id: caller_tenant.clone(),
            user_id: auth.claims.sub,
            principal: principal.clone(),
            priority: nanosiem_core::search::QueryPriority::Interactive,
            query_class: query_class.label().to_string(),
            allow_identity_enrichment: allow_enrichment_views,
            bypass_cache: true,
        };
        match proxy_dashboard_panel_query(&base_url, &internal_token, &rpc_req).await {
            Ok(mut rpc_resp) => {
                nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                    &mut rpc_resp.response,
                    caller_tenant.as_deref(),
                )
                .await;
                return Ok((rpc_resp.response, rpc_resp.sql_truncated));
            }
            Err(DashboardProxyError::Remote(err)) => return Err(err),
            Err(DashboardProxyError::Fallback(reason)) => {
                tracing::warn!(
                    reason = %reason,
                    "Multi-VM SQL dashboard panel proxy unavailable; falling back to local nano_ocsf"
                );
            }
        }
    }

    let scoped_nano = nano
        .for_tenant(caller_tenant.clone())
        .with_identity_enrichment(allow_enrichment_views);
    let sql_req = AgentLaneSqlRequest {
        sql: cleaned_sql,
        time_range: Some(time_range.clone()),
        limit: Some(PANEL_ROW_LIMIT),
    };
    let sql_resp = panel_sql_executor()
        .execute_sql_with_quota_and_enrichment_access(
            &scoped_nano,
            &principal,
            &sql_req,
            scope,
            None,
            allow_enrichment_views,
        )
        .await
        .map_err(map_agentlane_sql_error)?;

    let (mut resp, sql_truncated) = agentlane_sql_to_search_response(sql_resp, PANEL_ROW_LIMIT);
    nanosiem_core::search::external_executor::redact_search_response_for_tenant(
        &mut resp,
        caller_tenant.as_deref(),
    )
    .await;

    Ok((resp, sql_truncated))
}

/// Map `nanosiem_search::SearchError` from `NanoOcsfBackend` onto `ApiError`.
fn map_nano_search_error(err: nanosiem_search::SearchError) -> ApiError {
    match err {
        nanosiem_search::SearchError::ParseError(msg) => ApiError::ParseError(msg),
        nanosiem_search::SearchError::StructuredParseError { formatted, .. } => {
            ApiError::ParseError(formatted)
        }
        nanosiem_search::SearchError::BadRequest(msg) => ApiError::BadRequest(msg),
        nanosiem_search::SearchError::Forbidden(msg) => ApiError::Forbidden(msg),
        nanosiem_search::SearchError::NotFound(msg) => ApiError::NotFound(msg),
        nanosiem_search::SearchError::AdmissionDenied(msg) => ApiError::TooManyRequests(msg),
        // kestrel P0 (2026-12-05): scratch-quota / DuckDB memory backpressure and a busy view
        // budget are retryable 503s, never a 500 that pages Sentry for every dashboard panel.
        //
        // NANO-SERVER-V / NANO-SERVER-K: transient backpressure is `ApiError::Backpressure`
        // (WARN + `ExpectedServerError` + `Retry-After`) so it no longer double-fires Sentry.
        // The low-disk circuit breaker is an operator-actionable outage: it stays a plain
        // `ServiceUnavailable`, which logs at ERROR and pages.
        nanosiem_search::SearchError::ResourceExhausted(msg) if is_low_disk_breaker(&msg) => {
            ApiError::ServiceUnavailable(msg)
        }
        nanosiem_search::SearchError::ResourceExhausted(msg)
        | nanosiem_search::SearchError::ViewMemoryBusy(msg) => ApiError::backpressure(msg),
        nanosiem_search::SearchError::Cancelled => {
            ApiError::Timeout("Panel query cancelled or timed out".to_string())
        }
        other => ApiError::InternalError(other.to_string()),
    }
}

/// `true` for the scratch filesystem free-disk circuit breaker (`ScratchQuotaError::DiskSpaceLow`,
/// "Scratch filesystem free space (…%) is below the …% safety circuit breaker").
fn is_low_disk_breaker(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("free space") && lower.contains("circuit breaker")
}

/// Execute a single live piped dashboard panel query against `NanoOcsfBackend` under
/// isolated Gate 1 (`TierA` / `Fast` / `Primary`) admission control AND Gate 2
/// (`InteractiveTierA` / `InteractiveFastWave` / `Interactive`) lane routing, plus
/// a cooperative `AgentLaneCancelToken` + `CancelTokenDropGuard` so tab close /
/// dashboard refresh / timeout cancels in-flight scans immediately (Carbon #480 #3).
#[allow(clippy::too_many_arguments)]
async fn run_live_piped_panel_nano_ocsf_with_ast(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    search_request: &SearchRequest,
    parsed_ast: Option<&nanosiem_core::Query>,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
    admission: Option<&std::sync::Arc<nanosiem_core::search::AdmissionController>>,
    user_id: uuid::Uuid,
    priority: nanosiem_core::search::QueryPriority,
) -> Result<SearchResponse, ApiError> {
    let owned_ast;
    let ast_ref = match parsed_ast {
        Some(ast) => Some(ast),
        None => {
            owned_ast = parse_query(&search_request.query).ok();
            owned_ast.as_ref()
        }
    };
    let (admission_lane, query_lane) = match ast_ref {
        Some(ast) => resolve_dashboard_panel_lanes(nano, search_request, ast, scope, tenant_id),
        None => (
            nanosiem_core::search::AdmissionLane::Primary,
            nanosiem_search::QueryLane::Interactive,
        ),
    };

    let _adm_permit = if let Some(controller) = admission {
        let adm_id = format!("dashboard-panel-{}", uuid::Uuid::now_v7());
        Some(
            controller
                .acquire_in_lane(&adm_id, user_id, priority, admission_lane)
                .await
                .map_err(|e| ApiError::TooManyRequests(e.to_string()))?,
        )
    } else {
        None
    };
    let cancel =
        std::sync::Arc::new(nanosiem_search::nano_ocsf::agentlane::AgentLaneCancelToken::new());
    let mut drop_cancel =
        nanosiem_search::nano_ocsf::CancelTokenDropGuard::new(Some(std::sync::Arc::clone(&cancel)));
    let mut resp = nanosiem_core::search::request_actor::with_request_actor(
        user_id,
        nano.execute_search_with_cancel_tenant_lanes_and_progress(
            search_request,
            scope,
            Some(cancel),
            tenant_id,
            query_lane,
            nanosiem_search::nano_ocsf::duckdb_pushdown::SearchLane::Interactive,
            None,
        ),
    )
    .await
    .map_err(map_nano_search_error)?;
    drop_cancel.disarm();
    nanosiem_core::search::external_executor::redact_search_response_for_tenant(&mut resp, tenant_id)
        .await;
    Ok(resp)
}

#[cfg_attr(not(test), allow(dead_code))]
async fn run_live_piped_panel_nano_ocsf(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    search_request: &SearchRequest,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
    admission: Option<&std::sync::Arc<nanosiem_core::search::AdmissionController>>,
    user_id: uuid::Uuid,
    priority: nanosiem_core::search::QueryPriority,
) -> Result<SearchResponse, ApiError> {
    run_live_piped_panel_nano_ocsf_with_ast(
        nano,
        search_request,
        None,
        scope,
        tenant_id,
        admission,
        user_id,
        priority,
    )
    .await
}

/// Execute a piped dashboard panel query on `nano/spool` (routing to `nanosiem-search`
/// in Multi-VM mode or executing locally in embedded mode), honoring `ScopeSet`, tenant
/// boundary, `InFlight` coalescing, `TierA`/`FastWave` lanes, per-user admission,
/// request cancellation, GDPR redaction, and `3600s` settled / `300s` live caching.
#[allow(clippy::too_many_arguments)]
async fn execute_piped_panel_nano_ocsf_with_ast(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    search_request: &SearchRequest,
    parsed_ast: Option<&nanosiem_core::Query>,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
    allow_identity_enrichment: bool,
    cache: Option<&SearchResultCache>,
    admission: Option<&std::sync::Arc<nanosiem_core::search::AdmissionController>>,
    user_id: uuid::Uuid,
    priority: nanosiem_core::search::QueryPriority,
    bypass: bool,
) -> Result<(SearchResponse, bool, Option<u64>), ApiError> {
    let owned_ast;
    let ast_ref = match parsed_ast {
        Some(ast) => Some(ast),
        None => {
            owned_ast = parse_query(&search_request.query).ok();
            owned_ast.as_ref()
        }
    };
    let has_time_mods = nanosiem_core::query::has_outer_time_modifiers(&search_request.query);
    let cache_eligible = search_request.use_cache
        && ast_ref.is_some_and(|ast| {
            !query_uses_resolve_identity(ast)
                && dashboard_panel_cache_eligible(ast, has_time_mods, scope.deny_set())
        });

    let cache_key = dashboard_panel_cache_key(
        search_request,
        scope,
        tenant_id,
        allow_identity_enrichment,
    );
    let ttl_secs = nano_panel_cache_ttl_secs(search_request.time_range.end, chrono::Utc::now());

    if cache_eligible && !bypass {
        if let Some(cache) = cache {
            if let Some(mut hit) = cache.get_cached::<SearchResponse>(&cache_key).await {
                // Carbon-14 P0-3: apply active GDPR tombstones on cached dashboard hits.
                nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                    &mut hit,
                    tenant_id,
                )
                .await;
                let age = cache.age_secs_for_ttl(&cache_key, ttl_secs).await;
                return Ok((hit, true, age));
            }
        }
    }

    let query_class = nanosiem_core::search::admission::current_query_class();
    let share_eligible = !bypass
        && ast_ref.is_some_and(|ast| {
            !query_uses_resolve_identity(ast)
                && dashboard_panel_share_eligible(ast, has_time_mods, scope.deny_set())
        });
    let inflight_key = share_eligible.then(|| {
        dashboard_panel_inflight_key(
            search_request,
            scope,
            tenant_id,
            allow_identity_enrichment,
            priority,
            query_class,
        )
    });

    let proxy_target = resolve_dashboard_search_proxy(nano);
    let run_once = || {
        let nano = Arc::clone(nano);
        let search_request = search_request.clone();
        let parsed_owned = ast_ref.cloned();
        let scope = scope.clone();
        let tenant_owned = tenant_id.map(str::to_string);
        let admission = admission.cloned();
        let proxy_target = proxy_target.clone();
        async move {
            if let Some((base_url, internal_token)) = proxy_target {
                let rpc_req = InternalDashboardPanelQueryRequest {
                    is_sql: false,
                    search_request: Some(search_request.clone()),
                    sql_query: None,
                    time_range: search_request.time_range.clone(),
                    limit: search_request.limit.unwrap_or(PANEL_ROW_LIMIT),
                    scope: InternalScopePayload::from(&scope),
                    tenant_id: tenant_owned.clone(),
                    user_id,
                    principal: String::new(),
                    priority,
                    query_class: query_class.label().to_string(),
                    allow_identity_enrichment,
                    bypass_cache: bypass,
                };
                match proxy_dashboard_panel_query(&base_url, &internal_token, &rpc_req).await {
                    Ok(rpc_resp) => {
                        return Ok(CoalescedPanelOutput {
                            response: Arc::new(rpc_resp.response),
                            cached: rpc_resp.cached,
                            cache_age_secs: rpc_resp.cache_age_secs,
                            proxied: true,
                        });
                    }
                    Err(DashboardProxyError::Remote(err)) => {
                        return Err(CoalescedPanelError::from(err));
                    }
                    Err(DashboardProxyError::Fallback(reason)) => {
                        tracing::warn!(
                            reason = %reason,
                            "Multi-VM piped dashboard panel proxy unavailable; falling back to local nano_ocsf"
                        );
                    }
                }
            }

            let resp = run_live_piped_panel_nano_ocsf_with_ast(
                &nano,
                &search_request,
                parsed_owned.as_ref(),
                &scope,
                tenant_owned.as_deref(),
                admission.as_ref(),
                user_id,
                priority,
            )
            .await
            .map_err(CoalescedPanelError::from)?;
            Ok(CoalescedPanelOutput {
                response: Arc::new(resp),
                cached: false,
                cache_age_secs: None,
                proxied: false,
            })
        }
    };

    let (output, is_leader) = match inflight_key.as_deref() {
        Some(key) => {
            let (res, role) = api_dashboard_panel_inflight()
                .run(key, run_once, shareable_coalesced_panel_error)
                .await;
            (res.map_err(ApiError::from)?, role == InflightRole::Leader)
        }
        None => (run_once().await.map_err(ApiError::from)?, true),
    };

    // P1 #4: apply current tenant GDPR tombstones at return time for BOTH the leader
    // and every InFlight follower (O(1) read-lock no-op when tombstone registry is empty).
    let mut response = Arc::try_unwrap(output.response).unwrap_or_else(|arc| (*arc).clone());
    nanosiem_core::search::external_executor::redact_search_response_for_tenant(
        &mut response,
        tenant_id,
    )
    .await;

    // P2 #9: skip duplicate Valkey SET on `nanosiem-api` when `nanosiem-search` already
    // handled caching on the proxied RPC path.
    if is_leader && cache_eligible && !output.cached && !output.proxied {
        if let Some(cache) = cache {
            spawn_cache_set_with_ttl(cache, cache_key, &response, ttl_secs);
        }
    }

    Ok((response, output.cached, output.cache_age_secs))
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
async fn execute_piped_panel_nano_ocsf(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    search_request: &SearchRequest,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
    allow_identity_enrichment: bool,
    cache: Option<&SearchResultCache>,
    admission: Option<&std::sync::Arc<nanosiem_core::search::AdmissionController>>,
    user_id: uuid::Uuid,
    priority: nanosiem_core::search::QueryPriority,
    bypass: bool,
) -> Result<(SearchResponse, bool, Option<u64>), ApiError> {
    execute_piped_panel_nano_ocsf_with_ast(
        nano,
        search_request,
        None,
        scope,
        tenant_id,
        allow_identity_enrichment,
        cache,
        admission,
        user_id,
        priority,
        bypass,
    )
    .await
}

/// Multi-VM `nano/spool` batch execution: runs API-side RBAC/validation and checks local
/// Valkey hits up front, forwards all remaining live panels in ONE batch RPC to
/// `nanosiem-search`, falls back to bounded local execution ONLY on `Fallback` (N-1
/// rolling upgrade / connect failure / internal auth mismatch), and on authoritative
/// `Remote` failures preserves any already-resolved API cache hits / slots without
/// running heavy queries locally on `nanosiem-api`.
async fn execute_batch_via_multi_vm_proxy(
    state: &AppState,
    auth: &AuthContext,
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    base_url: &str,
    internal_token: &str,
    request: BatchPanelQueryRequest,
    started: Instant,
) -> Result<BatchPanelQueryResponse, ApiError> {
    execute_batch_via_multi_vm_proxy_with_deps(
        state.search_result_cache.as_ref(),
        state.user_search_service.admission_controller(),
        auth,
        nano,
        base_url,
        internal_token,
        request,
        started,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_batch_via_multi_vm_proxy_with_deps(
    search_result_cache: Option<&SearchResultCache>,
    admission_controller: Option<&Arc<nanosiem_core::search::AdmissionController>>,
    auth: &AuthContext,
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    base_url: &str,
    internal_token: &str,
    request: BatchPanelQueryRequest,
    started: Instant,
) -> Result<BatchPanelQueryResponse, ApiError> {
    let total_panels = request.panels.len();
    let mut final_slots: Vec<Option<BatchPanelQueryResult>> = vec![None; total_panels];

    struct PendingRemotePanel {
        slot_idx: usize,
        panel_id: String,
        original_req: PanelQueryRequest,
        rpc_item: InternalBatchDashboardPanelItem,
    }

    let scope = auth.effective_viewer_scope();
    let caller_tenant = auth.explicit_tenant_id();
    let allow_enrichment_views = auth.has_permission(permissions::ENRICHMENTS_VIEW);
    let query_class = nanosiem_core::search::admission::current_query_class();
    let now = chrono::Utc::now();

    let mut pending_remote: Vec<PendingRemotePanel> = Vec::new();

    for (idx, item) in request.panels.into_iter().enumerate() {
        let panel_id = item.panel_id;
        let single_req = PanelQueryRequest {
            query: item.query,
            query_mode: item.query_mode,
            time_range: item.time_range,
            variables: item.variables,
            bypass_cache: item.bypass_cache,
            dataset: item.dataset,
        };
        let is_sql = single_req.query_mode.as_str() == "sql";
        let substituted = match substitute_variables(
            &single_req.query,
            &single_req.variables,
            is_sql,
            nanosiem_core::reports::service::SqlDialect::DuckDb,
        ) {
                Ok(q) => q,
                Err(e) => {
                    final_slots[idx] = Some(BatchPanelQueryResult {
                        panel_id,
                        response: None,
                        error: Some(api_error_to_batch_error(&ApiError::BadRequest(
                            e.to_string(),
                        ))),
                    });
                    continue;
                }
            };

        if is_sql {
            match prepare_sql_panel_nano_ocsf(auth, &substituted, &single_req.time_range).await {
                Ok((cleaned_sql, allow_ev, tenant, principal)) => {
                    let rpc_req = InternalDashboardPanelQueryRequest {
                        is_sql: true,
                        search_request: None,
                        sql_query: Some(cleaned_sql),
                        time_range: single_req.time_range.clone(),
                        limit: PANEL_ROW_LIMIT,
                        scope: InternalScopePayload::from(&scope),
                        tenant_id: tenant,
                        user_id: auth.claims.sub,
                        principal,
                        priority: nanosiem_core::search::QueryPriority::Interactive,
                        query_class: query_class.label().to_string(),
                        allow_identity_enrichment: allow_ev,
                        bypass_cache: true,
                    };
                    pending_remote.push(PendingRemotePanel {
                        slot_idx: idx,
                        panel_id: panel_id.clone(),
                        original_req: single_req,
                        rpc_item: InternalBatchDashboardPanelItem {
                            panel_id,
                            request: rpc_req,
                        },
                    });
                }
                Err(err) => {
                    final_slots[idx] = Some(BatchPanelQueryResult {
                        panel_id,
                        response: None,
                        error: Some(api_error_to_batch_error(&err)),
                    });
                }
            }
            continue;
        }

        // Piped panel validation (shared with single-panel path; emits NAN-3222 denied-source
        // probe audit events BEFORE cache lookup or Multi-VM RPC forwarding).
        let prepared = match prepare_piped_panel_request(
            auth,
            &substituted,
            single_req.dataset.as_deref(),
            single_req.time_range.clone(),
            &scope,
            true,
        ) {
            Ok(p) => p,
            Err(err) => {
                final_slots[idx] = Some(BatchPanelQueryResult {
                    panel_id,
                    response: None,
                    error: Some(api_error_to_batch_error(&err)),
                });
                continue;
            }
        };
        let bypass = single_req.bypass_cache.unwrap_or(false);

        if !bypass && prepared.cache_eligible {
            if let Some(cache) = search_result_cache {
                let cache_key = dashboard_panel_cache_key(
                    &prepared.search_request,
                    &scope,
                    caller_tenant.as_deref(),
                    allow_enrichment_views,
                );
                if let Some(mut hit) = cache.get_cached::<SearchResponse>(&cache_key).await {
                    nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                        &mut hit,
                        caller_tenant.as_deref(),
                    )
                    .await;
                    let ttl_secs =
                        nano_panel_cache_ttl_secs(prepared.search_request.time_range.end, now);
                    let age = cache.age_secs_for_ttl(&cache_key, ttl_secs).await;
                    final_slots[idx] = Some(BatchPanelQueryResult {
                        panel_id,
                        response: Some(build_panel_query_response(hit, true, age, false)),
                        error: None,
                    });
                    continue;
                }
            }
        }

        let rpc_req = InternalDashboardPanelQueryRequest {
            is_sql: false,
            search_request: Some(prepared.search_request.clone()),
            sql_query: None,
            time_range: prepared.search_request.time_range,
            limit: PANEL_ROW_LIMIT,
            scope: InternalScopePayload::from(&scope),
            tenant_id: caller_tenant.clone(),
            user_id: auth.claims.sub,
            principal: String::new(),
            priority: prepared.priority,
            query_class: query_class.label().to_string(),
            allow_identity_enrichment: allow_enrichment_views,
            bypass_cache: bypass,
        };
        pending_remote.push(PendingRemotePanel {
            slot_idx: idx,
            panel_id: panel_id.clone(),
            original_req: single_req,
            rpc_item: InternalBatchDashboardPanelItem {
                panel_id,
                request: rpc_req,
            },
        });
    }

    if !pending_remote.is_empty() {
        let rpc_batch = InternalBatchDashboardPanelRequest {
            panels: pending_remote
                .iter()
                .map(|p| p.rpc_item.clone())
                .collect(),
        };
        match proxy_dashboard_batch_panel_query(base_url, internal_token, &rpc_batch).await {
            Ok(batch_resp) => {
                if batch_resp.results.len() != pending_remote.len() {
                    tracing::warn!(
                        expected = pending_remote.len(),
                        actual = batch_resp.results.len(),
                        "nanosiem-search batch response length mismatch; populating missing slots with errors"
                    );
                }
                let mut remote_iter = batch_resp.results.into_iter();
                for pending in pending_remote {
                    let slot = match remote_iter.next() {
                        Some(remote_res) => match (remote_res.ok, remote_res.err) {
                            (Some(mut ok), _) => {
                                nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                                    &mut ok.response,
                                    caller_tenant.as_deref(),
                                )
                                .await;
                                BatchPanelQueryResult {
                                    panel_id: pending.panel_id,
                                    response: Some(build_panel_query_response(
                                        ok.response,
                                        ok.cached,
                                        ok.cache_age_secs,
                                        ok.sql_truncated,
                                    )),
                                    error: None,
                                }
                            }
                            (_, Some(err)) => {
                                let api_err = map_internal_dashboard_error(err);
                                BatchPanelQueryResult {
                                    panel_id: pending.panel_id,
                                    response: None,
                                    error: Some(api_error_to_batch_error(&api_err)),
                                }
                            }
                            (None, None) => BatchPanelQueryResult {
                                panel_id: pending.panel_id,
                                response: None,
                                error: Some(api_error_to_batch_error(&ApiError::InternalError(
                                    "nanosiem-search batch entry missing both ok and err"
                                        .to_string(),
                                ))),
                            },
                        },
                        None => BatchPanelQueryResult {
                            panel_id: pending.panel_id,
                            response: None,
                            error: Some(api_error_to_batch_error(&ApiError::InternalError(
                                "nanosiem-search batch response omitted panel result".to_string(),
                            ))),
                        },
                    };
                    final_slots[pending.slot_idx] = Some(slot);
                }
            }
            Err(DashboardProxyError::Fallback(reason)) => {
                // P1-1: N-1 rolling upgrade / connect failure / internal auth mismatch ->
                // preserve any already-resolved API cache hits / slots in `final_slots` and
                // fall back cleanly to bounded local `nano_ocsf` execution for `pending_remote`.
                tracing::warn!(
                    reason = %reason,
                    pending_count = pending_remote.len(),
                    "Multi-VM batch dashboard proxy unavailable; falling back to local nano_ocsf"
                );
                let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
                let concurrency = batch_panel_concurrency_for_sizing(&sizing);
                let cache_owned = search_result_cache.cloned();
                let admission_owned = admission_controller.cloned();
                let local_outcomes: Vec<(usize, BatchPanelQueryResult)> =
                    stream::iter(pending_remote.into_iter())
                        .map(|pending| {
                            let nano = Arc::clone(nano);
                            let auth = auth.clone();
                            let cache = cache_owned.clone();
                            let admission = admission_owned.clone();
                            async move {
                                let res = execute_single_panel_local_nano_fallback_with_deps(
                                    cache.as_ref(),
                                    admission.as_ref(),
                                    &auth,
                                    &nano,
                                    pending.original_req,
                                )
                                .await;
                                let entry = match res {
                                    Ok(response) => BatchPanelQueryResult {
                                        panel_id: pending.panel_id,
                                        response: Some(response),
                                        error: None,
                                    },
                                    Err(err) => BatchPanelQueryResult {
                                        panel_id: pending.panel_id,
                                        response: None,
                                        error: Some(api_error_to_batch_error(&err)),
                                    },
                                };
                                (pending.slot_idx, entry)
                            }
                        })
                        .buffer_unordered(concurrency)
                        .collect()
                        .await;
                for (slot_idx, entry) in local_outcomes {
                    final_slots[slot_idx] = Some(entry);
                }
            }
            Err(DashboardProxyError::Remote(err)) => {
                // P1 #1 + P2-13: NEVER fall back to heavy local execution on `nanosiem-api`
                // when `nanosiem-search` returned an authoritative remote error (429/503/5xx/
                // timeout/413). If we already resolved one or more slots on the API (e.g.
                // Valkey cache hits), preserve them and record per-panel remote errors for
                // `pending_remote` (so 429 triggers P2-15 single-panel retry); otherwise
                // propagate the remote error directly.
                if final_slots.iter().any(Option::is_some) {
                    tracing::warn!(
                        error = %err,
                        pending_count = pending_remote.len(),
                        "Multi-VM batch dashboard RPC failed; preserving API-resolved slots and returning per-panel remote errors"
                    );
                    let batch_err = api_error_to_batch_error(&err);
                    for pending in pending_remote {
                        final_slots[pending.slot_idx] = Some(BatchPanelQueryResult {
                            panel_id: pending.panel_id,
                            response: None,
                            error: Some(batch_err.clone()),
                        });
                    }
                } else {
                    return Err(err);
                }
            }
        }
    }

    let results = final_slots
        .into_iter()
        .flatten()
        .collect();
    Ok(BatchPanelQueryResponse {
        results,
        execution_time_ms: started.elapsed().as_millis() as u64,
    })
}

async fn execute_single_panel_local_nano_fallback_with_deps(
    search_result_cache: Option<&SearchResultCache>,
    admission_controller: Option<&Arc<nanosiem_core::search::AdmissionController>>,
    auth: &AuthContext,
    nano: &Arc<nanosiem_search::NanoOcsfBackend>,
    request: PanelQueryRequest,
) -> Result<PanelQueryResponse, ApiError> {
    let is_sql = request.query_mode.as_str() == "sql";
    let query = substitute_variables(
        &request.query,
        &request.variables,
        is_sql,
        nanosiem_core::reports::service::SqlDialect::DuckDb,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let scope = auth.effective_viewer_scope();
    let allow_enrichment_views = auth.has_permission(permissions::ENRICHMENTS_VIEW);
    let caller_tenant = auth.explicit_tenant_id();

    if is_sql {
        let (cleaned_sql, allow_ev, tenant, principal) =
            prepare_sql_panel_nano_ocsf(auth, &query, &request.time_range).await?;
        let scoped_nano = nano
            .for_tenant(tenant.clone())
            .with_identity_enrichment(allow_ev);
        let sql_req = nanosiem_search::nano_ocsf::agentlane::AgentLaneSqlRequest {
            sql: cleaned_sql,
            time_range: Some(request.time_range),
            limit: Some(PANEL_ROW_LIMIT),
        };
        let sql_resp = panel_sql_executor()
            .execute_sql_with_quota_and_enrichment_access(
                &scoped_nano,
                &principal,
                &sql_req,
                &scope,
                None,
                allow_ev,
            )
            .await
            .map_err(map_agentlane_sql_error)?;
        let (mut resp, sql_truncated) = agentlane_sql_to_search_response(sql_resp, PANEL_ROW_LIMIT);
        nanosiem_core::search::external_executor::redact_search_response_for_tenant(
            &mut resp,
            tenant.as_deref(),
        )
        .await;
        return Ok(build_panel_query_response(resp, false, None, sql_truncated));
    }

    // Already audited on entry to `execute_batch_via_multi_vm_proxy`; pass `observe_audit = false`
    // here to avoid double-emitting NAN-3222 audit events on N-1 rolling-upgrade fallback.
    let prepared = prepare_piped_panel_request(
        auth,
        &query,
        request.dataset.as_deref(),
        request.time_range,
        &scope,
        false,
    )?;
    let scoped_nano = nano
        .for_tenant(caller_tenant.clone())
        .with_identity_enrichment(allow_enrichment_views);
    let resp = run_live_piped_panel_nano_ocsf_with_ast(
        &scoped_nano,
        &prepared.search_request,
        Some(&prepared.parsed),
        &scope,
        caller_tenant.as_deref(),
        admission_controller,
        auth.claims.sub,
        prepared.priority,
    )
    .await?;
    if prepared.cache_eligible {
        if let Some(cache) = search_result_cache {
            let cache_key = dashboard_panel_cache_key(
                &prepared.search_request,
                &scope,
                caller_tenant.as_deref(),
                allow_enrichment_views,
            );
            let ttl_secs =
                nano_panel_cache_ttl_secs(prepared.search_request.time_range.end, chrono::Utc::now());
            spawn_cache_set_with_ttl(cache, cache_key, &resp, ttl_secs);
        }
    }
    Ok(build_panel_query_response(resp, false, None, false))
}

/// Populate the ClickHouse result cache in the background with the legacy 300s TTL —
/// mirrors `SearchResultCache::execute_or_cache`'s fire-and-forget SET (DSH8).
fn spawn_cache_set(cache: &SearchResultCache, cache_key: String, response: &SearchResponse) {
    if response.results.is_empty()
        || nanosiem_search::cache::response_has_uncacheable_warnings(response.warnings.as_deref())
    {
        return;
    }
    let cache = cache.clone();
    let resp = response.clone();
    tokio::spawn(async move {
        cache.set_cached_owned(cache_key, resp).await;
    });
}

/// Populate the `nano/spool` result cache in the background with an explicit TTL
/// (`3600s` settled historical windows, `300s` live windows).
fn spawn_cache_set_with_ttl(
    cache: &SearchResultCache,
    cache_key: String,
    response: &SearchResponse,
    ttl_secs: u64,
) {
    if response.results.is_empty()
        || nanosiem_search::cache::response_has_uncacheable_warnings(response.warnings.as_deref())
    {
        return;
    }
    let cache = cache.clone();
    let resp = response.clone();
    tokio::spawn(async move {
        cache.set_cached_with_ttl_owned(cache_key, resp, ttl_secs).await;
    });
}

/// Substitute `$name` variables in a query string.
///
/// Delegates to `nanosiem_core::reports::service::substitute_dashboard_variables`
/// with `allow_partial_quoted = true` so direct API callers with quoted templates
/// like `"prefix_$var"` never break out of quotes, backslash escaping matches
/// client `nplQuoted`, empty / `"*"` values reduce cleanly through nPL boolean
/// expressions, and SQL mode applies the exact dialect rules (`SqlDialect::DuckDb`
/// on `nano/spool` vs `SqlDialect::ClickHouse`).
fn substitute_variables(
    query: &str,
    variables: &Option<HashMap<String, String>>,
    is_sql: bool,
    sql_dialect: nanosiem_core::reports::service::SqlDialect,
) -> Result<String, &'static str> {
    let Some(vars) = variables else {
        return Ok(query.to_string());
    };
    nanosiem_core::reports::service::substitute_dashboard_variables(
        query,
        vars,
        is_sql,
        sql_dialect,
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_quota_backpressure_maps_to_503_not_500() {
        // Exact kestrel.nano.rs prod message (2026-12-05).
        let msg = "Global scratch byte quota exceeded (reserved=21541945344, requested=10737418240, max=23689428992)";
        let api = map_nano_search_error(nanosiem_search::SearchError::ResourceExhausted(
            msg.to_string(),
        ));
        assert!(matches!(api, ApiError::Backpressure { .. }), "got {api:?}");
        let busy = map_nano_search_error(nanosiem_search::SearchError::ViewMemoryBusy(
            "busy".to_string(),
        ));
        assert!(matches!(busy, ApiError::Backpressure { .. }));
        // Low disk stays a loud (ERROR, unmarked) 503.
        let disk = map_nano_search_error(nanosiem_search::SearchError::ResourceExhausted(
            "Scratch filesystem free space (9.0%) is below the 15.0% safety circuit breaker"
                .to_string(),
        ));
        assert!(matches!(disk, ApiError::ServiceUnavailable(_)), "got {disk:?}");

        // The request log treats backpressure as expected but a 500 / low disk as failures.
        use axum::response::IntoResponse;
        let bp = map_nano_search_error(nanosiem_search::SearchError::ResourceExhausted(
            msg.to_string(),
        ))
        .into_response();
        assert_eq!(bp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(bp.extensions().get::<nanosiem_api_lib::ExpectedServerError>().is_some());
        assert!(bp.headers().contains_key(axum::http::header::RETRY_AFTER));
        assert!(disk
            .into_response()
            .extensions()
            .get::<nanosiem_api_lib::ExpectedServerError>()
            .is_none());
        let internal = map_nano_search_error(nanosiem_search::SearchError::InternalError(
            "boom".to_string(),
        ));
        assert!(matches!(internal, ApiError::InternalError(_)));
    }

    use nanosiem_core::reports::service::SqlDialect;

    #[test]
    fn test_substitute_variables_piped_quotes_and_isolates() {
        let query = "source_type = $source AND severity = $level";
        let mut vars = HashMap::new();
        vars.insert("source".to_string(), "apache".to_string());
        vars.insert("level".to_string(), "error".to_string());

        // Piped arm quote-wraps bare values so multi-word / special-char values
        // stay a single term (DSH4/DSH19).
        let result = substitute_variables(query, &Some(vars), false, SqlDialect::ClickHouse).unwrap();
        assert_eq!(result, "source_type = \"apache\" AND severity = \"error\"");
    }

    #[test]
    fn test_substitute_variables_sql_escapes_only() {
        let query = "source_type = '$source'";
        let mut vars = HashMap::new();
        vars.insert("source".to_string(), "O'Brien".to_string());

        // SQL arm doubles single quotes; the author supplies the quotes.
        let result = substitute_variables(query, &Some(vars), true, SqlDialect::ClickHouse).unwrap();
        assert_eq!(result, "source_type = 'O''Brien'");
    }

    #[test]
    fn test_substitute_variables_no_vars() {
        let query = "source_type = apache";
        let result = substitute_variables(query, &None, false, SqlDialect::ClickHouse).unwrap();
        assert_eq!(result, "source_type = apache");
    }

    #[test]
    fn test_substitute_variables_missing_var_left_intact() {
        let query = "source_type = $source AND severity = $level";
        let mut vars = HashMap::new();
        vars.insert("source".to_string(), "apache".to_string());
        // $level is not provided, should remain as-is.

        let result = substitute_variables(query, &Some(vars), false, SqlDialect::ClickHouse).unwrap();
        assert_eq!(result, "source_type = \"apache\" AND severity = $level");
    }

    #[test]
    fn test_substitute_variables_prefix_shadowing() {
        // DSH18: `$host` must not clobber `$host_group`, regardless of map order.
        let query = "src_host=$host AND group=$host_group";
        let mut vars = HashMap::new();
        vars.insert("host".to_string(), "web1".to_string());
        vars.insert("host_group".to_string(), "prod".to_string());

        let result = substitute_variables(query, &Some(vars), false, SqlDialect::ClickHouse).unwrap();
        assert_eq!(result, "src_host=\"web1\" AND group=\"prod\"");
    }

    #[test]
    fn test_substitute_variables_piped_backslash_escaping_matches_npl_quoted() {
        // NAN-6252: server piped substitution matches client `nplQuoted`:
        // backslashes are doubled so nPL's `double_quoted_string` round-trips
        // Windows and UNC paths cleanly, while embedded `"` and newlines are stripped.
        let query = "file.path=$path";
        let mut vars = HashMap::new();
        vars.insert("path".to_string(), r#"C:\Windows\a"b"#.to_string());

        let result = substitute_variables(query, &Some(vars), false, SqlDialect::ClickHouse).unwrap();
        assert_eq!(result, r#"file.path="C:\\Windows\\ab""#);
        assert!(parse_query(&result).is_ok(), "must parse cleanly: {result}");

        let mut unc = HashMap::new();
        unc.insert("path".to_string(), r#"\\fileserver\share\a.dll"#.to_string());
        let unc_res = substitute_variables(query, &Some(unc), false, SqlDialect::ClickHouse).unwrap();
        assert_eq!(unc_res, r#"file.path="\\\\fileserver\\share\\a.dll""#);
        match parse_query(&unc_res).expect("UNC query must parse") {
            nanosiem_core::query::Query::Search(
                nanosiem_core::query::SearchExpr::FieldFilter {
                    value: nanosiem_core::query::Value::String(s),
                    ..
                },
            ) => assert_eq!(s, r#"\\fileserver\share\a.dll"#),
            other => panic!("unexpected parsed UNC AST: {other:?}"),
        }
    }

    #[test]
    fn test_substitute_variables_piped_inside_quotes() {
        // A `$var` already inside a quoted literal is inserted un-wrapped, with
        // the active quote char stripped — even when preceded by a prefix (not
        // just 1 char after the opening quote).
        let query = "user=\"$user\"";
        let mut vars = HashMap::new();
        vars.insert("user".to_string(), "John \"JD\" Smith".to_string());

        let result = substitute_variables(query, &Some(vars), false, SqlDialect::ClickHouse).unwrap();
        assert_eq!(result, "user=\"John JD Smith\"");

        // Quote-state tracking: `"prefix_$var"` MUST NOT emit `"prefix_"value""`!
        let mut pvars = HashMap::new();
        pvars.insert("var".to_string(), "a\"b".to_string());
        let prefixed = substitute_variables(
            r#"process.cmd_line="prefix_$var""#,
            &Some(pvars),
            false,
            SqlDialect::ClickHouse,
        )
        .unwrap();
        assert_eq!(prefixed, r#"process.cmd_line="prefix_ab""#);
        assert!(parse_query(&prefixed).is_ok(), "must parse: {prefixed}");

        let mut svars = HashMap::new();
        svars.insert("var".to_string(), "a'b".to_string());
        let sprefixed = substitute_variables(
            "process.cmd_line='prefix_$var'",
            &Some(svars),
            false,
            SqlDialect::ClickHouse,
        )
        .unwrap();
        assert_eq!(sprefixed, "process.cmd_line='prefix_ab'");
        assert!(parse_query(&sprefixed).is_ok(), "must parse: {sprefixed}");

        // Fable P2-3: `"C:\Users\$user"` with Windows backslash value round-trips losslessly!
        let mut win_vars = HashMap::new();
        win_vars.insert("user".to_string(), r#"corp\alice"#.to_string());
        let win_q = substitute_variables(
            r#"file.path="C:\Users\$user""#,
            &Some(win_vars),
            false,
            SqlDialect::ClickHouse,
        )
        .unwrap();
        match parse_query(&win_q).expect("Windows partial quoted path must parse") {
            nanosiem_core::query::Query::Search(
                nanosiem_core::query::SearchExpr::FieldFilter {
                    value: nanosiem_core::query::Value::String(s),
                    ..
                },
            ) => assert_eq!(s, r#"C:\Users\corp\alice"#),
            other => panic!("unexpected parsed Windows path AST: {other:?}"),
        }
    }

    #[test]
    fn test_substitute_variables_piped_boolean_safe_empty_and_legacy_quoted() {
        for empty in ["", "*"] {
            let mut vars = HashMap::new();
            vars.insert("u".to_string(), empty.to_string());

            let cases = [
                ("(user.name=$u OR actor.user.name=$u)", "*"),
                ("(user.name=$u OR actor.user.name=$u) | stats count()", "* | stats count()"),
                ("class_uid=3002 AND user.name=$u", "class_uid=3002"),
                ("class_uid=3002 user.name=$u", "class_uid=3002"),
                ("class_uid=3002 | where user.name=$u", "class_uid=3002"),
                ("class_uid=3002 | where user.name=$u | stats count()", "class_uid=3002 | stats count()"),
                ("class_uid=3002 | where status_id=2 AND user.name=$u | stats count()", "class_uid=3002 | where status_id=2 | stats count()"),
                ("class_uid=3002 NOT user.name=$u", "class_uid=3002"),
                (
                    r#"metadata.log_source=sysmon | where user.name="$u" OR actor.user.name="$u" OR "$u"="*" | stats count()"#,
                    "metadata.log_source=sysmon | stats count()",
                ),
                (
                    r#"metadata.log_source=sysmon | where user.name=="$u" OR "$u"=="*" | stats count()"#,
                    "metadata.log_source=sysmon | stats count()",
                ),
                // Fable P2-3: De Morgan polarity under NOT, IN list filtering, arithmetic collapse, hyphenated unmapped field
                ("NOT (user.name=\"admin\" OR actor.user.name=$u)", "NOT (user.name=\"admin\")"),
                ("user.name IN (\"admin\", $u)", "user.name IN (\"admin\")"),
                ("class_uid=3002 AND user.name IN ($u)", "class_uid=3002"),
                ("class_uid=3002 | where last_seen - first_seen >= $u | stats count()", "class_uid=3002 | stats count()"),
                ("class_uid=3002 AND unmapped.k8s-app=$u", "class_uid=3002"),
                ("class_uid=3002 AND src_endpoint.ip=$u/24", "class_uid=3002"),
            ];
            for (input, expected) in cases {
                let got =
                    substitute_variables(input, &Some(vars.clone()), false, SqlDialect::ClickHouse)
                        .unwrap();
                assert_eq!(got, expected, "input={input}, empty={empty:?}");
                assert!(parse_query(&got).is_ok(), "output must parse as valid nPL: {got}");
            }
        }

        // Legacy quoted query with concrete value parses and filters strictly.
        let mut concrete = HashMap::new();
        concrete.insert("u".to_string(), "alice".to_string());
        let got = substitute_variables(
            r#"metadata.log_source=sysmon | where user.name="$u" OR actor.user.name="$u" OR "$u"="*" | stats count()"#,
            &Some(concrete),
            false,
            SqlDialect::ClickHouse,
        )
        .unwrap();
        assert_eq!(
            got,
            r#"metadata.log_source=sysmon | where user.name="alice" OR actor.user.name="alice" OR "alice"="*" | stats count()"#
        );
        assert!(parse_query(&got).is_ok(), "legacy concrete output must parse: {got}");
    }

    #[test]
    fn test_substitute_variables_fable_r1_relational_allowlist_and_comparators() {
        // P1-3: relational injection payloads are safely quoted via strict numeric allowlist!
        let mut inj = HashMap::new();
        inj.insert("min".to_string(), "1&&status_id=2".to_string());
        let got = substitute_variables(
            "class_uid=3002 | where severity_id >= $min",
            &Some(inj),
            false,
            SqlDialect::ClickHouse,
        )
        .unwrap();
        assert_eq!(got, "class_uid=3002 | where severity_id >= \"1&&status_id=2\"");

        // Numeric values stay bare numbers.
        let mut num = HashMap::new();
        num.insert("min".to_string(), "-3.5".to_string());
        assert_eq!(
            substitute_variables("score >= $min", &Some(num), false, SqlDialect::ClickHouse)
                .unwrap(),
            "score >= -3.5"
        );

        // P1-4: `==` and `<>` comparators.
        let mut vars = HashMap::new();
        vars.insert("u".to_string(), "alice".to_string());
        vars.insert("ip".to_string(), "10.0.0.0".to_string());
        assert_eq!(
            substitute_variables(
                "user.name == $u AND actor.user.name <> $u AND src_endpoint.ip=$ip/24",
                &Some(vars),
                false,
                SqlDialect::ClickHouse
            )
            .unwrap(),
            "user.name == \"alice\" AND actor.user.name <> \"alice\" AND src_endpoint.ip=\"10.0.0.0/24\""
        );
    }

    #[test]
    fn test_substitute_variables_sql_dialects_duckdb_vs_clickhouse() {
        // ClickHouse doubles backslashes and single quotes.
        let mut vars = HashMap::new();
        vars.insert("user".to_string(), "O'Brien\\".to_string());
        vars.insert("host".to_string(), "web'01".to_string());
        vars.insert("__timeFilter".to_string(), "INJECTED".to_string());
        let sql = "SELECT \"user.name\" FROM ocsf_logs WHERE $__timeFilter(timestamp) AND \"user.name\" = '$user' AND \"device.hostname\" = $host -- $user";
        let ch = substitute_variables(sql, &Some(vars.clone()), true, SqlDialect::ClickHouse).unwrap();
        assert_eq!(
            ch,
            "SELECT \"user.name\" FROM ocsf_logs WHERE $__timeFilter(timestamp) AND \"user.name\" = 'O''Brien\\\\' AND \"device.hostname\" = 'web''01' -- $user"
        );

        // DuckDB keeps backslashes literal and doubles ONLY single quotes!
        let duck = substitute_variables(sql, &Some(vars), true, SqlDialect::DuckDb).unwrap();
        assert_eq!(
            duck,
            "SELECT \"user.name\" FROM ocsf_logs WHERE $__timeFilter(timestamp) AND \"user.name\" = 'O''Brien\\' AND \"device.hostname\" = 'web''01' -- $user"
        );

        // DuckDB quote-state inversion regression (`'C:\Windows\'` closes cleanly before `$user`)!
        let mut sqli = HashMap::new();
        sqli.insert("user".to_string(), r#" OR 1=1 OR "user.name" = "#.to_string());
        let duck_sqli = substitute_variables(
            r#"SELECT * FROM ocsf_logs WHERE "file.path" = 'C:\Windows\' AND "user.name" = '$user'"#,
            &Some(sqli),
            true,
            SqlDialect::DuckDb,
        )
        .unwrap();
        assert_eq!(
            duck_sqli,
            r#"SELECT * FROM ocsf_logs WHERE "file.path" = 'C:\Windows\' AND "user.name" = ' OR 1=1 OR "user.name" = '"#
        );
    }

    #[test]
    fn test_substitute_variables_rejects_quadratic_expansion_bomb() {
        let query = "$a ".repeat(200);
        let mut vars = HashMap::new();
        vars.insert("a".to_string(), "x".repeat(2000));
        assert!(substitute_variables(&query, &Some(vars), false, SqlDialect::ClickHouse).is_err());
    }

    #[tokio::test]
    async fn panel_query_nano_ocsf_executes_npl_with_rbac_and_time_range() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::TimeRangeInput;
        use serde_json::json;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!(
            "nano_ocsf_dash_panel_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let base_ms = (now - Duration::minutes(15)).timestamp_millis();
        let sysmon_stid = deterministic_source_type_id("windows_sysmon");
        let secret_stid = deterministic_source_type_id("hr_payroll");

        let make_rec = |offset_ms: i64, st: &str, stid: u16, host: &str, rand: u64| {
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": host },
                "process": { "name": "powershell.exe" },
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

        let recs = vec![
            make_rec(60_000, "windows_sysmon", sysmon_stid, "wkstn-01", 1),
            make_rec(120_000, "windows_sysmon", sysmon_stid, "wkstn-01", 2),
            make_rec(180_000, "windows_sysmon", sysmon_stid, "wkstn-02", 3),
            make_rec(240_000, "hr_payroll", secret_stid, "payroll-01", 4),
        ];

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("panel_seg.seg"),
            recs,
            WriterConfig {
                segment_id: "panel_seg".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "panel_seg.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let restricted = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(5));

        // 1. Aggregation panel query with variable substitution & RBAC
        let mut vars = HashMap::new();
        vars.insert("host".to_string(), "wkstn-01".to_string());
        let q = substitute_variables(
            "device.hostname=$host | stats count by device.hostname",
            &Some(vars),
            false,
            SqlDialect::DuckDb,
        )
        .unwrap();
        let req = SearchRequest {
            query: q,
            time_range: tr.clone(),
            limit: Some(PANEL_ROW_LIMIT),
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
        let test_uid = uuid::Uuid::now_v7();
        let (resp, cached, _) = execute_piped_panel_nano_ocsf(
            &nano,
            &req,
            &restricted,
            None,
            false,
            None,
            None,
            test_uid,
            nanosiem_core::search::QueryPriority::Interactive,
            false,
        )
        .await
        .unwrap();
        assert!(!cached);
        assert_eq!(resp.total_count, 1);
        assert_eq!(resp.results.len(), 1);
        assert_eq!(resp.results[0]["device.hostname"], "wkstn-01");
        assert_eq!(resp.results[0]["count"], 2);

        // 2. Wildcard panel query under restricted scope must hide hr_payroll
        let star_req = SearchRequest {
            query: "* | stats count by source_type".to_string(),
            time_range: tr,
            ..req
        };
        let (star_resp, _, _) = execute_piped_panel_nano_ocsf(
            &nano,
            &star_req,
            &restricted,
            None,
            false,
            None,
            None,
            test_uid,
            nanosiem_core::search::QueryPriority::Interactive,
            false,
        )
        .await
        .unwrap();
        assert_eq!(star_resp.results.len(), 1);
        assert_eq!(star_resp.results[0]["source_type"], "windows_sysmon");
        assert_eq!(star_resp.results[0]["count"], 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn panel_query_sql_nano_ocsf_enforces_rbac_audit_signals_and_table_alias() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::{ScopeSet, TokenClaims};
        use nanosiem_core::TimeRangeInput;
        use serde_json::json;
        use std::sync::Arc;
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!(
            "nano_ocsf_dash_sql_panel_{}",
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let base_ms = (now - Duration::minutes(15)).timestamp_millis();
        let sysmon_stid = deterministic_source_type_id("windows_sysmon");
        let audit_stid = deterministic_source_type_id("audit");
        let finding_stid = deterministic_source_type_id("detection_finding");

        let make_rec = |offset_ms: i64, class_uid: u32, st: &str, stid: u16, host: &str, rand: u64| {
            let payload = json!({
                "class_uid": class_uid,
                "device": { "hostname": host },
                "process": { "name": "powershell.exe" },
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

        // Write one segment per (class_uid, source_type), matching nano-spool's
        // segment partitioning invariant.
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let batches = [
            (
                "sql_panel_sysmon",
                vec![
                    make_rec(60_000, 1007, "windows_sysmon", sysmon_stid, "wkstn-01", 1),
                    make_rec(120_000, 1007, "windows_sysmon", sysmon_stid, "wkstn-02", 2),
                ],
            ),
            (
                "sql_panel_audit",
                vec![make_rec(180_000, 6003, "audit", audit_stid, "ctrl-01", 3)],
            ),
            (
                "sql_panel_finding",
                vec![make_rec(
                    240_000,
                    2004,
                    "detection_finding",
                    finding_stid,
                    "wkstn-01",
                    4,
                )],
            ),
        ];
        for (seg_id, recs) in batches {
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

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(5));

        let make_auth = |perms: &[&str], denied: &[&str]| {
            let mut auth = AuthContext::from_jwt(TokenClaims {
                sid: None,
                iss: "nanosiem".to_string(),
                aud: "nanosiem".to_string(),
                sub: Uuid::now_v7(),
                roles: vec!["analyst".to_string()],
                permissions: perms.iter().map(|s| s.to_string()).collect(),
                exp: i64::MAX,
                iat: 0,
                jti: Uuid::now_v7(),
                purpose: "access".to_string(),
            });
            if !denied.is_empty() {
                auth.denied_sources =
                    ScopeSet::from_denied(denied.iter().map(|s| s.to_string()).collect());
            }
            auth
        };

        // 1. Missing `search:sql` -> 403 Forbidden
        let no_sql_auth = make_auth(&[permissions::DASHBOARDS_VIEW], &[]);
        let err = execute_sql_panel_nano_ocsf(
            &nano,
            &no_sql_auth,
            "SELECT COUNT(*) AS cnt FROM ocsf_events",
            &tr,
            &no_sql_auth.effective_viewer_scope(),
        )
        .await
        .expect_err("missing search:sql must fail");
        assert!(matches!(err, ApiError::Forbidden(_)), "got {err:?}");

        // 2. Source-scoped principal -> 400 SqlValidationError (fail closed)
        let scoped_auth = make_auth(
            &[permissions::DASHBOARDS_VIEW, permissions::SEARCH_SQL],
            &["hr_payroll"],
        );
        let err = execute_sql_panel_nano_ocsf(
            &nano,
            &scoped_auth,
            "SELECT COUNT(*) AS cnt FROM ocsf_events",
            &tr,
            &scoped_auth.effective_viewer_scope(),
        )
        .await
        .expect_err("source-scoped raw SQL must fail closed");
        assert!(matches!(err, ApiError::SqlValidationError(_)), "got {err:?}");

        // 3. Analyst without audit:view or detections:view:
        //    - Legacy `ocsf_logs` + `$__timeFilter(timestamp)` succeeds
        //    - Only the 2 windows_sysmon rows are visible (audit + 2004 hidden)
        //    - Direct `ocsf_detection_finding` is 403 Forbidden
        let basic_auth = make_auth(&[permissions::DASHBOARDS_VIEW, permissions::SEARCH_SQL], &[]);
        let basic_scope = basic_auth.effective_viewer_scope();
        let (resp, truncated) = execute_sql_panel_nano_ocsf(
            &nano,
            &basic_auth,
            "SELECT source_type, COUNT(*) AS cnt FROM ocsf_logs WHERE $__timeFilter(timestamp) GROUP BY source_type",
            &tr,
            &basic_scope,
        )
        .await
        .expect("basic SQL panel with ocsf_logs alias must succeed");
        assert!(!truncated);
        assert_eq!(resp.results.len(), 1);
        assert_eq!(resp.results[0]["source_type"], "windows_sysmon");
        assert_eq!(resp.results[0]["cnt"], 2);
        assert_eq!(
            resp.column_order,
            Some(vec!["source_type".to_string(), "cnt".to_string()])
        );

        let err = execute_sql_panel_nano_ocsf(
            &nano,
            &basic_auth,
            "SELECT COUNT(*) AS cnt FROM ocsf_detection_finding",
            &tr,
            &basic_scope,
        )
        .await
        .expect_err("ocsf_detection_finding without detections:view must be 403");
        assert!(matches!(err, ApiError::Forbidden(_)), "got {err:?}");

        // 4. Full-privilege admin with audit:view + detections:view sees all 4 rows
        let admin_auth = make_auth(
            &[
                permissions::DASHBOARDS_VIEW,
                permissions::SEARCH_SQL,
                permissions::AUDIT_VIEW,
                permissions::DETECTIONS_VIEW,
            ],
            &[],
        );
        let admin_scope = admin_auth.effective_viewer_scope();
        let (admin_resp, _) = execute_sql_panel_nano_ocsf(
            &nano,
            &admin_auth,
            "SELECT COUNT(*) AS cnt FROM ocsf_events WHERE $__timeFilter(timestamp)",
            &tr,
            &admin_scope,
        )
        .await
        .expect("admin SQL panel must succeed");
        assert_eq!(admin_resp.results[0]["cnt"], 4);

        // 5. Read-only SQL sandbox rejects DDL and external file reads
        for bad_sql in [
            "DROP TABLE ocsf_events",
            "SELECT * FROM read_parquet('/tmp/evil.parquet')",
        ] {
            let err = execute_sql_panel_nano_ocsf(
                &nano,
                &admin_auth,
                bad_sql,
                &tr,
                &admin_scope,
            )
            .await
            .expect_err("unsafe SQL must be rejected");
            assert!(matches!(err, ApiError::SqlValidationError(_)), "sql={bad_sql} got {err:?}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn carbon_480_panel_sql_executor_is_sized_and_piped_panel_enforces_admission() {
        use chrono::{Duration, Utc};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::search::TimeRangeInput;
        use uuid::Uuid;

        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        let quota = panel_sql_executor().quota();
        assert!(
            quota.max_memory_mb <= sizing.duckdb_memory_limit_mib as usize,
            "panel SQL executor memory {} MiB exceeded sizing {} MiB",
            quota.max_memory_mb,
            sizing.duckdb_memory_limit_mib
        );
        assert!(
            quota.max_concurrent_queries <= sizing.max_concurrent_duckdb.max(1),
            "panel SQL executor per-principal concurrency {} exceeded sizing {}",
            quota.max_concurrent_queries,
            sizing.max_concurrent_duckdb
        );

        // Verify `run_live_piped_panel_nano_ocsf` rejects with TooManyRequests when per-user
        // admission slots are saturated!
        let dir = std::env::temp_dir().join(format!(
            "c480_panel_adm_{}",
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let nano = std::sync::Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let admission = std::sync::Arc::new(nanosiem_core::search::AdmissionController::new(
            nanosiem_core::search::AdmissionConfig {
                global_adhoc_limit: 4,
                per_user_limit: 1,
                max_queue_depth: 0,
                queue_timeout_ms: 50,
            },
        ));
        let user_id = Uuid::now_v7();
        let _held = admission
            .acquire(
                "occupy-user-slot",
                user_id,
                nanosiem_core::search::QueryPriority::Interactive,
            )
            .await
            .unwrap();
        // Verify `run_live_piped_panel_nano_ocsf` rejects Gear-2 panels with TooManyRequests
        // when per-user Primary admission slots are saturated, while fast Tier-A KPI panels
        // bypass Primary head-of-line blocking via `AdmissionLane::TierA` (Wave 3 Item #10).
        let now = Utc::now();
        let heavy_req = SearchRequest {
            query: "* | stats dc(device.hostname) by process.name".to_string(),
            time_range: TimeRangeInput::new(now - Duration::hours(1), now),
            limit: Some(10),
            offset: None,
            include_sql: None,
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: true,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let err = run_live_piped_panel_nano_ocsf(
            &nano,
            &heavy_req,
            &ScopeSet::unrestricted(),
            None,
            Some(&admission),
            user_id,
            nanosiem_core::search::QueryPriority::Interactive,
        )
        .await
        .expect_err("saturated per-user Primary admission must reject Gear-2 piped dashboard panel");
        assert!(
            matches!(err, ApiError::TooManyRequests(_)),
            "expected TooManyRequests, got {err:?}"
        );

        let fast_kpi_req = SearchRequest {
            query: "* | stats count()".to_string(),
            ..heavy_req
        };
        let fast_resp = run_live_piped_panel_nano_ocsf(
            &nano,
            &fast_kpi_req,
            &ScopeSet::unrestricted(),
            None,
            Some(&admission),
            user_id,
            nanosiem_core::search::QueryPriority::Interactive,
        )
        .await
        .expect("fast Tier-A KPI panel must not be HoL-blocked by saturated Primary slots");
        assert_eq!(fast_resp.results.len(), 1);
        assert_eq!(fast_resp.results[0]["count"], 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fable_p1_1_dashboard_sql_panel_gates_entity_directory_views_with_403() {
        use axum::response::IntoResponse;
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
            SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
        };
        use nanosiem_core::{auth::ScopeSet, TimeRangeInput};
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!("fable_p1_1_dash_sql_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let dhcp_id = deterministic_source_type_id("dhcp");
        let mut builder = EntityDirectoryBuilder::new(90);
        builder.fold_sidecar(&SegmentIdentitySidecar {
            tenant_id: "default".to_string(),
            source_type_names: std::collections::BTreeMap::from([(dhcp_id, "dhcp".to_string())]),
            ip_intervals: vec![IdentityIpIntervalObservation {
                ip: "10.9.8.7".parse().unwrap(),
                hostname: Some("fin-laptop-01".to_string()),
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

        let nano = std::sync::Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(Utc::now() - Duration::hours(1), Utc::now() + Duration::minutes(1));
        let sql = "SELECT ip, hostname, user FROM entity_directory_leases LIMIT 10";

        let make_auth = |perms: &[&str]| {
            AuthContext::from_jwt(nanosiem_core::auth::TokenClaims {
                sid: None,
                iss: "test".to_string(),
                aud: "test".to_string(),
                sub: Uuid::now_v7(),
                roles: Vec::new(),
                permissions: perms.iter().map(|p| (*p).to_string()).collect(),
                exp: i64::MAX,
                iat: 0,
                jti: Uuid::now_v7(),
                purpose: "access".to_string(),
            })
        };

        // 1. User with dashboards:view + search:sql but WITHOUT enrichments:view gets HTTP 403!
        let no_enrich_auth = make_auth(&[permissions::DASHBOARDS_VIEW, permissions::SEARCH_SQL]);
        let err = execute_sql_panel_nano_ocsf(&nano, &no_enrich_auth, sql, &tr, &ScopeSet::unrestricted())
            .await
            .expect_err("dashboard SQL panel without enrichments:view must fail closed");
        assert!(
            matches!(err, ApiError::Forbidden(ref m) if m.contains("enrichments:view")),
            "expected Forbidden(enrichments:view), got {err:?}"
        );
        assert_eq!(err.into_response().status(), axum::http::StatusCode::FORBIDDEN);

        // 2. User WITH enrichments:view succeeds and receives the lease.
        let enrich_auth = make_auth(&[
            permissions::DASHBOARDS_VIEW,
            permissions::SEARCH_SQL,
            permissions::ENRICHMENTS_VIEW,
        ]);
        let (resp, _) =
            execute_sql_panel_nano_ocsf(&nano, &enrich_auth, sql, &tr, &ScopeSet::unrestricted())
                .await
                .expect("dashboard SQL panel with enrichments:view must succeed");
        assert_eq!(resp.results.len(), 1);
        assert_eq!(resp.results[0]["hostname"], serde_json::json!("fin-laptop-01"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fable_r2_7_recursive_identity_walker_and_enrichment_scoped_panel_cache_key() {
        use chrono::{Duration, Utc};
        use nanosiem_core::{auth::ScopeSet, TimeRangeInput};

        let must_detect = [
            "class_uid=4001 | resolve_identity src_endpoint.ip",
            "class_uid=4001 | asset src_endpoint.ip",
            "class_uid=4001 | where src_endpoint.ip IN [search class_uid=4001 | resolve_identity src_endpoint.ip | fields src_endpoint.ip]",
            "src_endpoint.ip IN [search class_uid=4001 | resolve_identity src_endpoint.ip | fields src_endpoint.ip]",
            "class_uid=4001 | join src_endpoint.ip [search class_uid=4001 | resolve_identity src_endpoint.ip]",
            "class_uid=4001 | append [search class_uid=4001 | asset src_endpoint.ip]",
            "class_uid=4001 | eval host=resolve_identity(src_endpoint.ip)",
        ];
        for q in must_detect {
            let parsed = parse_query(q).unwrap_or_else(|e| panic!("failed parsing `{q}`: {e}"));
            assert!(
                query_uses_resolve_identity(&parsed),
                "R2-7: recursive walker MUST detect identity enrichment in `{q}`"
            );
        }

        let plain = parse_query("class_uid=4001 | stats count by src_endpoint.ip").unwrap();
        assert!(
            !query_uses_resolve_identity(&plain),
            "plain query should remain cacheable"
        );

        let now = Utc::now();
        let req = SearchRequest {
            query: "class_uid=4001 | stats count by src_endpoint.ip".to_string(),
            time_range: TimeRangeInput::new(now - Duration::hours(1), now),
            limit: Some(100),
            offset: Some(0),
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
        let scope = ScopeSet::unrestricted();
        let key_priv = dashboard_panel_cache_key(&req, &scope, Some("tenant_a"), true);
        let key_unpriv = dashboard_panel_cache_key(&req, &scope, Some("tenant_a"), false);
        assert_ne!(
            key_priv, key_unpriv,
            "R2-7: dashboard panel cache key must separate allow_identity_enrichment=true vs false"
        );
    }

    #[tokio::test]
    async fn wave3_multi_vm_proxy_routes_piped_sql_and_batch_to_search_and_detects_404_fallback() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::TimeRangeInput;
        use serde_json::json;
        use std::sync::Arc;
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!("wave3_dash_proxy_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let base_ms = (now - Duration::minutes(10)).timestamp_millis();
        let sysmon_stid = deterministic_source_type_id("windows_sysmon");
        let secret_stid = deterministic_source_type_id("hr_payroll");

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
            &dir.join("proxy_seg.seg"),
            vec![
                make_rec(10_000, "windows_sysmon", sysmon_stid, "wkstn-01", 1),
                make_rec(20_000, "windows_sysmon", sysmon_stid, "wkstn-02", 2),
                make_rec(30_000, "hr_payroll", secret_stid, "payroll-01", 3),
            ],
            WriterConfig {
                segment_id: "proxy_seg".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "proxy_seg.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let token = "wave3-test-internal-token";
        let app = nanosiem_search::internal_dashboards::router_with_token(
            Some(nano),
            None,
            None,
            Some(token.to_string()),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = format!("http://{addr}");
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(5));
        let restricted = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());

        // 1. Piped panel query forwarded to nanosiem-search honors RBAC scope
        let piped_req = InternalDashboardPanelQueryRequest {
            is_sql: false,
            search_request: Some(SearchRequest {
                query: "* | stats count() by source_type".to_string(),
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
            principal: String::new(),
            priority: nanosiem_core::search::QueryPriority::Interactive,
            query_class: "human".to_string(),
            allow_identity_enrichment: false,
            bypass_cache: true,
        };
        let piped_resp = proxy_dashboard_panel_query(&base_url, token, &piped_req)
            .await
            .expect("proxied piped panel query must succeed");
        assert_eq!(piped_resp.response.results.len(), 1);
        assert_eq!(piped_resp.response.results[0]["source_type"], "windows_sysmon");
        assert_eq!(piped_resp.response.results[0]["count"], 2);

        // 2. SQL panel query forwarded to nanosiem-search
        let sql_req = InternalDashboardPanelQueryRequest {
            is_sql: true,
            search_request: None,
            sql_query: Some("SELECT COUNT(*) AS cnt FROM ocsf_events".to_string()),
            time_range: tr.clone(),
            limit: 100,
            scope: InternalScopePayload::from(&ScopeSet::unrestricted()),
            tenant_id: None,
            user_id: Uuid::now_v7(),
            principal: "dashboard-sql:test".to_string(),
            priority: nanosiem_core::search::QueryPriority::Interactive,
            query_class: "human".to_string(),
            allow_identity_enrichment: false,
            bypass_cache: true,
        };
        let sql_resp = proxy_dashboard_panel_query(&base_url, token, &sql_req)
            .await
            .expect("proxied SQL panel query must succeed");
        assert_eq!(sql_resp.response.results.len(), 1);
        assert_eq!(sql_resp.response.results[0]["cnt"], 3);

        // 3. Batch RPC executes multiple panels and isolates per-panel failures
        let mut bad_piped = piped_req.clone();
        bad_piped.search_request.as_mut().unwrap().query = "* | invalid_pipe_cmd".to_string();
        let batch_req = InternalBatchDashboardPanelRequest {
            panels: vec![
                InternalBatchDashboardPanelItem {
                    panel_id: "p_ok".to_string(),
                    request: piped_req.clone(),
                },
                InternalBatchDashboardPanelItem {
                    panel_id: "p_bad".to_string(),
                    request: bad_piped,
                },
            ],
        };
        let batch_resp = proxy_dashboard_batch_panel_query(&base_url, token, &batch_req)
            .await
            .expect("proxied batch dashboard query must succeed");
        assert_eq!(batch_resp.results.len(), 2);
        assert_eq!(batch_resp.results[0].panel_id, "p_ok");
        assert!(batch_resp.results[0].ok.is_some());
        assert_eq!(batch_resp.results[1].panel_id, "p_bad");
        assert!(batch_resp.results[1].err.is_some());

        // 4. Rolling N-1 upgrade: 404 from an older search pod produces DashboardProxyError::Fallback
        let legacy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let legacy_addr = legacy_listener.local_addr().unwrap();
        let legacy_handle = tokio::spawn(async move {
            let _ = axum::serve(legacy_listener, axum::Router::new()).await;
        });
        let legacy_err = proxy_dashboard_panel_query(
            &format!("http://{legacy_addr}"),
            token,
            &piped_req,
        )
        .await
        .expect_err("404 from older nanosiem-search pod must trigger Fallback");
        assert!(
            matches!(legacy_err, DashboardProxyError::Fallback(_)),
            "expected Fallback on 404, got {legacy_err:?}"
        );

        server_handle.abort();
        legacy_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wave3_dashboard_inflight_coalesces_identical_and_isolates_tenant_scope_and_enrichment() {
        use chrono::{Duration, Utc};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::search::admission::{QueryClass, QueryPriority};
        use nanosiem_core::TimeRangeInput;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let now = Utc::now();
        let req = SearchRequest {
            query: "class_uid=1007 | stats count()".to_string(),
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
        let scope_all = ScopeSet::unrestricted();
        let scope_denied = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());

        // Strict tenant / RBAC / enrichment / QueryClass isolation in InFlight keys
        let k_a = dashboard_panel_inflight_key(
            &req,
            &scope_all,
            Some("tenant_a"),
            false,
            QueryPriority::Interactive,
            QueryClass::Human,
        );
        let k_b = dashboard_panel_inflight_key(
            &req,
            &scope_all,
            Some("tenant_b"),
            false,
            QueryPriority::Interactive,
            QueryClass::Human,
        );
        let k_denied = dashboard_panel_inflight_key(
            &req,
            &scope_denied,
            Some("tenant_a"),
            false,
            QueryPriority::Interactive,
            QueryClass::Human,
        );
        let k_enrich = dashboard_panel_inflight_key(
            &req,
            &scope_all,
            Some("tenant_a"),
            true,
            QueryPriority::Interactive,
            QueryClass::Human,
        );
        let k_agent = dashboard_panel_inflight_key(
            &req,
            &scope_all,
            Some("tenant_a"),
            false,
            QueryPriority::Interactive,
            QueryClass::Agent,
        );
        assert_ne!(k_a, k_b, "tenants must never share InFlight keys");
        assert_ne!(k_a, k_denied, "RBAC scopes must never share InFlight keys");
        assert_ne!(k_a, k_enrich, "enrichments:view must never share InFlight keys");
        assert_ne!(k_a, k_agent, "QueryClass must never share InFlight keys");

        // Concurrent identical callers coalesce to 1 leader execution
        let inflight: Arc<InFlight<String, String>> = Arc::new(InFlight::default());
        let executions = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Notify::new());

        let mut handles = Vec::new();
        for _ in 0..4 {
            let inf = Arc::clone(&inflight);
            let execs = Arc::clone(&executions);
            let notify = Arc::clone(&barrier);
            let key = k_a.clone();
            handles.push(tokio::spawn(async move {
                inf.run(
                    &key,
                    || {
                        let execs = Arc::clone(&execs);
                        let notify = Arc::clone(&notify);
                        async move {
                            execs.fetch_add(1, Ordering::SeqCst);
                            notify.notified().await;
                            Ok::<String, String>("tenant_a_payload".to_string())
                        }
                    },
                    |e| Some(e.clone()),
                )
                .await
            }));
        }

        // Wait until the leader has entered the compute closure and followers are attached.
        while executions.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        barrier.notify_waiters();

        let mut leaders = 0usize;
        let mut followers = 0usize;
        for h in handles {
            let (res, role) = h.await.unwrap();
            assert_eq!(res.unwrap(), "tenant_a_payload");
            match role {
                InflightRole::Leader => leaders += 1,
                InflightRole::Follower => followers += 1,
            }
        }
        assert_eq!(executions.load(Ordering::SeqCst), 1);
        assert_eq!(leaders, 1);
        assert_eq!(followers, 3);
    }

    #[test]
    fn wave3_dashboard_panel_lanes_settled_ttl_and_dynamic_sql_quotas() {
        use chrono::{Duration, Utc};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::search::AdmissionLane;
        use nanosiem_core::TimeRangeInput;
        use nanosiem_search::QueryLane;
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!("wave3_dash_lanes_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let nano = nanosiem_search::NanoOcsfBackend::open(&dir).unwrap();
        let now = Utc::now();

        // 1. Even on a 30-day (>7d) window, a metadata-eligible KPI panel takes TierA!
        let kpi_30d = SearchRequest {
            query: "* | stats count() by class_uid".to_string(),
            time_range: TimeRangeInput::new(now - Duration::days(30), now),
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
        let ast = parse_query(&kpi_30d.query).unwrap();
        let (adm_lane, q_lane) =
            resolve_dashboard_panel_lanes(&nano, &kpi_30d, &ast, &ScopeSet::unrestricted(), None);
        assert_eq!(adm_lane, AdmissionLane::TierA);
        assert_eq!(q_lane, QueryLane::InteractiveTierA);

        // 2. Settled historical windows (>10m before now) use 3600s TTL; live windows stay 300s.
        assert_eq!(nano_panel_cache_ttl_secs(now - Duration::hours(2), now), 3600);
        assert_eq!(nano_panel_cache_ttl_secs(now - Duration::minutes(2), now), 300);

        // 3. Dynamic SQL quotas scale above legacy 512 MiB / 30s on large nanostore boxes.
        let big = nano_spool::sizing::resolve_auto_sized_config(
            nano_spool::sizing::ContainerResourceProfile {
                memory_bytes: 64 * 1024 * 1024 * 1024,
                memory_from_cgroup: true,
                effective_cpus: 16,
                cpus_from_cgroup: true,
            },
            |_| None,
        );
        let q_big = panel_sql_quota_for_sizing(&big);
        assert!(q_big.max_memory_mb > 512, "expected >512 MiB on 64 GiB node, got {}", q_big.max_memory_mb);
        assert!(q_big.timeout_secs >= 60);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wave3_review_fixes_cache_eligibility_denied_source_audit_and_413_mapping() {
        use chrono::{Duration, Utc};
        use nanosiem_core::audit::ClientContext;
        use nanosiem_core::auth::{ScopeSet, TokenClaims};
        use nanosiem_core::search::denied_source_audit::{
            with_scope, DeniedSourceAuditRecord, DeniedSourceAuditScope, DeniedSourceAuditSink,
        };
        use nanosiem_core::TimeRangeInput;
        use std::sync::{Arc, Mutex};
        use uuid::Uuid;

        struct RecordingSink(Mutex<Vec<DeniedSourceAuditRecord>>);
        impl DeniedSourceAuditSink for RecordingSink {
            fn submit(&self, record: DeniedSourceAuditRecord) {
                self.0.lock().unwrap().push(record);
            }
        }

        let actor_id = Uuid::now_v7();
        let mut auth = AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: "test".to_string(),
            aud: "test".to_string(),
            sub: actor_id,
            roles: vec!["analyst".to_string()],
            permissions: vec![
                permissions::DASHBOARDS_VIEW.to_string(),
                permissions::SEARCH_EXECUTE.to_string(),
            ],
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        });
        auth.denied_sources =
            ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());
        let scope = auth.effective_viewer_scope();
        let now = Utc::now();
        let tr = TimeRangeInput::new(now - Duration::hours(1), now);

        // 1. P1 #2: prepare_piped_panel_request marks deterministic queries cacheable and
        //    rejects earliest=-15m, | sample, random(), uuid(), now(), and denied-source probes.
        let clean = prepare_piped_panel_request(
            &auth,
            "* | stats count() by class_uid",
            None,
            tr.clone(),
            &scope,
            false,
        )
        .unwrap();
        assert!(clean.cache_eligible);

        for uncacheable in [
            "earliest=-15m * | stats count()",
            "* | sample 10",
            "* | eval r=random()",
            "* | eval u=uuid()",
            "* | eval t=now()",
            "source_type=hr_payroll | stats count()",
        ] {
            let prep = prepare_piped_panel_request(
                &auth,
                uncacheable,
                None,
                tr.clone(),
                &scope,
                false,
            )
            .unwrap();
            assert!(
                !prep.cache_eligible,
                "expected cache_eligible=false for `{uncacheable}`"
            );
        }

        // 2. P1 #3: observe_audit=true emits NAN-3222 denied-source probe audit record on API side.
        let sink = Arc::new(RecordingSink(Mutex::new(Vec::new())));
        let audit_scope = Arc::new(
            DeniedSourceAuditScope::new(
                actor_id,
                None,
                scope.deny_set(),
                "/api/dashboards/panel/query",
                Some("req-wave3"),
                ClientContext::default(),
                sink.clone(),
            )
            .expect("audit scope"),
        );
        with_scope(audit_scope, async {
            let prep = prepare_piped_panel_request(
                &auth,
                "source_type=hr_payroll | stats count()",
                None,
                tr.clone(),
                &scope,
                true,
            )
            .unwrap();
            assert!(!prep.cache_eligible);
        })
        .await;
        let records = sink.0.lock().unwrap();
        assert_eq!(records.len(), 1, "denied-source probe must emit NAN-3222 audit event");
        assert!(records[0].labels.iter().any(|l| l == "hr_payroll"));

        // 3. P2 #9: HTTP 413 from internal search proxy maps cleanly to 400 BadRequest (never 500).
        let err_413 = map_internal_dashboard_error(InternalDashboardPanelError {
            status: 413,
            code: "remote_error".to_string(),
            message: "payload too large".to_string(),
        });
        assert!(
            matches!(err_413, ApiError::BadRequest(_)),
            "413 must map to BadRequest, got {err_413:?}"
        );
    }

    #[tokio::test]
    async fn fable_p1_1_dashboard_proxy_falls_back_on_unstructured_401_403_404_405_and_propagates_structured_errors() {
        use axum::http::StatusCode;
        use axum::routing::post;
        use axum::{Json, Router};
        use chrono::{Duration, Utc};
        use nanosiem_core::search::admission::QueryPriority;
        use nanosiem_core::TimeRangeInput;
        use nanosiem_search::internal_dashboards::{
            InternalBatchDashboardPanelItem, InternalBatchDashboardPanelRequest,
            InternalDashboardPanelError, InternalDashboardPanelQueryRequest,
        };
        use nanosiem_search::internal_observability::InternalScopePayload;
        use uuid::Uuid;

        // 1. Direct unit checks on `classify_dashboard_proxy_error_response`:
        // Unstructured 401/403/404/405 (N-1 search auth/allowlist/fallback or token mismatch) => Fallback.
        for (status, body) in [
            (StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized","message":"Missing Authorization header"}"#),
            (StatusCode::UNAUTHORIZED, "unauthorized"),
            (StatusCode::FORBIDDEN, "IP not allowed"),
            (StatusCode::NOT_FOUND, "Not Found"),
            (StatusCode::METHOD_NOT_ALLOWED, ""),
        ] {
            let err = classify_dashboard_proxy_error_response(
                "/internal/dashboards/panel/query",
                status,
                body,
            );
            assert!(
                matches!(err, DashboardProxyError::Fallback(_)),
                "unstructured HTTP {status} ({body}) must trigger Fallback, got {err:?}"
            );
        }

        // Structured 400/403/429/503 from new `/internal/dashboards/*` => Remote.
        for (status, code, expect_variant) in [
            (StatusCode::BAD_REQUEST, "bad_request", "bad_request"),
            (StatusCode::FORBIDDEN, "forbidden", "forbidden"),
            (StatusCode::TOO_MANY_REQUESTS, "too_many_requests", "too_many_requests"),
            (StatusCode::SERVICE_UNAVAILABLE, "service_unavailable", "service_unavailable"),
            (StatusCode::SERVICE_UNAVAILABLE, "backpressure", "backpressure"),
        ] {
            let body = serde_json::to_string(&InternalDashboardPanelError {
                status: status.as_u16(),
                code: code.to_string(),
                message: format!("structured {code}"),
            })
            .unwrap();
            let err = classify_dashboard_proxy_error_response(
                "/internal/dashboards/panel/query",
                status,
                &body,
            );
            match err {
                DashboardProxyError::Remote(api_err) => {
                    let ok = match expect_variant {
                        "bad_request" => matches!(api_err, ApiError::BadRequest(_)),
                        "forbidden" => matches!(api_err, ApiError::Forbidden(_)),
                        "too_many_requests" => matches!(api_err, ApiError::TooManyRequests(_)),
                        "service_unavailable" => matches!(api_err, ApiError::ServiceUnavailable(_)),
                        "backpressure" => matches!(api_err, ApiError::Backpressure { .. }),
                        _ => false,
                    };
                    assert!(ok, "unexpected ApiError mapping for {code}: {api_err:?}");
                }
                DashboardProxyError::Fallback(reason) => {
                    panic!("structured {status}/{code} must propagate as Remote, got Fallback({reason})");
                }
            }
        }

        // 2. End-to-end HTTP checks on BOTH single-panel and batch proxies against simulated
        //    N-1 `nanosiem-search` returning unstructured 401/403/405 and structured 429/503.
        let now = Utc::now();
        let tr = TimeRangeInput::new(now - Duration::hours(1), now);
        let single_req = InternalDashboardPanelQueryRequest {
            is_sql: false,
            search_request: Some(nanosiem_core::SearchRequest {
                query: "* | stats count()".to_string(),
                time_range: tr.clone(),
                limit: Some(10),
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
            time_range: tr,
            limit: 10,
            scope: InternalScopePayload::default(),
            tenant_id: None,
            user_id: Uuid::now_v7(),
            principal: String::new(),
            priority: QueryPriority::Interactive,
            query_class: "human".to_string(),
            allow_identity_enrichment: false,
            bypass_cache: false,
        };
        let batch_req = InternalBatchDashboardPanelRequest {
            panels: vec![InternalBatchDashboardPanelItem {
                panel_id: "p1".to_string(),
                request: single_req.clone(),
            }],
        };

        for status in [
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::METHOD_NOT_ALLOWED,
        ] {
            let app = Router::new()
                .route(
                    "/internal/dashboards/panel/query",
                    post(move || async move { (status, "legacy N-1 search response") }),
                )
                .route(
                    "/internal/dashboards/panels/batch-query",
                    post(move || async move { (status, "legacy N-1 search response") }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            let base = format!("http://{addr}");

            let single_err = proxy_dashboard_panel_query(&base, "tok", &single_req)
                .await
                .expect_err("unstructured status must return error");
            assert!(
                matches!(single_err, DashboardProxyError::Fallback(_)),
                "single proxy HTTP {status} must return Fallback, got {single_err:?}"
            );

            let batch_err = proxy_dashboard_batch_panel_query(&base, "tok", &batch_req)
                .await
                .expect_err("unstructured status must return error");
            assert!(
                matches!(batch_err, DashboardProxyError::Fallback(_)),
                "batch proxy HTTP {status} must return Fallback, got {batch_err:?}"
            );

            handle.abort();
        }

        // Structured 429 and 503 MUST propagate as Remote on both endpoints.
        for (status, code) in [
            (StatusCode::TOO_MANY_REQUESTS, "too_many_requests"),
            (StatusCode::SERVICE_UNAVAILABLE, "service_unavailable"),
            (StatusCode::BAD_REQUEST, "bad_request"),
        ] {
            let err_payload = InternalDashboardPanelError {
                status: status.as_u16(),
                code: code.to_string(),
                message: format!("remote {code}"),
            };
            let single_payload = err_payload.clone();
            let batch_payload = err_payload;
            let app = Router::new()
                .route(
                    "/internal/dashboards/panel/query",
                    post(move || async move { (status, Json(single_payload.clone())) }),
                )
                .route(
                    "/internal/dashboards/panels/batch-query",
                    post(move || async move { (status, Json(batch_payload.clone())) }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            let base = format!("http://{addr}");

            let single_err = proxy_dashboard_panel_query(&base, "tok", &single_req)
                .await
                .expect_err("structured status must return error");
            assert!(
                matches!(single_err, DashboardProxyError::Remote(_)),
                "single proxy structured {status}/{code} must return Remote, got {single_err:?}"
            );

            let batch_err = proxy_dashboard_batch_panel_query(&base, "tok", &batch_req)
                .await
                .expect_err("structured status must return error");
            assert!(
                matches!(batch_err, DashboardProxyError::Remote(_)),
                "batch proxy structured {status}/{code} must return Remote, got {batch_err:?}"
            );

            handle.abort();
        }
    }

    #[tokio::test]
    async fn fable_r2_batch_proxy_fallback_vs_remote_isolation() {
        use super::super::types::BatchPanelQueryItem;
        use axum::http::StatusCode;
        use axum::routing::post;
        use axum::{Json, Router};
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::TokenClaims;
        use nanosiem_core::TimeRangeInput;
        use nanosiem_search::internal_dashboards::InternalDashboardPanelError;
        use nanosiem_search::NanoOcsfBackend;
        use std::sync::Arc;
        use uuid::Uuid;

        let dir = tempfile::tempdir().expect("tempdir");
        let now = Utc::now();
        let base_ms = (now - Duration::minutes(5)).timestamp_millis();
        let stid = deterministic_source_type_id("windows_sysmon");
        let make_rec = |offset_ms: i64, rand: u64| {
            let payload = serde_json::json!({
                "class_uid": 1007,
                "metadata": { "log_source": "windows_sysmon" },
                "device": { "hostname": "wkst-01" },
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(base_ms + offset_ms, 1007, 1, rand),
                event_time_ms: base_ms + offset_ms,
                ingest_time_ms: base_ms + offset_ms + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: "windows_sysmon".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };
        let coord = ManifestCoordinator::open(dir.path()).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("seg_1007.seg"),
            vec![make_rec(1_000, 1), make_rec(2_000, 2)],
            WriterConfig {
                segment_id: "seg_1007".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_1007.seg".to_string(), "l0"),
                None,
            )
            .unwrap();
        let nano = Arc::new(NanoOcsfBackend::open(dir.path()).unwrap());

        let auth = AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: "test".to_string(),
            aud: "test".to_string(),
            sub: Uuid::now_v7(),
            roles: vec!["admin".to_string()],
            permissions: vec![
                permissions::SEARCH_EXECUTE.to_string(),
                permissions::DASHBOARDS_VIEW.to_string(),
            ],
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        });
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(1));

        let make_batch_with_preresolved = || BatchPanelQueryRequest {
            panels: vec![
                // Resolved upfront on the API side (validation error slot in `final_slots[0]`)
                BatchPanelQueryItem {
                    panel_id: "p_preresolved".to_string(),
                    query: "* | invalid_pipe_cmd_xyz".to_string(),
                    query_mode: "piped".to_string(),
                    time_range: tr.clone(),
                    variables: None,
                    bypass_cache: Some(false),
                    dataset: None,
                },
                // Valid live panel queued into `pending_remote`
                BatchPanelQueryItem {
                    panel_id: "p_live".to_string(),
                    query: "class_uid=1007 | stats count()".to_string(),
                    query_mode: "piped".to_string(),
                    time_range: tr.clone(),
                    variables: None,
                    bypass_cache: Some(false),
                    dataset: None,
                },
            ],
        };

        // 1. `Fallback` arm (unstructured 401 from N-1 search): preserves `p_preresolved` AND
        //    executes `p_live` via bounded local `nano_ocsf` fallback!
        let fallback_app = Router::new().route(
            "/internal/dashboards/panels/batch-query",
            post(|| async { (StatusCode::UNAUTHORIZED, "unauthorized") }),
        );
        let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_handle = tokio::spawn(async move {
            let _ = axum::serve(fb_listener, fallback_app).await;
        });

        let fb_resp = execute_batch_via_multi_vm_proxy_with_deps(
            None,
            None,
            &auth,
            &nano,
            &format!("http://{fb_addr}"),
            "tok",
            make_batch_with_preresolved(),
            Instant::now(),
        )
        .await
        .expect("Fallback arm must succeed locally");
        assert_eq!(fb_resp.results.len(), 2);
        assert_eq!(fb_resp.results[0].panel_id, "p_preresolved");
        assert!(fb_resp.results[0].error.is_some());
        assert_eq!(fb_resp.results[1].panel_id, "p_live");
        let live_ok = fb_resp.results[1]
            .response
            .as_ref()
            .expect("Fallback arm must execute pending_remote locally");
        assert_eq!(live_ok.results[0]["count"], 2);
        fb_handle.abort();

        // 2. `Remote` arm WITH pre-resolved slot (structured 429 from overloaded search):
        //    MUST NOT execute locally on `nanosiem-api`! Preserves `p_preresolved` and stamps
        //    `p_live` with the 429 remote error so frontend P2-15 retries individually.
        let remote_429_app = Router::new().route(
            "/internal/dashboards/panels/batch-query",
            post(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(InternalDashboardPanelError {
                        status: 429,
                        code: "too_many_requests".to_string(),
                        message: "search admission saturated".to_string(),
                    }),
                )
            }),
        );
        let r429_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r429_addr = r429_listener.local_addr().unwrap();
        let r429_handle = tokio::spawn(async move {
            let _ = axum::serve(r429_listener, remote_429_app).await;
        });

        let r429_resp = execute_batch_via_multi_vm_proxy_with_deps(
            None,
            None,
            &auth,
            &nano,
            &format!("http://{r429_addr}"),
            "tok",
            make_batch_with_preresolved(),
            Instant::now(),
        )
        .await
        .expect("Remote arm with pre-resolved slots must preserve partial batch response");
        assert_eq!(r429_resp.results.len(), 2);
        assert_eq!(r429_resp.results[0].panel_id, "p_preresolved");
        assert!(r429_resp.results[0].error.is_some());
        assert_eq!(r429_resp.results[1].panel_id, "p_live");
        assert!(
            r429_resp.results[1].response.is_none(),
            "Remote arm MUST NOT fall back to local execution on nanosiem-api"
        );
        let p_live_err = r429_resp.results[1]
            .error
            .as_ref()
            .expect("pending_remote must carry per-panel 429 error");
        assert_eq!(p_live_err.status, 429);
        assert_eq!(p_live_err.code, "TOO_MANY_REQUESTS");

        // 3. `Remote` arm with ZERO pre-resolved slots (structured 429): propagates Err directly!
        let only_live_req = BatchPanelQueryRequest {
            panels: vec![BatchPanelQueryItem {
                panel_id: "p_live".to_string(),
                query: "class_uid=1007 | stats count()".to_string(),
                query_mode: "piped".to_string(),
                time_range: tr,
                variables: None,
                bypass_cache: Some(false),
                dataset: None,
            }],
        };
        let r429_err = execute_batch_via_multi_vm_proxy_with_deps(
            None,
            None,
            &auth,
            &nano,
            &format!("http://{r429_addr}"),
            "tok",
            only_live_req,
            Instant::now(),
        )
        .await
        .expect_err("Remote arm with no pre-resolved slots must propagate Err(Remote)");
        assert!(
            matches!(r429_err, ApiError::TooManyRequests(_)),
            "expected TooManyRequests, got {r429_err:?}"
        );
        r429_handle.abort();
    }

    #[tokio::test]
    async fn clickhouse_all_paths_apply_gdpr_tombstone_redaction_with_enclave_precedence() {
        use nanosiem_core::auth::TokenClaims;
        use nanosiem_core::search::external_executor::{
            global_gdpr_redaction_cache, with_gdpr_tenant, GdprTombstone,
        };
        use uuid::Uuid;

        let enclave_tenant = format!("nan-6253-enclave-{}", Uuid::now_v7());
        let role_tenant = format!("nan-6253-role-{}", Uuid::now_v7());
        let other_tenant = format!("nan-6253-other-{}", Uuid::now_v7());
        let subject = "erased.analyst@example.test";

        global_gdpr_redaction_cache().record_active_tombstone(GdprTombstone {
            tenant_id: enclave_tenant.clone(),
            subject_identifier: subject.to_string(),
            subject_hash: None,
            subject_type: "email".to_string(),
            request_id: Uuid::now_v7(),
        });

        let make_response = || SearchResponse {
            results: vec![serde_json::json!({
                "actor": { "user": { "email_addr": subject } },
                "message": format!("login failed for {subject}"),
            })],
            total_count: 1,
            execution_time_ms: 12,
            server_wall_ms: None,
            queue_wait_ms: None,
            fields: vec![],
            generated_sql: None,
            histogram: None,
            warnings: None,
            cost_score: None,
            display_type: None,
            column_order: None,
            truncated: false,
            deep_scan: None,
        };

        // Enclave-pinned tenant MUST override a conflicting `tenant:<role>` JWT claim.
        let auth = AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: "test".to_string(),
            aud: "test".to_string(),
            sub: Uuid::now_v7(),
            roles: vec![format!("tenant:{role_tenant}")],
            permissions: vec![
                permissions::DASHBOARDS_VIEW.to_string(),
                permissions::SEARCH_EXECUTE.to_string(),
                permissions::SEARCH_SQL.to_string(),
            ],
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        });

        let effective = with_gdpr_tenant(enclave_tenant.clone(), async {
            auth.effective_tenant_id()
        })
        .await;
        assert_eq!(
            effective, enclave_tenant,
            "Hosted MSSP Enclave tenant must win over JWT tenant:<id> role claim"
        );

        // 1. ClickHouse piped cache HIT -> redacted
        let mut cache_written = false;
        let (hit_resp, hit_cached, hit_age) = execute_clickhouse_piped_panel_with_cache(
            true,
            false,
            &effective,
            || async { Some((make_response(), Some(17))) },
            || async { panic!("live query must not run on cache hit") },
            |_| {
                cache_written = true;
            },
        )
        .await
        .expect("cache hit succeeds");
        assert!(hit_cached);
        assert_eq!(hit_age, Some(17));
        assert!(!cache_written);
        assert!(
            !serde_json::to_string(&hit_resp.results)
                .unwrap()
                .contains(subject),
            "ClickHouse cache hit must redact active GDPR tombstone PII"
        );

        // 2. ClickHouse piped cache MISS -> redacted BEFORE writing to Valkey
        let mut cached_payload: Option<String> = None;
        let (miss_resp, miss_cached, miss_age) = execute_clickhouse_piped_panel_with_cache(
            true,
            false,
            &effective,
            || async { None },
            || async { Ok(make_response()) },
            |resp| {
                cached_payload = Some(serde_json::to_string(&resp.results).unwrap());
            },
        )
        .await
        .expect("cache miss succeeds");
        assert!(!miss_cached);
        assert_eq!(miss_age, None);
        assert!(
            !serde_json::to_string(&miss_resp.results)
                .unwrap()
                .contains(subject),
            "ClickHouse cache miss must redact returned response"
        );
        let written_miss = cached_payload.expect("cache miss must populate cache");
        assert!(
            !written_miss.contains(subject),
            "ClickHouse cache miss must redact BEFORE writing to Valkey, wrote: {written_miss}"
        );

        // 3. ClickHouse piped bypass_cache = true -> skips cache read, redacts BEFORE Valkey write
        let mut bypass_payload: Option<String> = None;
        let (bypass_resp, bypass_cached, _) = execute_clickhouse_piped_panel_with_cache(
            true,
            true,
            &effective,
            || async { panic!("bypass_cache=true must skip cache read") },
            || async { Ok(make_response()) },
            |resp| {
                bypass_payload = Some(serde_json::to_string(&resp.results).unwrap());
            },
        )
        .await
        .expect("bypass succeeds");
        assert!(!bypass_cached);
        assert!(
            !serde_json::to_string(&bypass_resp.results)
                .unwrap()
                .contains(subject),
            "ClickHouse bypass_cache must redact returned response"
        );
        let written_bypass = bypass_payload.expect("bypass_cache must repopulate cache");
        assert!(
            !written_bypass.contains(subject),
            "ClickHouse bypass_cache must redact BEFORE writing to Valkey, wrote: {written_bypass}"
        );

        // 4. ClickHouse piped panel_cache == None -> redacts live response without writing cache
        let mut uncached_written = false;
        let (nocache_resp, nocache_cached, _) = execute_clickhouse_piped_panel_with_cache(
            false,
            false,
            &effective,
            || async { panic!("panel_cache == None must skip cache read") },
            || async { Ok(make_response()) },
            |_| {
                uncached_written = true;
            },
        )
        .await
        .expect("uncached succeeds");
        assert!(!nocache_cached);
        assert!(!uncached_written);
        assert!(
            !serde_json::to_string(&nocache_resp.results)
                .unwrap()
                .contains(subject),
            "ClickHouse panel_cache == None must redact returned response"
        );

        // 5. ClickHouse SQL path -> redacts response for effective tenant
        let mut sql_resp = make_response();
        redact_clickhouse_panel_response(&mut sql_resp, &effective).await;
        assert!(
            !serde_json::to_string(&sql_resp.results)
                .unwrap()
                .contains(subject),
            "ClickHouse SQL path must redact active GDPR tombstone PII"
        );

        // 6. Unrelated tenant without a tombstone is unaffected
        let mut other_resp = make_response();
        redact_clickhouse_panel_response(&mut other_resp, &other_tenant).await;
        assert!(
            serde_json::to_string(&other_resp.results)
                .unwrap()
                .contains(subject),
            "unrelated tenant must not be redacted by another tenant's tombstone"
        );
    }

    /// NAN-6308: both ways the API runs a SQL panel itself, under the viewer's scope.
    #[tokio::test]
    async fn sql_panels_withhold_findings_from_users_of_one_tenant() {
        use crate::findings_sql_fixture as fx;
        use chrono::{Duration, Utc};
        use std::sync::Arc;
        use uuid::Uuid;
        if !fx::in_enclave_process(concat!(
            module_path!(),
            "::sql_panels_withhold_findings_from_users_of_one_tenant"
        )) {
            return;
        }
        let dir = fx::store();
        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let now = Utc::now();
        let range = nanosiem_core::TimeRangeInput::new(
            now - Duration::hours(1),
            now + Duration::minutes(5),
        );
        for (who, tenant, reads) in fx::CALLERS {
            let auth = AuthContext::from_jwt(nanosiem_core::auth::TokenClaims {
                sid: None,
                iss: "nanosiem".to_string(),
                aud: "nanosiem".to_string(),
                sub: Uuid::now_v7(),
                roles: fx::roles(tenant),
                permissions: [
                    permissions::DASHBOARDS_VIEW,
                    permissions::SEARCH_SQL,
                    permissions::DETECTIONS_VIEW,
                ]
                .map(str::to_string)
                .to_vec(),
                exp: i64::MAX,
                iat: 0,
                jti: Uuid::now_v7(),
                purpose: "access".to_string(),
            });
            for (sql, named, seen) in [
                (fx::NAMED, true, reads),
                (fx::UNNAMED[0], false, reads),
                (fx::UNNAMED[1], false, reads),
                (fx::LOGS, false, true),
            ] {
                let panel = execute_sql_panel_nano_ocsf(
                    &nano,
                    &auth,
                    sql,
                    &range,
                    &auth.effective_viewer_scope(),
                )
                .await
                .map(|(resp, _)| resp.results);
                let batch = execute_single_panel_local_nano_fallback_with_deps(
                    None,
                    None,
                    &auth,
                    &nano,
                    PanelQueryRequest {
                        query: sql.to_string(),
                        query_mode: "sql".to_string(),
                        time_range: range.clone(),
                        variables: None,
                        bypass_cache: None,
                        dataset: None,
                    },
                )
                .await
                .map(|resp| resp.results);
                for result in [panel, batch] {
                    if named && !reads {
                        let Err(ApiError::Forbidden(message)) = result else {
                            panic!("{who} {sql}: {result:?}");
                        };
                        assert!(message.contains(fx::TENANT_REFUSAL), "{message}");
                    } else {
                        let rows = result.unwrap_or_else(|e| panic!("{who} {sql}: {e:?}"));
                        assert_eq!(rows[0]["cnt"].as_i64().unwrap() > 0, seen, "{who} {sql}");
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
