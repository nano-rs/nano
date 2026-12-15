// SPDX-License-Identifier: AGPL-3.0-or-later

//! Panel query execution and variable substitution helpers

use axum::{extract::State, Extension, Json};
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
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

use super::types::{PanelQueryRequest, PanelQueryResponse};
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// Hard row cap for panel queries (both arms). A result that hits this cap when
/// more rows matched is flagged `truncated` in the response (DSH40).
const PANEL_ROW_LIMIT: usize = 10_000;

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

    let is_sql = request.query_mode.as_str() == "sql";

    // DSH19 + Carbon-90 P0: substitution escapes per target language and caps expanded
    // length to prevent quadratic variable-expansion OOM DoS.
    let query = substitute_variables(&request.query, &request.variables, is_sql)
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
        ensure_permission(&auth, permissions::SEARCH_SQL)?;

        // Raw SQL is neither cached nor routed through admission control here.
        if let Some(ref nano) = state.nano_ocsf {
            let (resp, sql_truncated) = execute_sql_panel_nano_ocsf(
                nano,
                &auth,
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
            if !allow_enrichment_views
                && matches!(
                    nanosiem_search::nano_ocsf::agentlane::sql_references_entity_directory(&query),
                    Ok(true)
                )
            {
                return Err(ApiError::Forbidden(
                    "Permission 'enrichments:view' is required to query entity_directory_leases or entity_directory_sensors"
                        .to_string(),
                ));
            }
            let sql_request = nanosiem_core::RawSqlRequest {
                sql: query,
                time_range: request.time_range,
                limit: Some(PANEL_ROW_LIMIT),
                offset: None,
            };
            (
                nanosiem_core::reports::service::with_enrichment_views_access(
                    allow_enrichment_views,
                    state
                        .user_search_service
                        .search_sql(sql_request, &sql_scope, audit_access),
                )
                .await?,
                false,
                None,
                false,
            )
        }
    } else {
        // DSH1: the piped arm previously ran with only `dashboards:view`.
        // Require `search:execute` (the canonical piped-search permission) in
        // addition, matching the retro/search paths.
        ensure_permission(&auth, permissions::SEARCH_EXECUTE)?;

        // NAN-5612: resolve a leading `dataset=<name>` token (how a stored panel
        // targets signals / risk / spans / metrics) and run the dataset
        // permission check BEFORE the result-cache lookup below, so a cached
        // signals result is never served to a viewer without detections:view.
        // The service runs the same check again on execution.
        let (query, dataset) = nanosiem_core::search::query_processing::resolve_dataset_selector(
            &query,
            request.dataset.as_deref(),
        )?;
        nanosiem_core::search::service::check_dataset_access(&scope, dataset.as_deref(), &query)?;

        // NAN-1799: the piped audit + per-source gate is applied by the service,
        // which injects the composed deny-set (`&scope`) into the query AST. The
        // handler no longer runs its own `enforce_non_audit_query` rewrite — the
        // deny-set threaded through `search_with_admission` below covers it.

        // Default to piped query mode.
        //
        // NAN-701: All four hardcoded flags below were wrong.
        //   - skip_histogram=false fired an unused histogram subquery per panel.
        //   - skip_field_stats=false fired an unused field-stats subquery per panel.
        //   - use_cache=false disabled CH server-side query cache, forcing
        //     re-execution on every dashboard refresh.
        //   - async_mode=false bypassed admission control (the gate lives in
        //     the search handler's async branch). Fixed by routing through
        //     `search_with_admission`, which gates the sync path too.
        let search_request = SearchRequest {
            query,
            time_range: request.time_range,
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
        };

        // NAN-708: parse once, then (a) reject surface-bound commands
        // that have dedicated nanosiem UIs (tree/asset/cloud/ai/lateral/funnel)
        // and produce shape-incompatible output for generic panels, and
        // (b) classify cost so cheap panels jump the admission queue
        // ahead of expensive ones (prevalence, lookup, wide time). The
        // admission heap is priority-aware, so under load the dashboard
        // fills in cheap-to-expensive instead of every panel spinning
        // together. Detection rules bypass admission entirely and are
        // unaffected.
        let parsed = parse_query(&search_request.query)
            .map_err(|e| ApiError::ParseError(format!("{}", e)))?;
        if let Err(blocked) = validate_panel_query_commands(&parsed) {
            return Err(ApiError::ValidationError(format!(
                "The `| {}` command isn't supported in dashboard panels — {}.",
                blocked.keyword(),
                blocked.redirect_hint()
            )));
        }
        // NAN-712: reject `| prevalence` panels when the resolved query
        // has zero narrowing — `*`-defaulted variables turn dashboards
        // into "scan everything for rarity," the worst-case shape that
        // pinned saturn even with NAN-701..709 in place. The frontend
        // recognizes the UNSCOPED_PREVALENCE error code and renders a
        // panel-level "Apply a filter to load this panel" empty state
        // instead of a generic error banner.
        if let Err(wildcard_fields) = validate_panel_query_unscoped_prevalence(&parsed) {
            return Err(ApiError::UnscopedPrevalence(wildcard_fields));
        }
        let priority = classify_query_cost(&parsed, &search_request.time_range);

        let bypass = request.bypass_cache.unwrap_or(false);
        let caller_tenant = auth.explicit_tenant_id();
        let allow_enrichment_views = auth.has_permission(permissions::ENRICHMENTS_VIEW);
        let uses_identity_pipe = query_uses_resolve_identity(&parsed);
        let (resp, cached, age) = if let Some(ref nano) = state.nano_ocsf {
            let scoped_nano = nano
                .for_tenant(caller_tenant.clone())
                .with_identity_enrichment(allow_enrichment_views);
            let panel_cache = if uses_identity_pipe {
                None
            } else {
                state.search_result_cache.as_ref()
            };
            execute_piped_panel_nano_ocsf(
                &scoped_nano,
                &search_request,
                &scope,
                caller_tenant.as_deref(),
                allow_enrichment_views,
                panel_cache,
                state.user_search_service.admission_controller(),
                auth.claims.sub,
                priority,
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

            let panel_cache = if uses_identity_pipe {
                None
            } else {
                state.search_result_cache.as_ref()
            };
            let cache_key = dashboard_panel_cache_key(
                &search_request,
                &scope,
                caller_tenant.as_deref(),
                allow_enrichment_views,
            );
            match panel_cache {
                Some(cache) if !bypass => match cache.get_cached::<SearchResponse>(&cache_key).await {
                    Some(hit) => {
                        let age = cache.age_secs(&cache_key).await;
                        (hit, true, age)
                    }
                    None => {
                        let resp = run(search_request.clone()).await?;
                        spawn_cache_set(cache, cache_key, &resp);
                        (resp, false, None)
                    }
                },
                Some(cache) => {
                    // Bypass: recompute live and repopulate the cache for the next
                    // caller (mirrors the search handler's cache-bypass refresh).
                    let resp = run(search_request.clone()).await?;
                    spawn_cache_set(cache, cache_key, &resp);
                    (resp, false, None)
                }
                None => (run(search_request).await?, false, None),
            }
        };
        (resp, cached, age, false)
    };

    // DSH40: a result is truncated only when it hits the hard row cap AND more
    // rows matched (or when the nanostore DuckDB SQL sandbox hit its scan/row cap).
    // Aggregations that return fewer rows than the underlying record count are NOT truncated.
    let shown = response.results.len();
    let truncated =
        extra_truncated || (shown == PANEL_ROW_LIMIT && response.total_count > shown as u64);

    Ok(Json(PanelQueryResponse {
        results: response.results,
        // DSH53: forward column_order so numeric group-by columns render as
        // labels, not values, on the client.
        column_order: response.column_order,
        total_count: response.total_count,
        execution_time_ms: response.execution_time_ms,
        truncated,
        cached,
        cache_age_secs,
    }))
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
/// Clamps `max_memory_mb`, `max_scan_rows`, per-principal concurrency, and global concurrency
/// to the container's cgroup/host sizing (`nano_spool::sizing`, Carbon #480 #1).
fn panel_sql_executor() -> &'static nanosiem_search::nano_ocsf::agentlane::AgentLaneExecutor {
    static EXECUTOR: OnceLock<nanosiem_search::nano_ocsf::agentlane::AgentLaneExecutor> =
        OnceLock::new();
    EXECUTOR.get_or_init(|| {
        let sizing = nano_spool::sizing::resolve_current_auto_sized_config();
        let quota = nanosiem_search::nano_ocsf::agentlane::AgentLaneQuota::custom(
            16,
            600,
            PANEL_ROW_LIMIT,
            30,
            512,
        )
        .clamped_to_sizing(&sizing);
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

/// Map `AgentLaneError` from nanostore DuckDB SQL execution onto `ApiError`.
fn map_agentlane_sql_error(err: nanosiem_search::nano_ocsf::agentlane::AgentLaneError) -> ApiError {
    use nanosiem_search::nano_ocsf::agentlane::AgentLaneError;
    match err {
        AgentLaneError::SqlRejected(msg) | AgentLaneError::BadRequest(msg) => {
            ApiError::SqlValidationError(msg)
        }
        AgentLaneError::RateLimited { .. } | AgentLaneError::PoolBusy { .. } => {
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

/// Execute a read-only DuckDB SQL dashboard panel directly against `NanoOcsfBackend`
/// (zero ClickHouse), enforcing identical security guards to `nanosiem-search`'s
/// `POST /api/search/sql`:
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
    use nanosiem_search::nano_ocsf::agentlane::{
        sql_references_detection_finding, sql_references_entity_directory, AgentLaneSqlRequest,
    };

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

    if scope.signals_denied()
        && matches!(sql_references_detection_finding(&cleaned_sql), Ok(true))
    {
        return Err(ApiError::Forbidden(
            "Permission 'detections:view' is required to query ocsf_detection_finding".to_string(),
        ));
    }

    let allow_enrichment_views = auth.has_permission(permissions::ENRICHMENTS_VIEW);
    if !allow_enrichment_views
        && matches!(sql_references_entity_directory(&cleaned_sql), Ok(true))
    {
        return Err(ApiError::Forbidden(
            "Permission 'enrichments:view' is required to query entity_directory_leases or entity_directory_sensors"
                .to_string(),
        ));
    }

    let caller_tenant = auth.explicit_tenant_id();
    let scoped_nano = nano
        .for_tenant(caller_tenant.clone())
        .with_identity_enrichment(allow_enrichment_views);
    let principal = format!("dashboard-sql:{}", auth.source_scope_principal());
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

    let total_count = sql_resp.rows.len() as u64;
    let sql_truncated = sql_resp.truncated;
    let results: Vec<serde_json::Value> = sql_resp
        .rows
        .into_iter()
        .take(PANEL_ROW_LIMIT)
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
        truncated: sql_resp.truncated,
    };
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

/// Execute a single live piped dashboard panel query against `NanoOcsfBackend` under per-user
/// admission control (`SEARCH_PER_USER_LIMIT`) AND a cooperative `AgentLaneCancelToken` +
/// `CancelTokenDropGuard` so tab close / dashboard refresh / timeout cancels in-flight scans
/// immediately instead of leaking zombie DuckDB workers (Carbon #480 #3).
async fn run_live_piped_panel_nano_ocsf(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    search_request: &SearchRequest,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
    admission: Option<&std::sync::Arc<nanosiem_core::search::AdmissionController>>,
    user_id: uuid::Uuid,
    priority: nanosiem_core::search::QueryPriority,
) -> Result<SearchResponse, ApiError> {
    let _adm_permit = if let Some(controller) = admission {
        let adm_id = format!("dashboard-panel-{}", uuid::Uuid::now_v7());
        Some(
            controller
                .acquire(&adm_id, user_id, priority)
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
    let mut resp = nano
        .execute_search_with_cancel_and_tenant(search_request, scope, Some(cancel), tenant_id)
        .await
        .map_err(map_nano_search_error)?;
    drop_cancel.disarm();
    nanosiem_core::search::external_executor::redact_search_response_for_tenant(&mut resp, tenant_id)
        .await;
    Ok(resp)
}

/// Execute a piped dashboard panel query directly against `NanoOcsfBackend`
/// (zero ClickHouse), honoring the caller's `ScopeSet`, tenant boundary, per-user admission,
/// request cancellation, GDPR redaction, and optional result cache.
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
    let cache_key = dashboard_panel_cache_key(
        search_request,
        scope,
        tenant_id,
        allow_identity_enrichment,
    );
    match cache {
        Some(cache) if !bypass => match cache.get_cached::<SearchResponse>(&cache_key).await {
            Some(mut hit) => {
                // Carbon-14 P0-3: apply active GDPR tombstones on cached dashboard hits.
                nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                    &mut hit,
                    tenant_id,
                )
                .await;
                let age = cache.age_secs(&cache_key).await;
                Ok((hit, true, age))
            }
            None => {
                let resp = run_live_piped_panel_nano_ocsf(
                    nano,
                    search_request,
                    scope,
                    tenant_id,
                    admission,
                    user_id,
                    priority,
                )
                .await?;
                spawn_cache_set(cache, cache_key, &resp);
                Ok((resp, false, None))
            }
        },
        Some(cache) => {
            let resp = run_live_piped_panel_nano_ocsf(
                nano,
                search_request,
                scope,
                tenant_id,
                admission,
                user_id,
                priority,
            )
            .await?;
            spawn_cache_set(cache, cache_key, &resp);
            Ok((resp, false, None))
        }
        None => {
            let resp = run_live_piped_panel_nano_ocsf(
                nano,
                search_request,
                scope,
                tenant_id,
                admission,
                user_id,
                priority,
            )
            .await?;
            Ok((resp, false, None))
        }
    }
}

/// Populate the result cache in the background — mirrors
/// `SearchResultCache::execute_or_cache`'s fire-and-forget SET so the caller
/// isn't blocked on the Redis write (DSH8).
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

/// Substitute `$name` variables in a query string.
///
/// DSH18: a single left-to-right regex pass (`$([A-Za-z_][A-Za-z0-9_]*)`) with
/// a map lookup — NOT the previous per-entry `str::replace` over
/// nondeterministic HashMap order, which (a) shadowed prefixed identifiers
/// (`$host` clobbering `$host_group`) and (b) re-scanned the accumulated
/// string, so a value that happened to contain `$othervar` was substituted
/// again. Only **defined** names are substituted; an unknown `$token` is left
/// intact (matching prior server behavior and avoiding silent corruption).
///
/// DSH19: values are escaped per target language.
/// - SQL arm: SQL-escape (`''` doubling + backslash) exactly as before; the SQL
///   author supplies the surrounding quotes (`col = '$var'`).
/// - Piped (nPL) arm: nPL has NO backslash escaping (NAN-1157) and no `''`
///   convention. A bare `field=$var` is wrapped in double quotes so multi-word
///   / special-char values stay a single term; a `$var` already sitting inside
///   a quoted literal (preceded by `"` or `'`) is inserted un-wrapped. In both
///   cases the active quote char is STRIPPED from the value (not backslashed),
///   since nPL can't represent an escaped quote.
const MAX_EXPANDED_PANEL_QUERY_BYTES: usize = 128 * 1024;

fn substitute_variables(
    query: &str,
    variables: &Option<HashMap<String, String>>,
    is_sql: bool,
) -> Result<String, &'static str> {
    if query.len() > MAX_EXPANDED_PANEL_QUERY_BYTES {
        return Err("Panel query exceeds maximum allowed size");
    }
    let vars = match variables {
        Some(v) => v,
        None => return Ok(query.to_string()),
    };

    static VAR_RE: OnceLock<Regex> = OnceLock::new();
    let re = VAR_RE.get_or_init(|| Regex::new(r"\$([A-Za-z_][A-Za-z0-9_]*)").unwrap());

    let mut out = String::with_capacity(query.len().min(MAX_EXPANDED_PANEL_QUERY_BYTES));
    let mut last = 0;
    for caps in re.captures_iter(query) {
        let whole = caps.get(0).unwrap();
        let name = &caps[1];
        let value = match vars.get(name) {
            Some(v) => v,
            // Leave undefined `$token` intact (do not advance `last`, so the
            // literal text is preserved by the next append / the tail append).
            None => continue,
        };

        let prefix = &query[last..whole.start()];
        let rendered = if is_sql {
            escape_sql_value(value)
        } else {
            format_piped_value(value, query[..whole.start()].chars().next_back())
        };
        if out.len().saturating_add(prefix.len()).saturating_add(rendered.len())
            > MAX_EXPANDED_PANEL_QUERY_BYTES
        {
            return Err("Expanded panel query exceeds maximum allowed size");
        }
        out.push_str(prefix);
        out.push_str(&rendered);
        last = whole.end();
    }
    let tail = &query[last..];
    if out.len().saturating_add(tail.len()) > MAX_EXPANDED_PANEL_QUERY_BYTES {
        return Err("Expanded panel query exceeds maximum allowed size");
    }
    out.push_str(tail);
    Ok(out)
}

/// Format a substituted value for the piped (nPL) arm (DSH19). `preceding` is
/// the char immediately before the `$token`; when it's a quote the token is
/// inside a string literal, so the value is inserted without adding new quotes.
/// nPL has no backslash escaping, so the active quote char is stripped.
fn format_piped_value(value: &str, preceding: Option<char>) -> String {
    match preceding {
        Some(q @ ('"' | '\'')) => value.replace(q, ""),
        _ => format!("\"{}\"", value.replace('"', "")),
    }
}

/// Escape a value for safe SQL interpolation.
/// Escapes single quotes by doubling them, and escapes backslashes.
fn escape_sql_value(value: &str) -> String {
    nanosiem_core::sql_hygiene::escape_sql_string(value)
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

    #[test]
    fn test_substitute_variables_piped_quotes_and_isolates() {
        let query = "source_type = $source AND severity = $level";
        let mut vars = HashMap::new();
        vars.insert("source".to_string(), "apache".to_string());
        vars.insert("level".to_string(), "error".to_string());

        // Piped arm quote-wraps bare values so multi-word / special-char values
        // stay a single term (DSH4/DSH19).
        let result = substitute_variables(query, &Some(vars), false).unwrap();
        assert_eq!(result, "source_type = \"apache\" AND severity = \"error\"");
    }

    #[test]
    fn test_substitute_variables_sql_escapes_only() {
        let query = "source_type = '$source'";
        let mut vars = HashMap::new();
        vars.insert("source".to_string(), "O'Brien".to_string());

        // SQL arm doubles single quotes; the author supplies the quotes.
        let result = substitute_variables(query, &Some(vars), true).unwrap();
        assert_eq!(result, "source_type = 'O''Brien'");
    }

    #[test]
    fn test_substitute_variables_no_vars() {
        let query = "source_type = apache";
        let result = substitute_variables(query, &None, false).unwrap();
        assert_eq!(result, "source_type = apache");
    }

    #[test]
    fn test_substitute_variables_missing_var_left_intact() {
        let query = "source_type = $source AND severity = $level";
        let mut vars = HashMap::new();
        vars.insert("source".to_string(), "apache".to_string());
        // $level is not provided, should remain as-is.

        let result = substitute_variables(query, &Some(vars), false).unwrap();
        assert_eq!(result, "source_type = \"apache\" AND severity = $level");
    }

    #[test]
    fn test_substitute_variables_prefix_shadowing() {
        // DSH18: `$host` must not clobber `$host_group`, regardless of map order.
        let query = "src_host=$host AND group=$host_group";
        let mut vars = HashMap::new();
        vars.insert("host".to_string(), "web1".to_string());
        vars.insert("host_group".to_string(), "prod".to_string());

        let result = substitute_variables(query, &Some(vars), false).unwrap();
        assert_eq!(result, "src_host=\"web1\" AND group=\"prod\"");
    }

    #[test]
    fn test_substitute_variables_piped_no_backslash_escape() {
        // DSH19: nPL keeps backslashes literal; the value is quote-wrapped, and
        // embedded double quotes are stripped (not backslash-escaped).
        let query = "file_path=$path";
        let mut vars = HashMap::new();
        vars.insert("path".to_string(), r#"C:\Windows\a"b"#.to_string());

        let result = substitute_variables(query, &Some(vars), false).unwrap();
        assert_eq!(result, r#"file_path="C:\Windows\ab""#);
    }

    #[test]
    fn test_substitute_variables_piped_inside_quotes() {
        // A `$var` already inside a quoted literal is inserted un-wrapped, with
        // the active quote char stripped.
        let query = "user=\"$user\"";
        let mut vars = HashMap::new();
        vars.insert("user".to_string(), "John \"JD\" Smith".to_string());

        let result = substitute_variables(query, &Some(vars), false).unwrap();
        assert_eq!(result, "user=\"John JD Smith\"");
    }

    #[test]
    fn test_substitute_variables_rejects_quadratic_expansion_bomb() {
        let query = "$a ".repeat(200);
        let mut vars = HashMap::new();
        vars.insert("a".to_string(), "x".repeat(2000));
        assert!(substitute_variables(&query, &Some(vars), false).is_err());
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
        let now = Utc::now();
        let search_req = SearchRequest {
            query: "* | stats count()".to_string(),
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
        };
        let err = run_live_piped_panel_nano_ocsf(
            &nano,
            &search_req,
            &ScopeSet::unrestricted(),
            None,
            Some(&admission),
            user_id,
            nanosiem_core::search::QueryPriority::Interactive,
        )
        .await
        .expect_err("saturated per-user admission must reject piped dashboard panel");
        assert!(
            matches!(err, ApiError::TooManyRequests(_)),
            "expected TooManyRequests, got {err:?}"
        );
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
        };
        let scope = ScopeSet::unrestricted();
        let key_priv = dashboard_panel_cache_key(&req, &scope, Some("tenant_a"), true);
        let key_unpriv = dashboard_panel_cache_key(&req, &scope, Some("tenant_a"), false);
        assert_ne!(
            key_priv, key_unpriv,
            "R2-7: dashboard panel cache key must separate allow_identity_enrichment=true vs false"
        );
    }
}
