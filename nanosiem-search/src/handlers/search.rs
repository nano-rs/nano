// SPDX-License-Identifier: AGPL-3.0-or-later

//! Search endpoints: execute, cancel, explain, fetch log, prevalence, field stats.

use axum::{
    Json,
    extract::{Path, State},
};
use nanosiem_core::{
    PrevalenceScatterData, RawSqlRequest, SearchRequest, SearchResponse, TimeRangeInput,
    auth::permissions,
    search::FieldValueInfo,
};
use serde::{Deserialize, Serialize};
use std::time::Instant;

use super::{SearchResultResponse, require_search_execute};
use crate::error::ErrorResponse;
use crate::{SearchState, error::SearchError, metrics::record_search_query};

/// Reserve `request_id` for the CREDENTIAL that is starting the query.
///
/// NAN-2100: the reserved identity is
/// [`AuthContext::credential_principal_id`](crate::AuthContext::credential_principal_id)
/// — the api-key id for api-key auth, the user id for an interactive session.
/// `cancel_search` compares the same accessor, so one credential can never
/// cancel another's search merely because they share a human owner. Read it
/// through the accessor rather than `claims.sub`: this service's `claims.sub`
/// happens to already be the key id (NAN-2043), but `nanosiem-api-lib`'s
/// `AuthContext` sets it to the key's OWNER, and this boundary must not depend
/// on which convention a given context uses.
pub(crate) async fn reserve_query_owner(
    state: &SearchState,
    request_id: String,
    principal_id: uuid::Uuid,
) -> Result<(), SearchError> {
    // NAN-5723: cancel authorizes on this raw id and then kills its derived
    // companion ids, so refuse an id that could share a derived id with
    // another principal's search (e.g. `job-count` vs `job`).
    nanosiem_core::search::companion_query_id::validate_client_request_id(&request_id)
        .map_err(|e| SearchError::BadRequest(e.to_string()))?;
    let in_use = || SearchError::BadRequest("request_id is already in use".to_string());
    match state.reserve_query_owner(&request_id, principal_id).await {
        // NAN-2100: the LOCAL reservation is authoritative on its own in a
        // single-instance deployment (no shared registry) and whenever the
        // shared one is degraded, so its conflict verdict must be honored in
        // both arms — not just Redis's. Reserving over another credential's
        // in-flight id would let that credential cancel this query.
        Ok(true) => {
            if state
                .search
                .query_tracker()
                .reserve_request(request_id, principal_id)
            {
                Ok(())
            } else {
                Err(in_use())
            }
        }
        Ok(false) => Err(in_use()),
        Err(error) => {
            tracing::warn!(%error, %request_id, "Shared query ownership unavailable; using local ownership");
            if state
                .search
                .query_tracker()
                .reserve_request(request_id, principal_id)
            {
                Ok(())
            } else {
                Err(in_use())
            }
        }
    }
}

/// Compose the caller's EFFECTIVE source-scope deny-set (NAN-1799).
///
/// The per-user `denied_sources` resolved by the middleware (fail-closed —
/// a resolver outage 503s the request before it reaches any handler) is
/// unioned with the `audit` source unless the caller holds `audit:view`.
/// An empty result is the unrestricted scope, which generates byte-identical
/// SQL to the pre-scoping behavior for audit-view admins.
///
/// This REPLACES the old handler-level `enforce_non_audit_query` rewrite of
/// the nPL text: the `SearchService` now injects the exclusion from the
/// `ScopeSet` itself on every nPL path, so handlers pass the composed scope
/// instead of pre-mangling `request.query`. The same composed scope MUST be
/// folded into every cache key (see `cache.rs`) — the scope changes the
/// executed SQL, so it is part of result identity.
///
/// NAN-2219: delegates to `nanosiem_core::auth::compose_viewer_scope`, the ONE
/// definition, shared with `nanosiem-api`'s
/// `AuthContext::effective_viewer_scope` so the two request surfaces cannot
/// drift. The returned scope carries BOTH halves: `deny_set()` (live rows,
/// audit gate included — byte-identical to the previous inline composition) and
/// `artifact_deny_set()` (per-source RBAC only), which is what the prevalence
/// provenance gates behind `| prevalence` read.
pub(crate) fn effective_scope(auth: &crate::AuthContext) -> nanosiem_core::auth::ScopeSet {
    nanosiem_core::auth::compose_viewer_scope(
        &auth.denied_sources,
        // P0-3: agent credentials (`agent_lane = true` or Desktop agent keys) NEVER see `audit`
        // rows on ANY search or companion endpoint, even if `audit:view` were ever attached.
        !auth.agent_credential && auth.claims.has_permission(permissions::AUDIT_VIEW),
    )
    // NAN-5612: same flag as `AuthContext::effective_viewer_scope`.
    .with_signals_denied(!auth.claims.has_permission(permissions::DETECTIONS_VIEW))
    // Fable rc15 P2-1: `dataset=risk` applies this tenant's watchlist weights,
    // exactly the tenant the Risk page reads and writes.
    .with_watch_tenant(nanosiem_core::auth::explicit_tenant_from_roles(&auth.claims.roles))
}

/// Companion endpoint admission priority: agent credentials always run at `Analytics`
/// (background priority) so they can never consume `Interactive` analyst slots.
#[inline]
pub(crate) fn companion_query_priority(
    auth: &crate::AuthContext,
) -> nanosiem_core::search::QueryPriority {
    if auth.agent_credential {
        nanosiem_core::search::QueryPriority::Analytics
    } else {
        nanosiem_core::search::QueryPriority::Interactive
    }
}

/// Acquire a background (`QueryPriority::Analytics`) admission permit for agent credentials
/// on companion endpoints that otherwise skip explicit priority selection.
pub(crate) async fn acquire_agent_companion_permit(
    state: &SearchState,
    auth: &crate::AuthContext,
    prefix: &str,
) -> Result<Option<nanosiem_core::search::AdmissionPermit>, SearchError> {
    if !auth.agent_credential {
        return Ok(None);
    }
    let Some(controller) = state.search.admission_controller() else {
        return Ok(None);
    };
    let adm_id = format!("{prefix}-{}", uuid::Uuid::now_v7());
    let permit = controller
        .acquire(
            &adm_id,
            super::admission_user(auth)?,
            nanosiem_core::search::QueryPriority::Analytics,
        )
        .await
        .map_err(|e| SearchError::AdmissionDenied(e.to_string()))?;
    Ok(Some(permit))
}

/// Run the work of a companion endpoint. For an agent credential it runs in the background class
/// with the Agent Lane timeout, and holds its admission permit until the work has really ended,
/// also when the caller has gone away. `cancel` tells the work to stop.
pub(crate) async fn run_companion<T, Fut>(
    state: &SearchState,
    auth: &crate::AuthContext,
    prefix: &str,
    nano: &std::sync::Arc<crate::nano_ocsf::NanoOcsfBackend>,
    cancel: std::sync::Arc<crate::nano_ocsf::agentlane::AgentLaneCancelToken>,
    work: impl FnOnce(std::sync::Arc<crate::nano_ocsf::NanoOcsfBackend>) -> Fut,
) -> Result<T, SearchError>
where
    T: Send + 'static,
    Fut: std::future::Future<Output = Result<T, SearchError>> + Send + 'static,
{
    let nano = nano.for_search_lane_and_cancel(
        nano.default_search_lane(),
        Some(std::sync::Arc::clone(&cancel)),
    );
    if !auth.agent_credential {
        return work(nano).await;
    }
    let permit = acquire_agent_companion_permit(state, auth, prefix).await?;
    run_with_agent_class_if_needed(
        auth,
        state.agentlane.run_to_its_end(permit, cancel, work(nano)),
    )
    .await
}

/// Ensure companion queries run under `QueryClass::Agent` (clamping `nano_ocsf` lanes to
/// `QueryLane::Background`) whenever `auth.agent_credential` is `true`, even if invoked
/// directly without HTTP middleware.
pub(crate) async fn run_with_agent_class_if_needed<F: std::future::Future>(
    auth: &crate::AuthContext,
    fut: F,
) -> F::Output {
    if auth.agent_credential {
        nanosiem_core::search::admission::with_query_class(
            nanosiem_core::search::admission::QueryClass::Agent,
            fut,
        )
        .await
    } else {
        fut.await
    }
}

/// Caller scope honoring Agent Lane's unconditional `"audit"` exclusion (delegates directly
/// to [`effective_scope`], which now enforces `!auth.agent_credential` everywhere).
fn effective_scope_for_caller(auth: &crate::AuthContext) -> nanosiem_core::auth::ScopeSet {
    effective_scope(auth)
}

/// Execute a piped query
///
/// POST /api/search
///
/// If async_mode=true, starts (or attaches to) a durable background job and
/// returns its job_id immediately for polling.
///
/// Otherwise executes synchronously and returns results. A client that sends
/// `x-nano-accept-async: 1` also accepts a hand-off: if the search is still
/// running at the interactive budget (`SEARCH_INTERACTIVE_HANDOFF_SECS`,
/// default 45 s) it is moved to a background job and the response is a job
/// answer (`job_id`, `origin: "escalated"`, `x-nano-search-job` header) — never
/// an empty result set. Clients that do not send the header never receive a
/// job answer from this route.
/// NAN-4664: the `/api/search` body, plus whether `use_cache` was sent at
/// all (`SearchRequest::use_cache` reads an absent field as `false`, which
/// the result cache must not treat as an explicit opt-out).
pub struct SearchBody {
    pub request: SearchRequest,
    pub explicit_use_cache: Option<bool>,
}

impl<S: Send + Sync> axum::extract::FromRequest<S> for SearchBody {
    type Rejection = axum::response::Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        use axum::response::IntoResponse;
        let Json(mut value) = Json::<serde_json::Value>::from_request(req, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let explicit_use_cache = value.get("use_cache").and_then(serde_json::Value::as_bool);
        // Normalize integer JSON `priority` (e.g. `0` for Priority 0) into its string form so
        // `SearchRequest.priority: Option<String>` accepts both `"priority0"`/`"0"` and `0`,
        // while the handler strictly enforces the internal-auth boundary before honoring it.
        if let Some(pri) = value.get_mut("priority") {
            if let Some(num) = pri.as_u64() {
                *pri = serde_json::Value::String(num.to_string());
            }
        }
        let request = serde_json::from_value::<SearchRequest>(value).map_err(|error| {
            (
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                format!("Failed to deserialize the JSON body into the target type: {error}"),
            )
                .into_response()
        })?;
        Ok(Self { request, explicit_use_cache })
    }
}

/// NAN-4664: the server-resolved authority dimension beyond the deny sets
/// that could shape a shared search's result: the admission priority (its
/// ClickHouse budgets). Folded into the in-flight identity so a follower only
/// ever receives a run computed under the same authority as its own.
pub(crate) fn inflight_authority_fingerprint(priority: nanosiem_core::search::QueryPriority) -> Vec<u8> {
    format!("pri={priority:?}").into_bytes()
}

/// Single-parse request query analyzer (`CP-12`).
///
/// Parses `request.query` AT MOST ONCE per search request (re-parsing only if
/// `freeze_time_window` rewrites outer `earliest=`/`latest=` modifiers), eliminating
/// 6–10 redundant nom parses across progressive-view detection, dataset authZ, AI
/// command policy, handoff eligibility, denied-source probing, cacheability, and
/// InFlight sharing.
pub(crate) struct ParsedSearchQuery {
    raw: String,
    parsed: Option<nanosiem_core::query::Query>,
    has_outer_time_modifiers: bool,
    parse_count: usize,
}

impl ParsedSearchQuery {
    pub(crate) fn parse(query: &str) -> Self {
        let has_outer_time_modifiers = nanosiem_core::query::has_outer_time_modifiers(query);
        let parsed = nanosiem_core::query::parse_query(query).ok();
        Self {
            raw: query.to_string(),
            parsed,
            has_outer_time_modifiers,
            parse_count: 1,
        }
    }

    /// Re-parse ONLY when `freeze_time_window` actually rewrote `request.query`.
    pub(crate) fn refresh_if_changed(&mut self, query: &str) {
        if self.raw != query {
            self.raw.clear();
            self.raw.push_str(query);
            self.has_outer_time_modifiers = nanosiem_core::query::has_outer_time_modifiers(query);
            self.parsed = nanosiem_core::query::parse_query(query).ok();
            self.parse_count += 1;
        }
    }

    #[inline]
    pub(crate) fn as_ast(&self) -> Option<&nanosiem_core::query::Query> {
        self.parsed.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn parse_count(&self) -> usize {
        self.parse_count
    }

    pub(crate) fn wants_progressive_view(&self, headers: &axum::http::HeaderMap) -> bool {
        headers
            .get("x-nano-progressive-views")
            .is_some_and(|value| value == "1")
            && self.parsed.as_ref().is_some_and(|query| {
                nanosiem_core::search::query_processing::extract_lateral_command(query).is_some()
                    && nanosiem_core::search::query_processing::extract_post_lateral_commands(query)
                        .is_empty()
                    || matches!(
                        query,
                        nanosiem_core::query::Query::Piped {
                            command: nanosiem_core::query::Command::Tree { .. },
                            ..
                        }
                    )
            })
    }

    pub(crate) fn handoff_eligible(&self) -> bool {
        super::background_jobs::handoff_eligible_parsed(self.parsed.as_ref())
    }

    pub(crate) fn names_denied_source(&self, deny_set: &std::collections::BTreeSet<String>) -> bool {
        crate::inflight::names_denied_source_parsed(self.parsed.as_ref(), deny_set)
    }

    pub(crate) fn share_eligible(&self, deny_set: &std::collections::BTreeSet<String>) -> bool {
        crate::inflight::share_eligible_parsed(
            self.parsed.as_ref(),
            self.has_outer_time_modifiers,
            deny_set,
        )
    }

    pub(crate) fn nano_query_cacheable(&self) -> bool {
        if self.has_outer_time_modifiers {
            return false;
        }
        if crate::cache::reads_state_outside_the_events_parsed(self.parsed.as_ref()) {
            return false;
        }
        let Some(ast) = self.parsed.as_ref() else {
            return false;
        };
        // Fable R3-18: Enforce the full recursive identity-enrichment AST walker so nested
        // identity queries (`| transaction`, `| sequence`, `| funnel`, `| streamstats`, `| risk`,
        // `BooleanFunction`/`EvalPredicate`, etc.) can never enter the shared sync response cache.
        if crate::nano_ocsf::backend::query_ast_uses_identity_enrichment(ast) {
            return false;
        }
        nano_query_ast_cacheable(ast)
    }

    pub(crate) fn deferred_tree_marker(
        &self,
        request: &SearchRequest,
    ) -> Result<Option<SearchResponse>, SearchError> {
        if request.offset.unwrap_or(0) != 0 || request.limit == Some(0) {
            return Ok(None);
        }
        let parsed = self
            .parsed
            .as_ref()
            .ok_or_else(|| SearchError::BadRequest("Invalid query".into()))?;
        deferred_tree_marker_from_ast(request, parsed)
    }

    pub(crate) fn enforce_ai_command_policy(
        &self,
        extra_allowed: &[String],
        entry_point: &str,
    ) -> Result<(), nanosiem_core::SearchError> {
        if nanosiem_core::search::ai_command_policy::current_search_origin()
            != nanosiem_core::search::ai_command_policy::SearchOrigin::Ai
        {
            return Ok(());
        }
        if !self.has_outer_time_modifiers {
            if let Some(parsed) = self.parsed.as_ref() {
                return nanosiem_core::search::ai_command_policy::enforce(
                    &self.raw,
                    parsed,
                    extra_allowed,
                    entry_point,
                );
            }
        }
        nanosiem_core::search::ai_command_policy::enforce_text(
            &self.raw,
            extra_allowed,
            entry_point,
        )
    }
}

/// Refuse an AI caller's `query` when it uses a command AI searches may not use (AI calls, outside
/// URLs, writes). Every endpoint that runs a caller's nPL calls this right after its permission
/// checks, before any cache read; `query_route_policy_tests` fails for a route that does not.
pub(crate) async fn enforce_ai_query_policy(
    state: &SearchState,
    query: &str,
    entry_point: &str,
) -> Result<(), SearchError> {
    let limits = state.search.query_limits();
    let allowed = limits.read().await.ai_allowed_commands().to_vec();
    ParsedSearchQuery::parse(query).enforce_ai_command_policy(&allowed, entry_point)?;
    Ok(())
}

/// The search API error for a failed Agent Lane nPL run (`/api/search`, tree previews).
pub(crate) fn agentlane_search_error(
    err: crate::nano_ocsf::agentlane::AgentLaneError,
    cancelled: bool,
) -> SearchError {
    use crate::nano_ocsf::agentlane::AgentLaneError;
    match err {
        AgentLaneError::BadRequest(m) | AgentLaneError::SqlRejected(m) => {
            SearchError::BadRequest(m)
        }
        AgentLaneError::PermissionDenied(m) => SearchError::Forbidden(m),
        AgentLaneError::RateLimited { .. }
        | AgentLaneError::PoolBusy { .. }
        | AgentLaneError::SqlCheckerBusy => {
            SearchError::AdmissionDenied(err.to_string())
        }
        AgentLaneError::QueryTimeout { .. } => SearchError::QueryTimeout(err.to_string()),
        AgentLaneError::QueryFailed(_) if cancelled => SearchError::Cancelled,
        AgentLaneError::QueryFailed(m) => SearchError::QueryError(m),
        AgentLaneError::BackendUnavailable | AgentLaneError::Internal(_) => {
            SearchError::InternalError(err.to_string())
        }
    }
}

fn deferred_tree_marker_from_ast(
    request: &SearchRequest,
    parsed: &nanosiem_core::query::Query,
) -> Result<Option<SearchResponse>, SearchError> {
    if !super::tree_page::supports_paged_tree(parsed) {
        return Ok(None);
    }
    let Some(tree) = nanosiem_core::search::query_processing::extract_tree_command(parsed) else {
        return Ok(None);
    };
    let mut response = SearchResponse::empty();
    response.results = vec![serde_json::json!({"_display_type": "tree", "_tree_pending": true,
        "_tree_query": request.query, "_tree_time_range": request.time_range, "_tree_run_id": uuid::Uuid::now_v7(),
        "_tree_config": {"parent_field": tree.parent_field, "child_field": tree.child_field, "label_field": tree.label_field,
            "detail_field": tree.detail_field, "prevalence_field": tree.prevalence_field, "root_filter": tree.root_filter},
        "_tree_nodes": []})];
    response.display_type = Some(nanosiem_core::search::DisplayType::Tree);
    Ok(Some(response))
}

/// NAN-3077: whether a request asked for a progressive product view
/// (`x-nano-progressive-views: 1`) of a terminal `| lateral` or `| tree`.
#[cfg(test)]
pub(crate) fn wants_progressive_view(headers: &axum::http::HeaderMap, query: &str) -> bool {
    if !headers
        .get("x-nano-progressive-views")
        .is_some_and(|value| value == "1")
    {
        return false;
    }
    ParsedSearchQuery::parse(query).wants_progressive_view(headers)
}

/// Tenant-scoped Valkey result-cache key for `nano_ocsf` searches.
///
/// Delegates to [`crate::cache::SearchResultCache::search_identity_key`] so
/// length-prefixed encoding covers normalized query, exact microsecond window,
/// normalized `limit.unwrap_or(100)`, `offset`, `table_view`, `skip_histogram`,
/// `skip_field_stats`, `include_sql`, dataset, explicit `tenant_id`, and all
/// three halves of `ScopeSet` (`deny_set`, `artifact_deny_set`, `signals_denied`).
pub(crate) fn nano_search_cache_key(
    request: &SearchRequest,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
) -> String {
    let include_sql: &[u8] = if request.include_sql.unwrap_or(false) {
        b"sql1"
    } else {
        b"sql0"
    };
    crate::cache::SearchResultCache::search_identity_key(
        "nano-search-v2",
        request,
        scope,
        &[tenant_id.unwrap_or("").as_bytes(), include_sql],
    )
}

/// Per-run shared metadata attached to an active `nano_ocsf` [`crate::inflight::InFlight`] entry
/// (`Opus M4`): mirrors the leader's live [`crate::nano_ocsf::SearchProgressTracker`] to followers
/// and holds the leader's escalated Heavy job (tagged with `owner_user_id`) so same-owner followers
/// attach directly without spawning duplicate Heavy jobs!
#[derive(Clone)]
pub(crate) struct NanoInflightMeta {
    pub progress: std::sync::Arc<crate::nano_ocsf::SearchProgressTracker>,
    pub escalated_job: std::sync::Arc<
        tokio::sync::OnceCell<(
            uuid::Uuid,
            nanosiem_core::search::AsyncSearchResponse,
        )>,
    >,
}

impl NanoInflightMeta {
    pub(crate) fn with_progress(
        progress: std::sync::Arc<crate::nano_ocsf::SearchProgressTracker>,
    ) -> Self {
        Self {
            progress,
            escalated_job: std::sync::Arc::new(tokio::sync::OnceCell::new()),
        }
    }
}

impl Default for NanoInflightMeta {
    fn default() -> Self {
        Self::with_progress(std::sync::Arc::new(
            crate::nano_ocsf::SearchProgressTracker::start_now(),
        ))
    }
}

/// Process-wide in-flight coalescer for concurrent identical `nano_ocsf` `/api/search` and
/// `/api/search/stream` requests (`CP-11`), wrapped in `Arc` so followers and background Valkey
/// caching share zero-copy references instead of deep-cloning full `SearchResponse` payloads.
pub(crate) fn nano_inflight_searches(
) -> &'static crate::inflight::InFlight<std::sync::Arc<SearchResponse>, SearchError, NanoInflightMeta>
{
    static NANO_SEARCHES: std::sync::OnceLock<
        crate::inflight::InFlight<std::sync::Arc<SearchResponse>, SearchError, NanoInflightMeta>,
    > = std::sync::OnceLock::new();
    NANO_SEARCHES.get_or_init(crate::inflight::InFlight::default)
}

/// Thin `Serialize` wrapper around `Arc<T>` (workspace `serde` does not enable the `rc` feature),
/// allowing background Valkey caching to serialize shared `Arc<SearchResponse>` zero-clone.
struct ArcSerialize<T>(std::sync::Arc<T>);

impl<T: serde::Serialize> serde::Serialize for ArcSerialize<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (*self.0).serialize(serializer)
    }
}

/// Matching `MAX_CACHE_UNCOMPRESSED_BYTES` (`16 MiB`) in `crate::cache`.
const MAX_SEARCH_CACHE_EST_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

fn estimate_search_response_json_bytes(resp: &SearchResponse) -> usize {
    let mut total: usize = 256;
    for row in &resp.results {
        total = total
            .saturating_add(crate::nano_ocsf::backend::estimate_json_value_bytes(row))
            .saturating_add(1);
        if total > MAX_SEARCH_CACHE_EST_UNCOMPRESSED_BYTES {
            return total;
        }
    }
    total
}

/// RAII cleanup for companion endpoint (`explain`, `field-inventory`, `field-stats`,
/// `field-values`) cancellation tokens registered in `NanoOcsfBackend::inflight_cancels`.
struct CompanionInflightCancelGuard {
    nano: std::sync::Arc<crate::nano_ocsf::NanoOcsfBackend>,
    cancel_id: String,
    cancel_token: std::sync::Arc<crate::nano_ocsf::agentlane::AgentLaneCancelToken>,
}

impl Drop for CompanionInflightCancelGuard {
    fn drop(&mut self) {
        self.cancel_token.cancel();
        self.nano.unregister_inflight_cancel(&self.cancel_id);
    }
}

/// Exact normalized RBAC + tenant + priority in-flight identity key for `nano_ocsf` `/api/search`.
pub(crate) fn nano_search_inflight_key(
    request: &SearchRequest,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
    priority: nanosiem_core::search::QueryPriority,
) -> String {
    let include_sql: &[u8] = if request.include_sql.unwrap_or(false) {
        b"sql1"
    } else {
        b"sql0"
    };
    let authority = inflight_authority_fingerprint(priority);
    crate::cache::SearchResultCache::search_identity_key(
        "nano-inflight-v1",
        request,
        scope,
        &[tenant_id.unwrap_or("").as_bytes(), include_sql, &authority],
    )
}

/// Failures determined by the query itself (shared with followers so 12 concurrent identical
/// invalid or OOM-bound requests don't stampede). Transient/caller-specific failures (`Cancelled`,
/// `AdmissionDenied`, `InternalError`) return `None` so one follower takes over.
pub(crate) fn nano_query_determined_failure(err: &SearchError) -> Option<SearchError> {
    match err {
        SearchError::BadRequest(m) => Some(SearchError::BadRequest(m.clone())),
        SearchError::ParseError(m) => Some(SearchError::ParseError(m.clone())),
        SearchError::StructuredParseError {
            message,
            position,
            line,
            column,
            token,
            expected,
            suggestions,
            formatted,
        } => Some(SearchError::StructuredParseError {
            message: message.clone(),
            position: *position,
            line: *line,
            column: *column,
            token: token.clone(),
            expected: expected.clone(),
            suggestions: suggestions.clone(),
            formatted: formatted.clone(),
        }),
        SearchError::QueryError(m) => Some(SearchError::QueryError(m.clone())),
        SearchError::Forbidden(m) => Some(SearchError::Forbidden(m.clone())),
        SearchError::ResourceExhausted(m) => Some(SearchError::ResourceExhausted(m.clone())),
        SearchError::QueryTimeout(m) => Some(SearchError::QueryTimeout(m.clone())),
        _ => None,
    }
}

fn format_sync_timeout_error(sync_timeout: std::time::Duration, is_priority0: bool) -> SearchError {
    let lane_label = if is_priority0 { "priority0" } else { "interactive" };
    let dur_label = if sync_timeout.as_secs() > 0 {
        format!("{}s", sync_timeout.as_secs())
    } else {
        format!("{}ms", sync_timeout.as_millis().max(1))
    };
    SearchError::QueryTimeout(format!(
        "query exceeded {dur_label} {lane_label} execution timeout; narrow the time range, add selective filters, or pass `x-nano-accept-async: 1` for background execution"
    ))
}

/// Enforce the synchronous `/api/search` deadline **inside** `InFlight::run_with_meta`'s `lead`
/// closure so a timing-out leader actively cancels Gear-1/DuckDB AND publishes
/// `Err(SearchError::QueryTimeout)` to all coalesced followers (zero follower re-execution!).
async fn run_sync_leader_with_timeout<T, Fut>(
    sync_timeout: std::time::Duration,
    is_priority0: bool,
    started: Instant,
    cancel_token: &std::sync::Arc<crate::nano_ocsf::agentlane::AgentLaneCancelToken>,
    on_timeout: impl FnOnce(),
    fut: Fut,
) -> Result<T, SearchError>
where
    Fut: std::future::Future<Output = Result<T, SearchError>>,
{
    match tokio::time::timeout(sync_timeout, fut).await {
        Ok(res) => res,
        Err(_) => {
            on_timeout();
            cancel_token.cancel();
            tracing::warn!(
                timeout_secs = sync_timeout.as_secs(),
                is_priority0,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "Synchronous nano_ocsf search exceeded server timeout; interrupted execution"
            );
            Err(format_sync_timeout_error(sync_timeout, is_priority0))
        }
    }
}

/// TTL in seconds for `nano_ocsf` search result caching: `3600s` for settled historical windows
/// (`end <= now - 5m`), `300s` for live / still-settling windows.
pub(crate) fn nano_search_cache_ttl_secs(
    end: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> u64 {
    if nanosiem_core::search::settled_reuse::is_settled_end(end, now) {
        3_600
    } else {
        300
    }
}

/// Companion-endpoint cache TTL on `nano/spool`: returns `Some(3600)` for settled or `Some(300)`
/// for hot windows ONLY when `query` is deterministic and free of external-state/clock/identity
/// modifiers (`nano_query_cacheable(query)` && `!query_uses_identity_enrichment(query)`).
/// Returns `None` (skip cache read/write) for live/stateful queries, matching `/api/search`.
pub(crate) fn nano_companion_cache_ttl_secs(
    query: &str,
    end: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<u64> {
    if nano_query_cacheable(query)
        && !crate::nano_ocsf::backend::query_uses_identity_enrichment(query)
    {
        Some(nano_search_cache_ttl_secs(end, now))
    } else {
        None
    }
}

/// TTL in seconds for `nano_ocsf` `/api/search/field-inventory` caching: `3600s` for settled
/// historical windows (`end <= now - 5m`), `60s` for hot windows.
pub(crate) fn nano_field_inventory_cache_ttl_secs(
    end: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> u64 {
    if nanosiem_core::search::settled_reuse::is_settled_end(end, now) {
        3_600
    } else {
        60
    }
}

/// Tenant- and RBAC-scoped Valkey cache key for `nano_ocsf` `/api/search/field-inventory`.
pub(crate) fn nano_field_inventory_cache_key(
    request: &FieldInventoryRequest,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
) -> String {
    let norm = crate::cache::normalize_query(&request.query);
    let bucket_str = match request.bucket.unwrap_or_default() {
        nanosiem_core::search::service::DynamicFieldBucket::Spill => "spill",
        nanosiem_core::search::service::DynamicFieldBucket::Extended => "extended",
    };
    crate::cache::SearchResultCache::companion_key(
        "nano-finv-v1",
        &[
            tenant_id.unwrap_or("").as_bytes(),
            norm.as_bytes(),
            request.start.timestamp_micros().to_string().as_bytes(),
            request.end.timestamp_micros().to_string().as_bytes(),
            bucket_str.as_bytes(),
            request.dataset.as_deref().unwrap_or("logs").as_bytes(),
        ],
        scope,
    )
}

pub fn nano_query_ast_cacheable(parsed: &nanosiem_core::query::Query) -> bool {
    use nanosiem_core::query::{Command, EvalExpression, Query, SearchExpr};

    fn eval_uses_uncacheable_fn(e: &EvalExpression) -> bool {
        match e {
            EvalExpression::FunctionCall { name, args } => {
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "now"
                        | "today"
                        | "yesterday"
                        | "relative_time"
                        | "random"
                        | "rand"
                        | "uuid"
                        | "ioc_match"
                        | "lookup"
                        | "resolve_identity"
                ) {
                    return true;
                }
                args.iter().any(eval_uses_uncacheable_fn)
            }
            EvalExpression::BinaryOp { left, right, .. } => {
                eval_uses_uncacheable_fn(left) || eval_uses_uncacheable_fn(right)
            }
            EvalExpression::Field(_) | EvalExpression::Literal(_) => false,
        }
    }

    fn expr_is_uncacheable(e: &SearchExpr) -> bool {
        match e {
            SearchExpr::IocMatch { .. } => true,
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
                expr_is_uncacheable(l) || expr_is_uncacheable(r)
            }
            SearchExpr::Not(i) | SearchExpr::Group(i) => expr_is_uncacheable(i),
            SearchExpr::InSubsearch { subsearch, .. } => !walk(subsearch),
            SearchExpr::FunctionFilter { function, .. }
            | SearchExpr::FieldFunctionFilter { function, .. } => {
                eval_uses_uncacheable_fn(function)
            }
            _ => false,
        }
    }

    fn walk(q: &Query) -> bool {
        match q {
            Query::Search(e) => !expr_is_uncacheable(e),
            Query::Piped { source, command } => {
                if matches!(
                    command,
                    Command::Ai { .. }
                        | Command::Sample { .. }
                        | Command::Lookup { .. }
                        | Command::InputLookup { .. }
                        | Command::ResolveIdentity { .. }
                        | Command::Asset { .. }
                        | Command::Prevalence { .. }
                        | Command::Risk { .. }
                ) {
                    return false;
                }
                let cmd_ok = match command {
                    Command::Where { condition } => !expr_is_uncacheable(condition),
                    Command::Eval { assignments } => assignments
                        .iter()
                        .all(|a| !eval_uses_uncacheable_fn(&a.expression)),
                    Command::Stats { aggregations, .. }
                    | Command::EventStats { aggregations, .. }
                    | Command::Chart { aggregations, .. }
                    | Command::Timechart { aggregations, .. } => aggregations.iter().all(|a| {
                        a.field_expr
                            .as_ref()
                            .is_none_or(|e| !eval_uses_uncacheable_fn(e))
                            && a.condition
                                .as_ref()
                                .is_none_or(|e| !eval_uses_uncacheable_fn(e))
                    }),
                    Command::Append { subsearch, .. } | Command::Join { subsearch, .. } => {
                        walk(subsearch)
                    }
                    _ => true,
                };
                cmd_ok && walk(source)
            }
        }
    }

    walk(parsed)
}

/// Whether a query's output is safe to serve from the Valkey result cache in
/// `nano_ocsf` mode. Rejects non-deterministic (`| sample`), LLM (`| ai`),
/// external-state (`lookup`/`inputlookup`/`ioc_match`/`resolve_identity`),
/// clock-dependent (`now()`/`relative_time()`/`earliest=`/`latest=`), and
/// unparseable queries.
pub(crate) fn nano_query_cacheable(query: &str) -> bool {
    ParsedSearchQuery::parse(query).nano_query_cacheable()
}

/// RAII cleanup for an in-flight `nano_ocsf` cancellation token and local
/// query-ownership reservation.
pub(crate) struct NanoInflightCancelGuard {
    pub(crate) nano: std::sync::Arc<crate::nano_ocsf::NanoOcsfBackend>,
    pub(crate) search: std::sync::Arc<nanosiem_core::search::SearchService>,
    pub(crate) request_id: String,
}

impl Drop for NanoInflightCancelGuard {
    fn drop(&mut self) {
        self.nano.unregister_inflight_cancel(&self.request_id);
        self.nano.unregister_inflight_progress(&self.request_id);
        self.search.query_tracker().unregister(&self.request_id);
    }
}

/// Response header naming how an `/api/search` answer was produced
/// (NAN-4664): `leader` ran the search, `follower` received an identical
/// in-flight run's result without running it.
pub const INFLIGHT_HEADER: &str = "x-nano-inflight";

#[utoipa::path(
    post,
    path = "/api/search",
    tag = "search",
    request_body = SearchRequest,
    params(
        ("x-nano-accept-async" = Option<String>, Header, description = "Set to 1 to accept a background-job answer when the search outruns the interactive budget"),
        ("x-nano-progressive-views" = Option<String>, Header, description = "1 returns a minimal Lateral or tree dispatcher for a terminal `| lateral` / `| tree`; use /api/search/stream for Lateral (view_update events after each hop) and /api/search/tree-page for tree roots/children"), // NAN-3077
        ("x-nano-admission-wait-ms" = Option<u64>, Header, description = "How long this search may wait in the fair admission queue for a slot, in ms (default 60000, or the full queue timeout for x-nano-accept-async: 0; always capped at the configured search queue timeout, 300 s by default). Agents running many hunts at once set it so they slow down instead of failing; 0 fails fast. A 429 ADMISSION_DENIED with Retry-After: 2 comes only when this budget ends or the queue is full."), // NAN-4664
        ("x-nano-query-class" = Option<String>, Header, description = "`agent` marks an automated agent's search (pivt, the desktop agent, MCP/agent API callers). Agent-class searches share at most the search slots less a reserved human share (a quarter, at least one), hold at most that share of the admission queue, and are served after every waiting human search; deadlines and result caps are unchanged. A key nano Desktop mints for its agents is always the agent class, whatever this header says. Anything else, or no header, is a human search."), // NAN-4703
    ),
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Search results (sync or async job id)", body = SearchResultResponse),
        (status = 202, description = "Search auto-escalated to a Heavy Long-Haul background job (x-nano-accept-async: 1)", body = SearchResultResponse),
        (status = 400, description = "Invalid query", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 429, description = "Admission denied (the x-nano-admission-wait-ms budget ended or the admission queue is full); carries Retry-After: 2", body = ErrorResponse),
        (status = 409, description = "Query was cancelled (request_id was killed via DELETE /api/search/{request_id} or an admin cancel)", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse),
        (status = 503, description = "Interactive query exhausted memory/spill budget without x-nano-accept-async: 1", body = ErrorResponse),
    )
)]
pub async fn search(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    crate::cache::CacheBypass(bypass): crate::cache::CacheBypass,
    super::background_jobs::AcceptAsync(accept_async): super::background_jobs::AcceptAsync,
    request_headers: axum::http::HeaderMap,
    SearchBody { mut request, explicit_use_cache }: SearchBody,
) -> Result<(axum::http::StatusCode, axum::http::HeaderMap, Json<SearchResultResponse>), SearchError> {
    use axum::http::StatusCode;
    use crate::cache::cache_status_headers;
    // Total analyst-visible server time, including admission and orchestration.
    let handler_started = Instant::now();
    // CP-12: parse the nPL query ONCE per request (re-parsing only if `freeze_time_window`
    // strips outer time modifiers), eliminating 6-10 redundant nom parses on the hot path.
    let mut parsed_query = ParsedSearchQuery::parse(&request.query);
    // NAN-3077: a progressive product view never reads or writes the result
    // cache (its first answer is a dispatcher, not the result).
    let progressive_views = parsed_query.wants_progressive_view(&request_headers);
    let bypass = bypass || progressive_views;
    use nanosiem_core::search::background::JobOrigin;

    // NAN-2028: gate on search:execute (matching every sibling handler) before
    // any work — an under-scoped API key must not run piped searches.
    require_search_execute(&auth)?;
    // NAN-6510: `deep_scan: true` is strictly opt-in for durable async background
    // search jobs — never permitted for Agent API keys or synchronous HTTP calls.
    if request.deep_scan == Some(true) {
        if auth.agent_credential {
            return Err(SearchError::agent_endpoint_restricted(
                "Agent API keys cannot use deep_scan mode because deep scans require durable background search jobs.",
            ));
        }
        if !request.async_mode {
            return Err(SearchError::BadRequest(
                "deep_scan is only supported for async background search jobs (set async_mode=true or submit via POST /api/search/jobs)".to_string(),
            ));
        }
        if !parsed_query.handoff_eligible() {
            return Err(SearchError::BadRequest(
                "`| ai` searches cannot use deep_scan background mode".to_string(),
            ));
        }
    }
    request.deep_scan = request.deep_scan.filter(|&v| v);
    // NAN-5612: dataset=signals also needs detections:view.
    super::require_dataset_access_parsed(
        &auth,
        request.dataset.as_deref(),
        &request.query,
        parsed_query.as_ast(),
    )?;

    // NAN-1799: compose the effective deny-set (per-user source scope ∪ audit
    // gate) ONCE, before the cache lookup — the scope is folded into the cache
    // key, and the service injects the exclusion into the executed SQL. This
    // replaces the old H1 `enforce_non_audit_query` rewrite of request.query.
    // Agent credentials unconditionally exclude `audit` (matching `/api/agentlane/*`).
    let scope = effective_scope_for_caller(&auth);

    // Priority 0 auth boundary: only constant-time authenticated internal/service
    // callers may enter Priority 0; untrusted user/UI requests specifying priority 0 /
    // detection / critical are silently clamped to Interactive before caching or execution.
    let is_internal_priority_caller =
        crate::nano_ocsf::lanes::authorize_internal_priority_caller_from_env(&request_headers);
    let resolved_lanes = crate::nano_ocsf::lanes::resolve_http_lanes(
        request.priority.as_deref(),
        &request_headers,
        is_internal_priority_caller,
    );
    crate::nano_ocsf::lanes::clamp_untrusted_request_priority(&mut request, &resolved_lanes);
    if resolved_lanes.downgraded_from_priority0 {
        tracing::debug!(
            user_id = %auth.claims.sub,
            "Clamped untrusted Priority 0 search request to interactive lane"
        );
    }
    let is_priority0 = resolved_lanes.query_lane == crate::nano_ocsf::QueryLane::Priority0;
    // Authenticated Priority 0 queries stay on the reserved Priority 0 lane instead of
    // being auto-escalated into Background/HeavyLongHaul jobs.
    let accept_async = accept_async && !is_priority0;

    // NAN-5991 / W10-P0-2 / NAN-6084: stateless nano-ocsf backend delegation (zero ClickHouse),
    // with full AI command policy, tenant isolation, admission control, cancellation,
    // background jobs / hand-off, progressive tree markers, and tenant-scoped Valkey cache.
    if let Some(ref nano) = state.nano_ocsf {
        let caller_tenant = auth.explicit_tenant_id();
        // NAN-5437: refuse an AI search's restricted command before any fast path.
        {
            let limits = state.search.query_limits();
            let allowed = limits.read().await.ai_allowed_commands().to_vec();
            parsed_query.enforce_ai_command_policy(&allowed, "search")?;
        }

        let accept_async = accept_async && request.offset.unwrap_or(0) == 0;
        let ai_search = !parsed_query.handoff_eligible();
        let accept_async = accept_async && !ai_search && !auth.agent_credential;
        if ai_search || auth.agent_credential {
            request.async_mode = false;
        }
        if accept_async && !request.async_mode && request.request_id.is_none() {
            request.request_id = Some(uuid::Uuid::now_v7().to_string());
        }
        if accept_async && !request.async_mode {
            request =
                nanosiem_core::search::background::freeze_time_window(&request, chrono::Utc::now())
                    .map_err(SearchError::from)?;
            parsed_query.refresh_if_changed(&request.query);
        }
        let cancel_token =
            std::sync::Arc::new(crate::nano_ocsf::agentlane::AgentLaneCancelToken::new());
        let progress_tracker =
            std::sync::Arc::new(crate::nano_ocsf::SearchProgressTracker::start_now());
        let _cancel_guard = if let Some(request_id) = request.request_id.clone() {
            reserve_query_owner(&state, request_id.clone(), auth.credential_principal_id()).await?;
            nano.register_inflight_cancel(
                request_id.clone(),
                std::sync::Arc::clone(&cancel_token),
            );
            nano.register_inflight_progress(
                request_id.clone(),
                std::sync::Arc::clone(&progress_tracker),
            );
            Some(NanoInflightCancelGuard {
                nano: std::sync::Arc::clone(nano),
                search: std::sync::Arc::clone(&state.search),
                request_id,
            })
        } else {
            None
        };

        let user_id = auth.claims.sub;
        let admission_user = super::admission_user(&auth)?;
        if resolved_lanes.downgraded_from_priority0 {
            nano.lane_controller().record_elevation_denied();
        }
        let priority = resolved_lanes.admission_priority;

        // Automatic Agent Lane routing: every `/api/search` nPL request from an agent
        // credential on `nano/spool` executes unconditionally through the isolated
        // `state.agentlane` pool (bounded per-principal QPM, concurrency, timeout,
        // `max_rows`, and background lane) with unconditional `audit` exclusion — no
        // `async_mode` or progressive-view flag can bypass Agent Lane isolation — while
        // keeping `/api/search` response shape 100% compatible.
        if auth.agent_credential {
            let adm_started = Instant::now();
            let _permit = if let Some(controller) = state.search.admission_controller() {
                let adm_id = request
                    .request_id
                    .clone()
                    .unwrap_or_else(|| format!("nano-agent-{}", uuid::Uuid::now_v7()));
                Some(
                    controller
                        .acquire(
                            &adm_id,
                            admission_user,
                            nanosiem_core::search::QueryPriority::Analytics,
                        )
                        .await
                        .map_err(|e| SearchError::AdmissionDenied(e.to_string()))?,
                )
            } else {
                None
            };
            let queue_wait_ms = adm_started.elapsed().as_millis() as u64;
            let allow_identity_enrichment =
                auth.claims.has_permission(permissions::ENRICHMENTS_VIEW);
            let tenant_nano = nano
                .for_tenant(caller_tenant.clone())
                .with_identity_enrichment(allow_identity_enrichment);
            let principal = auth.credential_principal_id().to_string();
            let start = Instant::now();
            let exec_res = nanosiem_core::search::request_actor::with_request_actor(
                admission_user,
                state.agentlane.execute_npl_search_response(
                    &tenant_nano,
                    &principal,
                    &request,
                    &scope,
                    Some(std::sync::Arc::clone(&cancel_token)),
                    None,
                ),
            )
            .await;
            let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
            record_search_query("nano_ocsf_agentlane", duration_ms, exec_res.is_ok());

            let mut resp =
                exec_res.map_err(|err| agentlane_search_error(err, cancel_token.is_cancelled()))?;
            nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                &mut resp,
                caller_tenant.as_deref(),
            )
            .await;
            apply_nano_response_truncated_flag(&mut resp, &request, &request_headers);
            resp.server_wall_ms = Some(handler_started.elapsed().as_millis() as u64);
            resp.queue_wait_ms = Some(queue_wait_ms);
            return Ok((
                StatusCode::OK,
                cache_status_headers(false, None),
                Json(SearchResultResponse::Sync(resp)),
            ));
        }

        if request.async_mode {
            let outcome = super::background_jobs::submit_job(
                &state,
                &auth,
                &request,
                &scope,
                JobOrigin::Submitted,
            )
            .await?;
            return Ok((
                StatusCode::OK,
                super::background_jobs::job_headers(cache_status_headers(false, None), &outcome),
                Json(SearchResultResponse::Async(
                    super::background_jobs::async_response(&outcome),
                )),
            ));
        }

        if progressive_views && request.dataset.as_deref().unwrap_or("logs") == "logs" {
            if let Some(mut response) = parsed_query.deferred_tree_marker(&request)? {
                response.server_wall_ms = Some(handler_started.elapsed().as_millis() as u64);
                response.queue_wait_ms = Some(0);
                return Ok((
                    StatusCode::OK,
                    cache_status_headers(false, None),
                    Json(SearchResultResponse::Sync(response)),
                ));
            }
        }

        let allow_identity_enrichment = auth.claims.has_permission(permissions::ENRICHMENTS_VIEW);
        let probes_hidden_source = parsed_query.names_denied_source(scope.deny_set());
        if accept_async
            && !probes_hidden_source
            && crate::cache::reads_result_cache(bypass, explicit_use_cache)
        {
            let now = chrono::Utc::now();
            if let Some(job) = nano.background_jobs().settled_reuse_with_enrichment(
                &request,
                user_id,
                caller_tenant.as_deref(),
                &scope,
                allow_identity_enrichment,
                now,
            ) {
                record_search_query("nano_ocsf_settled_reuse", 0.0, true);
                let age = job
                    .finished_at
                    .map(|finished| (now - finished).num_seconds().max(0) as u64);
                let outcome = nanosiem_core::search::background::SubmitOutcome {
                    job,
                    attached: true,
                };
                return Ok((
                    StatusCode::OK,
                    super::background_jobs::job_headers(cache_status_headers(true, age), &outcome),
                    Json(SearchResultResponse::Async(
                        super::background_jobs::async_response(&outcome),
                    )),
                ));
            }
        }

        let query_cacheable = parsed_query.nano_query_cacheable()
            && !crate::nano_ocsf::backend::query_uses_identity_enrichment(&request.query);
        // Priority 0 detection/scorer queries always execute fresh and never read/write
        // the analyst Valkey result cache (avoiding stale detections & lane-limit drift).
        let cacheable = !is_priority0 && !progressive_views && !probes_hidden_source && query_cacheable;
        let nano_cache_key = nano_search_cache_key(&request, &scope, caller_tenant.as_deref());
        let nano_ttl_secs = nano_search_cache_ttl_secs(request.time_range.end, chrono::Utc::now());
        if cacheable && crate::cache::reads_result_cache(bypass, explicit_use_cache) {
            if let Some(ref cache) = state.result_cache {
                if let Some(mut cached) = cache
                    .get_cached::<SearchResponse>(&nano_cache_key)
                    .await
                {
                    // Carbon-14 P0-3: enforce active GDPR redaction tombstones on Valkey cache HITs
                    // so newly erased PII is never served from pre-erasure cached search responses.
                    nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                        &mut cached,
                        caller_tenant.as_deref(),
                    )
                    .await;
                    apply_nano_response_truncated_flag(&mut cached, &request, &request_headers);
                    record_search_query("nano_ocsf_cached", 0.0, true);
                    let age = cache.age_secs_for_ttl(&nano_cache_key, nano_ttl_secs).await;
                    cached.server_wall_ms = Some(handler_started.elapsed().as_millis() as u64);
                    cached.queue_wait_ms = Some(0);
                    return Ok((
                        StatusCode::OK,
                        cache_status_headers(true, age),
                        Json(SearchResultResponse::Sync(cached)),
                    ));
                }
            }
        }

        // NAN-6092: `<100 us` Pre-Flight Cost Gate (zero disk/S3 I/O, strictly opt-in via
        // `x-nano-accept-async: 1` preserving invariant S5!). Routes oversized queries directly
        // to `NanoBackgroundJobs` on the Heavy Long-Haul Lane without wasting interactive permits!
        if accept_async && !progressive_views && !probes_hidden_source {
            if let Some(est) = nano.preflight_cost_check(&request, &scope, caller_tenant.as_deref()) {
                if est.should_escalate {
                    tracing::info!(
                        reason = est.reason.as_deref().unwrap_or("preflight_cost"),
                        detail = est.detail.as_deref().unwrap_or(""),
                        est_authorized_rows = est.est_authorized_rows,
                        surviving_hot_segs = est.surviving_hot_segs,
                        surviving_cold_segs = est.surviving_cold_segs,
                        uncached_cold_parquet_bytes = est.uncached_cold_parquet_bytes,
                        pressure = est.pressure.as_str(),
                        "Pre-flight cost gate escalated interactive nano_ocsf search to Heavy Long-Haul job"
                    );
                    let outcome = super::background_jobs::submit_job(
                        &state,
                        &auth,
                        &request,
                        &scope,
                        JobOrigin::Escalated,
                    )
                    .await?;
                    record_search_query("nano_ocsf_preflight_escalated", 0.0, true);
                    return Ok((
                        StatusCode::ACCEPTED,
                        super::background_jobs::job_headers(
                            cache_status_headers(false, None),
                            &outcome,
                        ),
                        Json(SearchResultResponse::Async(
                            super::background_jobs::async_response(&outcome),
                        )),
                    ));
                }
            }
        }

        let start = Instant::now();
        // NAN-6090: coalesce concurrent identical `nano_ocsf` `/api/search` requests via
        // `InFlight` (keyed by exact normalized RBAC + tenant + priority key) so 12 concurrent
        // dashboard loads run 1 scan instead of 12, and followers consume 0 admission permits!
        let share_key = (cacheable && parsed_query.share_eligible(scope.deny_set()))
            .then(|| nano_search_inflight_key(&request, &scope, caller_tenant.as_deref(), priority));
        let followed = std::sync::atomic::AtomicBool::new(false);
        let leader_queue_wait_ms = std::sync::atomic::AtomicU64::new(0);
        // For synchronous `/api/search` (`!accept_async`), enforce `sync_timeout` BOTH inside
        // `InFlight::run_with_meta`'s `lead` closure (broadcasting `Err(SearchError::QueryTimeout)`
        // to every coalesced follower with zero stampede) AND inside `QueryCancelContext` /
        // `DeadlineWatchdogGuard` so DuckDB interrupts at `sync_timeout`.
        let sync_timeout: Option<std::time::Duration> = if !accept_async {
            Some(if is_priority0 {
                crate::nano_ocsf::backend::configured_priority0_search_timeout()
            } else {
                crate::nano_ocsf::backend::configured_interactive_search_timeout()
            })
        } else {
            None
        };

        // Classify zero-I/O Tier-A metadata and bounded Gear-1 fast-wave queries once (<5us bailout
        // on non-qualifying shapes, 0 I/O) into dedicated separate-counter Gate 1 admission lanes
        // (`TierA` / `Fast`, NEVER `Detection` bypass) and isolated Gate 2 `QueryLane`s.
        let (admission_lane, effective_query_lane) = nano
            .resolve_interactive_admission_and_query_lane(
                &request,
                parsed_query.as_ast(),
                &scope,
                caller_tenant.as_deref(),
                resolved_lanes.query_lane,
                priority,
            );

        let run_nano_search = || {
            let state = state.clone();
            let nano = nano.with_identity_enrichment(allow_identity_enrichment);
            let req = request.clone();
            let scope = scope.clone();
            let cancel_token = std::sync::Arc::clone(&cancel_token);
            let progress_tracker = std::sync::Arc::clone(&progress_tracker);
            let caller_tenant = caller_tenant.clone();
            let queue_wait_ref = &leader_queue_wait_ms;
            async move {
                let nano_for_timeout = std::sync::Arc::clone(&nano);
                let cancel_for_timeout = std::sync::Arc::clone(&cancel_token);
                let req_id_for_timeout = req.request_id.clone();
                let exec_fut = async move {
                    // Cancel the in-flight Gear-1 / DuckDB worker if this leader/standalone HTTP
                    // request disconnects or is dropped before returning. Placed inside
                    // `run_nano_search` so a disconnecting `InFlight` follower never cancels the
                    // shared leader, while a disconnecting leader cancels cleanly and hands over.
                    let mut drop_cancel = crate::nano_ocsf::CancelTokenDropGuard::new(Some(
                        std::sync::Arc::clone(&cancel_token),
                    ));
                    let adm_started = Instant::now();
                    let _permit = if let Some(controller) = state.search.admission_controller() {
                        let adm_id = req
                            .request_id
                            .clone()
                            .unwrap_or_else(|| format!("nano-{}", uuid::Uuid::now_v7()));
                        Some(
                            controller
                                .acquire_in_lane(&adm_id, admission_user, priority, admission_lane)
                                .await
                                .map_err(|e| SearchError::AdmissionDenied(e.to_string()))?,
                        )
                    } else {
                        None
                    };
                    queue_wait_ref.store(
                        adm_started.elapsed().as_millis() as u64,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    let mut resp = nanosiem_core::search::request_actor::with_request_actor(
                        admission_user,
                        nano.execute_search_with_preclassified_lane(
                            &req,
                            &scope,
                            Some(cancel_token),
                            caller_tenant.as_deref(),
                            effective_query_lane,
                            resolved_lanes.search_lane,
                            Some(progress_tracker),
                            sync_timeout,
                        ),
                    )
                    .await?;
                    drop_cancel.disarm();
                    nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                        &mut resp,
                        caller_tenant.as_deref(),
                    )
                    .await;
                    Ok(std::sync::Arc::new(resp))
                };
                if let Some(limit) = sync_timeout {
                    run_sync_leader_with_timeout(
                        limit,
                        is_priority0,
                        start,
                        &cancel_for_timeout,
                        || {
                            if let Some(rid) = req_id_for_timeout.as_deref() {
                                nano_for_timeout.cancel_inflight_query(rid);
                            }
                        },
                        exec_fut,
                    )
                    .await
                } else {
                    exec_fut.await
                }
            }
        };

        let interactive = async {
            match share_key.as_deref() {
                Some(key) => {
                    let init_tracker = std::sync::Arc::clone(&progress_tracker);
                    let follow_nano = std::sync::Arc::clone(nano);
                    let follow_req_id = request.request_id.clone();
                    let (res, role, _) = nano_inflight_searches()
                        .run_with_meta(
                            key,
                            move || NanoInflightMeta::with_progress(std::sync::Arc::clone(&init_tracker)),
                            move |meta| {
                                if let Some(ref rid) = follow_req_id {
                                    follow_nano.register_inflight_progress(
                                        rid.clone(),
                                        std::sync::Arc::clone(&meta.progress),
                                    );
                                }
                            },
                            |_| run_nano_search(),
                            nano_query_determined_failure,
                        )
                        .await;
                    followed.store(
                        role == crate::inflight::Role::Follower,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    res
                }
                None => run_nano_search().await,
            }
        };

        let result = if accept_async {
            let handoff = nano.background_jobs().interactive_handoff();
            let vel_cfg = nano.velocity_config();
            let vel_tracker = std::sync::Arc::clone(&progress_tracker);
            let vel_monitor = std::sync::Arc::clone(nano.workload_monitor());
            let velocity_watch = async move {
                tokio::time::sleep(std::time::Duration::from_millis(vel_cfg.check_after_ms)).await;
                let mut interval = tokio::time::interval(std::time::Duration::from_millis(250));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    let pressure = vel_monitor.pressure_state();
                    if vel_tracker.should_velocity_escalate(now_ms, pressure, &vel_cfg) {
                        return pressure;
                    }
                }
            };

            enum InteractiveRace {
                Finished(Result<std::sync::Arc<SearchResponse>, SearchError>),
                Timeout,
                VelocityExceeded(crate::nano_ocsf::PressureState),
            }

            let race = tokio::select! {
                res = interactive => InteractiveRace::Finished(res),
                _ = tokio::time::sleep(handoff) => InteractiveRace::Timeout,
                pressure = velocity_watch => InteractiveRace::VelocityExceeded(pressure),
            };

            match race {
                InteractiveRace::Finished(res) => res,
                InteractiveRace::Timeout => {
                    if let Some(rid) = request.request_id.as_deref() {
                        nano.cancel_inflight_query(rid);
                    }
                    cancel_token.cancel();
                    let outcome = super::background_jobs::submit_job(
                        &state,
                        &auth,
                        &request,
                        &scope,
                        JobOrigin::Escalated,
                    )
                    .await?;
                    record_search_query(
                        "nano_ocsf_escalated",
                        start.elapsed().as_secs_f64() * 1000.0,
                        true,
                    );
                    return Ok((
                        StatusCode::ACCEPTED,
                        super::background_jobs::job_headers(
                            cache_status_headers(false, None),
                            &outcome,
                        ),
                        Json(SearchResultResponse::Async(
                            super::background_jobs::async_response(&outcome),
                        )),
                    ));
                }
                InteractiveRace::VelocityExceeded(pressure) => {
                    if let Some(rid) = request.request_id.as_deref() {
                        nano.cancel_inflight_query(rid);
                    }
                    cancel_token.cancel();
                    tracing::info!(
                        reason = crate::nano_ocsf::workload_monitor::ESCALATION_REASON_VELOCITY_ETA,
                        pressure = pressure.as_str(),
                        elapsed_ms = start.elapsed().as_millis() as u64,
                        "Adaptive velocity ETA escalated interactive nano_ocsf search to Heavy Long-Haul job"
                    );
                    let outcome = super::background_jobs::submit_job(
                        &state,
                        &auth,
                        &request,
                        &scope,
                        JobOrigin::Escalated,
                    )
                    .await?;
                    record_search_query(
                        "nano_ocsf_velocity_escalated",
                        start.elapsed().as_secs_f64() * 1000.0,
                        true,
                    );
                    return Ok((
                        StatusCode::ACCEPTED,
                        super::background_jobs::job_headers(
                            cache_status_headers(false, None),
                            &outcome,
                        ),
                        Json(SearchResultResponse::Async(
                            super::background_jobs::async_response(&outcome),
                        )),
                    ));
                }
            }
        } else {
            // Normal expiry fires inside `InFlight::run_with_meta`'s `lead` closure at
            // `t = sync_timeout` (broadcasting `Err(SearchError::QueryTimeout)` to all coalesced
            // followers). Keep a slightly wider outer safety bound (`sync_timeout + 5s`) so a
            // waiting follower whose leader stalls can never hang forever.
            let sync_timeout =
                sync_timeout.expect("sync_timeout is always Some when !accept_async");
            let outer_safety_timeout =
                sync_timeout.saturating_add(std::time::Duration::from_secs(5));
            match tokio::time::timeout(outer_safety_timeout, interactive).await {
                Ok(res) => res,
                Err(_) => {
                    if let Some(rid) = request.request_id.as_deref() {
                        nano.cancel_inflight_query(rid);
                    }
                    cancel_token.cancel();
                    tracing::warn!(
                        timeout_secs = sync_timeout.as_secs(),
                        outer_safety_secs = outer_safety_timeout.as_secs(),
                        is_priority0,
                        elapsed_ms = start.elapsed().as_millis() as u64,
                        "Synchronous nano_ocsf search exceeded outer safety timeout while awaiting execution"
                    );
                    Err(format_sync_timeout_error(sync_timeout, is_priority0))
                }
            }
        };

        // NAN-6090: Reactive OOM / spill auto-escalation onto the Heavy Long-Haul Lane!
        // Preserves S5 invariant: ONLY callers sending `x-nano-accept-async: 1` get `202 Accepted`;
        // callers without it get HTTP `503 RESOURCE_EXHAUSTED`.
        if let Err(SearchError::ResourceExhausted(ref reason)) = result {
            if accept_async {
                tracing::warn!(
                    error = %reason,
                    "Interactive nano_ocsf search exhausted resource budget; auto-escalating to Heavy Long-Haul job"
                );
                let outcome = super::background_jobs::submit_job(
                    &state,
                    &auth,
                    &request,
                    &scope,
                    JobOrigin::Escalated,
                )
                .await?;
                record_search_query(
                    "nano_ocsf_oom_escalated",
                    start.elapsed().as_secs_f64() * 1000.0,
                    true,
                );
                return Ok((
                    StatusCode::ACCEPTED,
                    super::background_jobs::job_headers(
                        cache_status_headers(false, None),
                        &outcome,
                    ),
                    Json(SearchResultResponse::Async(
                        super::background_jobs::async_response(&outcome),
                    )),
                ));
            }
        }

        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("nano_ocsf", duration_ms, result.is_ok());
        let follower = followed.load(std::sync::atomic::Ordering::Relaxed);
        let response_arc = result?;
        if should_cache_nano_search_response(cacheable, follower, &response_arc)
            && estimate_search_response_json_bytes(&response_arc)
                <= MAX_SEARCH_CACHE_EST_UNCOMPRESSED_BYTES
        {
            if let Some(ref cache) = state.result_cache {
                let cache = cache.clone();
                let key = nano_cache_key;
                let resp_arc = std::sync::Arc::clone(&response_arc);
                tokio::spawn(async move {
                    cache
                        .set_cached_with_ttl_owned(key, ArcSerialize(resp_arc), nano_ttl_secs)
                        .await;
                });
            }
        }
        let mut response = std::sync::Arc::try_unwrap(response_arc)
            .unwrap_or_else(|arc| (*arc).clone());
        apply_nano_response_truncated_flag(&mut response, &request, &request_headers);
        response.server_wall_ms = Some(handler_started.elapsed().as_millis() as u64);
        response.queue_wait_ms = Some(if follower {
            0
        } else {
            leader_queue_wait_ms.load(std::sync::atomic::Ordering::Relaxed)
        });
        let mut headers = cache_status_headers(false, None);
        if share_key.is_some() {
            headers.insert(
                INFLIGHT_HEADER,
                axum::http::HeaderValue::from_static(if follower { "follower" } else { "leader" }),
            );
        }
        return Ok((
            StatusCode::OK,
            headers,
            Json(SearchResultResponse::Sync(response)),
        ));
    }

    // ClickHouse guard: `dataset="deviations"` / `"deviation"` is strictly `nano/spool`-only.
    reject_clickhouse_deviations_dataset(&request.query, request.dataset.as_deref())?;

    // NAN-4915: a hand-off must be able to KILL the interactive query it
    // replaces, which needs a known query id. Assign one when the client did
    // not (only for hand-off-eligible requests — other paths are unchanged).
    // Only a FIRST page may be handed off: a job stores the whole result from
    // row 0, so a later page (`offset > 0`) of an interactive result must stay
    // interactive rather than become a job whose first page is the wrong rows.
    let accept_async = accept_async && request.offset.unwrap_or(0) == 0;
    // NAN-5277: a `| ai` search is never handed off (see `handoff_eligible`).
    let ai_search = !parsed_query.handoff_eligible();
    let accept_async = accept_async && !ai_search;
    // An explicit `async_mode` `| ai` search runs interactively instead of as
    // a job (the web client's async fallback already handles a sync answer);
    // `POST /api/search/jobs` refuses it.
    if ai_search {
        request.async_mode = false;
    }
    if accept_async && !request.async_mode && request.request_id.is_none() {
        request.request_id = Some(uuid::Uuid::now_v7().to_string());
    }
    // NAN-4915 (Codex P1-2): a hand-off must continue the SAME search. Freeze
    // relative `earliest=`/`latest=` once, at arrival, and run the interactive
    // attempt on the frozen request too — otherwise the job would re-resolve
    // `-1h` against its own, later clock.
    if accept_async && !request.async_mode {
        request = nanosiem_core::search::background::freeze_time_window(&request, chrono::Utc::now())
            .map_err(SearchError::from)?;
        parsed_query.refresh_if_changed(&request.query);
    }

    if let Some(request_id) = request.request_id.clone() {
        // NAN-2100: reserve under the CREDENTIAL (see `reserve_query_owner`).
        reserve_query_owner(&state, request_id, auth.credential_principal_id()).await?;
    }

    // The job owner (durable jobs, settled reuse) stays the credential subject;
    // admission counts against the owning user (NAN-4928 review P1).
    let user_id = auth.claims.sub;
    let admission_user = super::admission_user(&auth)?;
    let priority = resolved_lanes.admission_priority;

    // Async mode — NAN-4915: a durable background job (PG lease + CH rows),
    // attaching to the caller's identical live job if there is one. Returns
    // the job id immediately for polling.
    if request.async_mode {
        let outcome =
            super::background_jobs::submit_job(&state, &auth, &request, &scope, JobOrigin::Submitted)
                .await?;
        return Ok((
            StatusCode::OK,
            super::background_jobs::job_headers(cache_status_headers(false, None), &outcome),
            Json(SearchResultResponse::Async(
                super::background_jobs::async_response(&outcome),
            )),
        ));
    }

    // NAN-3077: the tree preview and the exact job pages own the expensive
    // work; the progressive answer is a pending marker.
    if progressive_views && request.dataset.as_deref().unwrap_or("logs") == "logs" {
        if let Some(mut response) = parsed_query.deferred_tree_marker(&request)? {
            response.server_wall_ms = Some(handler_started.elapsed().as_millis() as u64);
            response.queue_wait_ms = Some(0);
            return Ok((StatusCode::OK, cache_status_headers(false, None), Json(SearchResultResponse::Sync(response))));
        }
    }

    // NAN-3809: a settled absolute window this caller already ran as a
    // durable job (same attach identity: query, window, flags, owner and both
    // halves of the effective scope) is re-served through that job's result
    // pages instead of re-running the search. Only for callers that accept a
    // job answer, and not for an explicit `use_cache: false` or a bypass.
    // NAN-4928 review P2: a probe of a hidden source must reach the audited
    // source gate, so it never takes the reuse or cache fast paths.
    let probes_hidden_source = parsed_query.names_denied_source(scope.deny_set());
    // NAN-5437: refuse an AI search's restricted command before any fast path
    // (settled reuse, result cache, a shared run) can answer it.
    {
        let limits = state.search.query_limits();
        let allowed = limits.read().await.ai_allowed_commands().to_vec();
        parsed_query.enforce_ai_command_policy(&allowed, "search")?;
    }
    if accept_async && !probes_hidden_source && crate::cache::reads_result_cache(bypass, explicit_use_cache) {
        let now = chrono::Utc::now();
        if let Some(job) = state
            .background_jobs
            .settled_reuse(&request, user_id, &scope, now)
            .await
            .map_err(SearchError::from)?
        {
            record_search_query("piped_settled_reuse", 0.0, true);
            let age = job
                .finished_at
                .map(|finished| (now - finished).num_seconds().max(0) as u64);
            let outcome = nanosiem_core::search::background::SubmitOutcome { job, attached: true };
            tracing::info!(job_id = %outcome.job.public_id(), "Settled search re-served from a finished background job");
            return Ok((
                StatusCode::OK,
                super::background_jobs::job_headers(cache_status_headers(true, age), &outcome),
                Json(SearchResultResponse::Async(
                    super::background_jobs::async_response(&outcome),
                )),
            ));
        }
    }

    // Check search result cache (Valkey/Redis). NAN-1595: skip on refresh
    // bypass; stamp x-nano-cache hit/age so the UI can show the cached notice.
    // NAN-1799: the effective deny-set is folded into the cache key (computed
    // above, BEFORE this lookup) so differently-scoped users never share an
    // entry. NAN-4664: `use_cache` is tri-state; an explicit `false` skips
    // this read (a fresh run that still writes and still shares).
    if !probes_hidden_source && crate::cache::reads_result_cache(bypass, explicit_use_cache) {
        if let Some(ref cache) = state.result_cache {
            if let Some(mut cached) = cache.get(&request, &scope).await {
                record_search_query("piped_cached", 0.0, true);
                let age = cache
                    .age_secs(&crate::cache::SearchResultCache::cache_key(&request, &scope))
                    .await;
                cached.server_wall_ms = Some(handler_started.elapsed().as_millis() as u64);
                cached.queue_wait_ms = Some(0);
                return Ok((
                    StatusCode::OK,
                    cache_status_headers(true, age),
                    Json(SearchResultResponse::Sync(cached)),
                ));
            }
        }
    }

    // Synchronous execution (cache miss). NAN-701: sync path now also goes
    // through the admission controller — previously it bypassed the
    // per-user limit / queue / timeout entirely, so dashboard panel
    // refreshes overshot `max_concurrent_queries_for_user`.
    let start = Instant::now();
    // NAN-4664: identical searches already running share one run (the
    // leader holds the admission slot; followers take none). Fresh, not
    // cached, so it applies to `use_cache: false` and bypass refreshes too.
    // The identity folds the caller's effective deny sets, so a caller never
    // follows a run computed under a wider (or different) scope.
    let share_key = (!progressive_views && parsed_query.share_eligible(scope.deny_set())).then(|| {
        crate::cache::SearchResultCache::inflight_key_for(
            &request,
            &scope,
            &inflight_authority_fingerprint(priority),
        )
    });
    // Set when this request followed another's run (an atomic: the handler
    // future must stay Send).
    let followed = std::sync::atomic::AtomicBool::new(false);
    let run_search = || {
        let search_fut = nanosiem_core::search::streaming::DEFER_LATERAL_VIEW.scope(
            progressive_views,
            state
                .search
                .search_with_admission(request.clone(), admission_user, priority, &scope),
        );
        async move { search_fut.await.map(std::sync::Arc::new) }
    };
    let interactive = async {
        match share_key.as_deref() {
            Some(key) => {
                let (result, role) = crate::inflight::searches()
                    .run(key, run_search, crate::inflight::query_determined_failure)
                    .await;
                followed.store(
                    role == crate::inflight::Role::Follower,
                    std::sync::atomic::Ordering::Relaxed,
                );
                result
            }
            None => run_search().await,
        }
    };
    let result = if accept_async {
        // NAN-4915 hand-off: the interactive budget bounds how long this
        // request may hold an interactive admission slot. Past it, the query is
        // KILLed (its permit is released when the future drops) and the search
        // continues as a durable background job on the background permit pool.
        let handoff = state.background_jobs.config().interactive_handoff;
        match tokio::time::timeout(handoff, interactive).await {
            Ok(result) => result,
            Err(_elapsed) => {
                if let Some(request_id) = request.request_id.as_deref() {
                    if let Err(e) = state.search.cancel_query(request_id).await {
                        tracing::warn!(error = %e, %request_id, "Could not KILL the interactive query being handed off");
                    }
                }
                let outcome = super::background_jobs::submit_job(
                    &state,
                    &auth,
                    &request,
                    &scope,
                    JobOrigin::Escalated,
                )
                .await?;
                record_search_query("piped_escalated", start.elapsed().as_secs_f64() * 1000.0, true);
                tracing::info!(
                    job_id = %outcome.job.public_id(),
                    attached = outcome.attached,
                    handoff_secs = handoff.as_secs(),
                    "Interactive search handed off to a background job"
                );
                return Ok((
                    StatusCode::OK,
                    super::background_jobs::job_headers(cache_status_headers(false, None), &outcome),
                    Json(SearchResultResponse::Async(
                        super::background_jobs::async_response(&outcome),
                    )),
                ));
            }
        }
    } else {
        interactive.await
    };
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    record_search_query("piped", duration_ms, result.is_ok());

    // Cache successful results in the background, keyed under the scope the
    // query executed with. NAN-4664: a follower's result is the leader's,
    // which the leader writes. Fable rc17 P1 #7: never cache degraded/partial results.
    let follower = followed.load(std::sync::atomic::Ordering::Relaxed);
    if let (Ok(response_arc), false) = (&result, follower || progressive_views) {
        if !crate::cache::response_has_uncacheable_warnings(response_arc.warnings.as_deref())
            && estimate_search_response_json_bytes(response_arc)
                <= MAX_SEARCH_CACHE_EST_UNCOMPRESSED_BYTES
        {
            if let Some(ref cache) = state.result_cache {
                let cache = cache.clone();
                let req = request.clone();
                let scope_for_cache = scope.clone();
                let resp = std::sync::Arc::clone(response_arc);
                tokio::spawn(async move {
                    cache.set(&req, &*resp, &scope_for_cache).await;
                });
            }
        }
    }

    let mut headers = cache_status_headers(false, None);
    if share_key.is_some() {
        headers.insert(
            INFLIGHT_HEADER,
            axum::http::HeaderValue::from_static(if follower { "follower" } else { "leader" }),
        );
    }
    let response_arc = result?;
    let mut response =
        std::sync::Arc::try_unwrap(response_arc).unwrap_or_else(|arc| (*arc).clone());
    let is_agent_query = request_headers
        .get("x-nano-query-class")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("agent"))
        || nanosiem_core::search::ai_command_policy::current_search_origin()
            == nanosiem_core::search::ai_command_policy::SearchOrigin::Ai;
    if !response.truncated
        && (nanosiem_core::search::compute_truncated_from_warnings(response.warnings.as_deref())
            || ((is_agent_query || request.limit.is_none())
                && request.offset.unwrap_or(0) == 0
                && (response.results.len() as u64) < response.total_count))
    {
        response.truncated = true;
    }
    response.server_wall_ms = Some(handler_started.elapsed().as_millis() as u64);
    if follower {
        // A follower waits on the in-flight leader, not the admission queue.
        response.queue_wait_ms = Some(0);
    }
    Ok((StatusCode::OK, headers, Json(SearchResultResponse::Sync(response))))
}

/// Response for cancel_search endpoint
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CancelSearchResponse {
    /// Whether a query was actually cancelled
    pub cancelled: bool,
}

/// Cancel a running search query
///
/// Cancels a running query by its client-provided request_id.
/// Returns cancelled=true if a query was found and killed, cancelled=false if no matching query was running.
#[utoipa::path(
    delete,
    path = "/api/search/{request_id}",
    tag = "search",
    params(
        ("request_id" = String, Path, description = "Client-provided request ID of the running query")
    ),
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Cancellation result", body = CancelSearchResponse),
        (status = 400, description = "Query error", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
    )
)]
pub async fn cancel_search(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    Path(request_id): Path<String>,
) -> Result<Json<CancelSearchResponse>, SearchError> {
    // NAN-2100: cancellation is a destructive search-plane operation — it issues
    // ClickHouse `KILL QUERY` against the data/count/histogram/field-stats ids
    // and fans out across replicas. It must take the SAME capability gate as
    // every other search route, BEFORE any registry lookup or engine call, so
    // revoking `search:execute` also revokes the ability to terminate searches.
    require_search_execute(&auth)?;

    tracing::info!("Received cancel request for request_id: {}", request_id);

    // NAN-5723: no valid search can own an id that fails validation, and
    // killing its derived ids could hit another principal's companions.
    if nanosiem_core::search::companion_query_id::validate_client_request_id(&request_id).is_err() {
        return Ok(Json(CancelSearchResponse { cancelled: false }));
    }

    let can_admin_cancel = auth.administers_every_tenant();
    if !can_admin_cancel {
        // NAN-2100: compare the CREDENTIAL that started the query, resolved
        // through the named accessor rather than raw `claims.sub` (see
        // `AuthContext::credential_principal_id`). One human's separate api keys
        // are separate principals: a zero-permission key must not be able to
        // kill work started by a more privileged key of the same owner.
        // Interactive sessions of one human deliberately remain a SINGLE
        // principal — the authorization subject is the user, and per-session
        // isolation is not part of this boundary.
        let principal = auth.credential_principal_id();
        let local_owner = state
            .search
            .query_tracker()
            .get(&request_id)
            .and_then(|info| info.owner_principal_id);
        let owner = if local_owner.is_some() {
            local_owner
        } else {
            match state.shared_query_owner(&request_id).await {
                Ok(owner) => owner,
                // Fail closed: an unavailable ownership registry is not
                // permission to cancel. `None` never matches a principal.
                Err(error) => {
                    tracing::warn!(%error, %request_id, "Shared query ownership unavailable during cancellation");
                    None
                }
            }
        };
        if owner != Some(principal) {
            return Ok(Json(CancelSearchResponse { cancelled: false }));
        }
    }

    let cancelled = state.search.cancel_query(&request_id).await.map_err(|e| {
        tracing::error!(error = %e, request_id = %request_id, "Failed to cancel query");
        SearchError::QueryError("Failed to cancel query".to_string())
    })?;

    if cancelled {
        tracing::info!("Successfully cancelled query: {}", request_id);
    } else {
        tracing::debug!("No running query found for request_id: {}", request_id);
    }

    Ok(Json(CancelSearchResponse { cancelled }))
}

/// Execute a raw SQL query (SELECT only)
#[utoipa::path(
    post,
    path = "/api/search/sql",
    tag = "search",
    request_body = RawSqlRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "SQL search results", body = SearchResponse),
        (status = 400, description = "Invalid SQL or query error", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error", body = ErrorResponse),
    )
)]
pub async fn search_sql(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    Json(request): Json<RawSqlRequest>,
) -> Result<Json<SearchResponse>, SearchError> {
    // NAN-173: Gate raw SQL behind dedicated permission
    if !auth.claims.has_permission(permissions::SEARCH_SQL) {
        return Err(SearchError::Forbidden(
            "Raw SQL queries require the search:sql permission".to_string(),
        ));
    }

    // NAN-6084: native `nano_ocsf` read-only DuckDB SQL over nanostore OCSF segments
    // with strict read-only / no-file-escape / timeout / RBAC / tenant guards.
    if let Some(ref nano) = state.nano_ocsf {
        if auth.denied_sources.is_restricted() {
            return Err(SearchError::BadRequest(
                "Raw SQL is not permitted for source-scoped principals".to_string(),
            ));
        }
        request.time_range.validate().map_err(SearchError::from)?;
        let scope = effective_scope_for_caller(&auth);
        let allow_enrichment_views = auth.claims.has_permission(permissions::ENRICHMENTS_VIEW);
        let admission_user = super::admission_user(&auth)?;
        let adm_started = Instant::now();
        let sql_priority = if auth.agent_credential {
            nanosiem_core::search::QueryPriority::Analytics
        } else {
            nanosiem_core::search::QueryPriority::Interactive
        };
        let _permit = if let Some(controller) = state.search.admission_controller() {
            let adm_id = format!("nano-sql-{}", uuid::Uuid::now_v7());
            Some(
                controller
                    .acquire(&adm_id, admission_user, sql_priority)
                    .await
                    .map_err(|e| SearchError::AdmissionDenied(e.to_string()))?,
            )
        } else {
            None
        };
        let queue_wait_ms = adm_started.elapsed().as_millis() as u64;

        let offset = request.offset.unwrap_or(0);
        let requested_limit = request.limit.unwrap_or(1_000).clamp(1, 10_000);
        let fetch_limit = if auth.agent_credential {
            offset
                .saturating_add(requested_limit)
                .min(state.agentlane.quota().max_rows)
                .max(1)
        } else {
            offset.saturating_add(requested_limit).min(10_000)
        };
        let caller_tenant = auth.explicit_tenant_id();
        let tenant_nano = nano.for_tenant(caller_tenant.clone());
        let principal = if auth.agent_credential {
            auth.credential_principal_id().to_string()
        } else {
            format!("rawsql:{}", auth.credential_principal_id())
        };
        let sql_req = crate::nano_ocsf::agentlane::AgentLaneSqlRequest {
            sql: request.sql.clone(),
            time_range: Some(request.time_range.clone()),
            limit: Some(fetch_limit),
        };
        // Agent credentials stay strictly inside the isolated Agent Lane quota (QPM,
        // concurrency, timeout, DuckDB memory cap, max_rows). Interactive human SQL
        // queries continue using container-auto-sized interactive budgets.
        let interactive_sql_quota = if auth.agent_credential {
            None
        } else {
            // Carbon #480 #1 + Wave 4 P2 #6: preserve explicit `state.agentlane` custom quotas/env
            // overrides, and when `NANO_AGENTLANE_*` vars are unset (e.g. multi-VM `nano-search` pods),
            // auto-size `MAX_CONCURRENT`, `MAX_MEMORY_MB`, `DUCKDB_THREADS`, and `MAX_SCAN_ROWS` from
            // container cgroup sizing instead of inheriting the hardcoded 256 MiB `standard` tier.
            let mut sql_quota = if state.agentlane.quota().tier_name == "custom" {
                state.agentlane.quota().clone()
            } else {
                crate::nano_ocsf::agentlane::AgentLaneQuota::for_interactive_sql_from_env()
            };
            sql_quota.max_queries_per_minute = sql_quota.max_queries_per_minute.max(600);
            sql_quota.max_rows = sql_quota.max_rows.max(fetch_limit.max(1_000));
            // Align raw SQL timeout on `nano/spool` with the configured interactive search timeout
            // budget (removing the ClickHouse-era `min(30s)` clamp while honoring higher explicit
            // `NANO_AGENTLANE_TIMEOUT_SECS` / `NANO_SEARCH_QUERY_TIMEOUT_SECS` up to 300s).
            let interactive_timeout_secs =
                crate::nano_ocsf::backend::configured_interactive_search_timeout()
                    .as_secs()
                    .clamp(1, 300);
            sql_quota.timeout_secs = sql_quota
                .timeout_secs
                .max(interactive_timeout_secs)
                .clamp(1, 300);
            Some(sql_quota.clamped_to_container_sizing())
        };
        let start = Instant::now();
        let exec_res = state
            .agentlane
            .execute_sql_with_quota_and_enrichment_access(
                &tenant_nano,
                &principal,
                &sql_req,
                &scope,
                interactive_sql_quota.as_ref(),
                allow_enrichment_views,
            )
            .await;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("sql_nano_ocsf", duration_ms, exec_res.is_ok());

        let sql_resp = exec_res.map_err(|err| match err {
            crate::nano_ocsf::agentlane::AgentLaneError::SqlRejected(m)
            | crate::nano_ocsf::agentlane::AgentLaneError::BadRequest(m) => {
                SearchError::BadRequest(m)
            }
            crate::nano_ocsf::agentlane::AgentLaneError::PermissionDenied(m) => {
                SearchError::Forbidden(m)
            }
            crate::nano_ocsf::agentlane::AgentLaneError::RateLimited { .. }
            | crate::nano_ocsf::agentlane::AgentLaneError::PoolBusy { .. }
            | crate::nano_ocsf::agentlane::AgentLaneError::SqlCheckerBusy => {
                SearchError::AdmissionDenied(err.to_string())
            }
            crate::nano_ocsf::agentlane::AgentLaneError::QueryTimeout { .. }
            | crate::nano_ocsf::agentlane::AgentLaneError::QueryFailed(_) => {
                SearchError::QueryError(err.to_string())
            }
            crate::nano_ocsf::agentlane::AgentLaneError::BackendUnavailable
            | crate::nano_ocsf::agentlane::AgentLaneError::Internal(_) => {
                SearchError::InternalError(err.to_string())
            }
        })?;

        let total_count = sql_resp.rows.len() as u64;
        let sql_truncated = sql_resp.truncated;
        let results: Vec<serde_json::Value> = sql_resp
            .rows
            .into_iter()
            .skip(offset)
            .take(requested_limit)
            .map(|row| serde_json::Value::Object(row.into_iter().collect()))
            .collect();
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
        let mut response = SearchResponse {
            results,
            total_count,
            execution_time_ms: sql_resp.execution_time_ms.round().max(0.0) as u64,
            server_wall_ms: Some(start.elapsed().as_millis() as u64),
            queue_wait_ms: Some(queue_wait_ms),
            fields: Vec::new(),
            generated_sql: Some(nanosiem_core::search::display_sql::DisplaySql::for_scope(
                request.sql,
                &scope,
            )),
            histogram: None,
            warnings,
            cost_score: None,
            display_type: None,
            column_order: (!sql_resp.columns.is_empty()).then_some(sql_resp.columns),
            truncated,
            deep_scan: None,
        };
        nanosiem_core::search::external_executor::redact_search_response_for_tenant(
            &mut response,
            caller_tenant.as_deref(),
        )
        .await;
        return Ok(Json(response));
    }

    // NAN-2001: the audit-view gate now lives in ClickHouse. Derive the raw-SQL
    // identity EXPLICITLY from audit:view (fail-closed default `Hidden` →
    // `nanosiem_rawsql_noaudit` + its RESTRICTIVE `source_type!='audit'` row
    // policy). The retired `inject_audit_filter` (and the pre-validation that
    // only guarded it) are gone — no in-app SQL rewriting. Never infer audit
    // visibility from scope (§3.3).
    let audit_access = if !auth.agent_credential
        && auth.claims.has_permission(permissions::AUDIT_VIEW)
    {
        nanosiem_core::search::RawSqlAuditAccess::Visible
    } else {
        nanosiem_core::search::RawSqlAuditAccess::Hidden
    };

    // NAN-1799 FAIL-CLOSED (unchanged): raw SQL cannot be AST-injected with a
    // per-source exclusion, so the service refuses outright (SqlValidationError)
    // when the caller has ANY restricted source. Pass the SOURCE deny-set only —
    // audit is handled by the RawSqlAuditAccess identity, NOT folded into scope.
    let start = Instant::now();
    let result = state
        .search
        .search_sql(request, &auth.denied_sources, audit_access)
        .await;
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    record_search_query("sql", duration_ms, result.is_ok());

    Ok(Json(result?))
}

/// Request for explaining a query
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ExplainRequest {
    /// The piped query string to explain
    pub query: String,
    /// Time range for the query
    pub time_range: TimeRangeInput,
    /// Show SQL with table_view field pruning (matches actual search behavior)
    #[serde(default)]
    pub table_view: bool,
    /// Per-query dataset (`logs`/`spans`/`metrics`/`risk`/`signals`) so the explained SQL
    /// matches the executed source — without it, Inspect SQL shows `FROM logs`
    /// for a spans/metrics/risk query (NAN-1569, NAN-1798).
    #[serde(default)]
    pub dataset: Option<String>,
}

/// Response for explain endpoint
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ExplainResponse {
    /// The generated SQL query. Literals naming sources the caller is denied
    /// are redacted (NAN-5043); the executed SQL is unchanged.
    #[schema(value_type = String)]
    pub sql: nanosiem_core::search::display_sql::DisplaySql,
    /// Whether table_view field pruning was applied
    pub table_view: bool,
    /// Concrete execution tier selected by nano-ocsf ("header-only" | "gear1-rust" | "gear2-duckdb")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executed_gear: Option<String>,
    /// Backward-pruned OCSF columns required for this query (nano-ocsf mode)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pruned_columns: Option<Vec<String>>,
    /// Number of RBAC-authorized segments visible to this query (nano-ocsf mode)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment_count: Option<usize>,
    /// Total RBAC-authorized rows across matching segments (nano-ocsf mode)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_rows: Option<u64>,
}

/// Explain a piped query (show generated SQL without executing)
#[utoipa::path(
    post,
    path = "/api/search/explain",
    tag = "search",
    request_body = ExplainRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Generated SQL for the query", body = ExplainResponse),
        (status = 400, description = "Invalid query", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
    )
)]
pub async fn explain(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    Json(request): Json<ExplainRequest>,
) -> Result<Json<ExplainResponse>, SearchError> {
    // NAN-2028: explain() returns the generated ClickHouse SQL, so it takes the
    // same search:execute gate as search().
    require_search_execute(&auth)?;
    // NAN-5612: dataset=signals also needs detections:view.
    super::require_dataset_access(&auth, request.dataset.as_deref(), &request.query)?;
    enforce_ai_query_policy(&state, &request.query, "explain").await?;
    // NAN-1799: pass the composed scope so "Inspect SQL" renders the exact
    // gated SQL the executed path runs for this caller.
    let scope = effective_scope(&auth);
    if let Some(ref nano) = state.nano_ocsf {
        let start = Instant::now();
        let caller_tenant = auth.explicit_tenant_id();
        let cancel_token =
            std::sync::Arc::new(crate::nano_ocsf::agentlane::AgentLaneCancelToken::new());
        let cancel_id = format!("explain-{}", uuid::Uuid::now_v7());
        nano.register_inflight_cancel(cancel_id.clone(), std::sync::Arc::clone(&cancel_token));
        let _cancel_guard = CompanionInflightCancelGuard {
            nano: std::sync::Arc::clone(nano),
            cancel_id,
            cancel_token: std::sync::Arc::clone(&cancel_token),
        };
        let result = nano
            .explain_query_for_tenant_with_cancel(
                &request,
                &scope,
                caller_tenant.as_deref(),
                Some(cancel_token),
            )
            .await;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("explain", duration_ms, result.is_ok());
        return Ok(Json(result?));
    }
    reject_clickhouse_deviations_dataset(&request.query, request.dataset.as_deref())?;
    let start = Instant::now();
    let result = state
        .search
        .explain(
            &request.query,
            &request.time_range,
            request.table_view,
            request.dataset.as_deref(),
            &scope,
        )
        .await;
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    record_search_query("explain", duration_ms, result.is_ok());

    let sql = result.map_err(|e| {
        // NAN-5817: a user's query mistake logs at WARN, not as a Sentry error.
        if e.is_internal() {
            tracing::error!(error = %e, "Query explain failed");
        } else {
            tracing::warn!(error = %e, "Query explain failed");
        }
        // Surface user-actionable generation guardrails (see the SqlGenError
        // mapping in error.rs); mask internal failures.
        // FieldNotFound is the input-side field-validation rejection (NAN-1354)
        // — /api/search surfaces it verbatim via the From impl in error.rs, so
        // explain must match instead of masking it as "Query processing failed"
        // (NAN-1396). Only the user's own field names are echoed.
        if matches!(e, nanosiem_core::SearchError::FieldNotFound { .. }) {
            return e.into();
        }
        // NAN-2241: a syntax error is the author's own query coming back at
        // them — /api/search surfaces it (structured, with position and
        // suggestions) via the From impl in error.rs, and explain masked it as
        // "Query processing failed", stranding anyone iterating on a `rex`
        // pattern in Inspect SQL with no idea what was wrong. Echoes only the
        // caller's own input.
        if matches!(
            e,
            nanosiem_core::SearchError::ParseError(_)
                | nanosiem_core::SearchError::StructuredParseError { .. }
        ) {
            return e.into();
        }
        if let nanosiem_core::SearchError::SqlGenError(ref msg) = e {
            if nanosiem_core::search::sql_gen_message_is_user_facing(msg) {
                return SearchError::QueryError(msg.clone());
            }
        }
        SearchError::QueryError("Query processing failed".to_string())
    })?;
    Ok(Json(ExplainResponse {
        sql: nanosiem_core::search::display_sql::DisplaySql::for_scope(sql, &scope),
        table_view: request.table_view,
        executed_gear: None,
        pruned_columns: None,
        segment_count: None,
        total_rows: None,
    }))
}

/// Request for fetching a log event by ID
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct FetchLogRequest {
    /// The log event ID
    pub id: String,
    /// Time range hint (for partition pruning)
    pub time_range: Option<TimeRangeInput>,
    /// Source type hint (NAN-1032). When provided, the query can use the
    /// `(source_type, timestamp, ...)` PK index for a tight range read instead
    /// of scanning every source_type's marks within the time window. Without
    /// this hint, S3-backed historical lookups take 12–60s vs <1s with it.
    pub source_type: Option<String>,
    /// Dataset the expanded row came from (NAN-6140): `logs` (default),
    /// `signals`, `spans`, `metrics` or `risk`. Also accepted as the `dataset`
    /// query parameter; the body value wins when both are set.
    #[serde(default)]
    pub dataset: Option<String>,
}

/// Optional query parameters for `POST /api/search/log` (NAN-6140).
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FetchLogQuery {
    /// Dataset the expanded row came from: `logs` (default), `signals`,
    /// `spans`, `metrics` or `risk`. Unknown values are rejected with 400.
    pub dataset: Option<String>,
}

/// Resolve the row-expand dataset from the body / query parameter (body wins).
/// Absent or blank → `logs`; an unrecognized name is a 400 rather than a silent
/// fallback to the logs table.
fn resolve_fetch_log_dataset(
    body: Option<&str>,
    query: Option<&str>,
) -> Result<(nanosiem_core::query::Dataset, Option<String>), SearchError> {
    let raw = body
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| query.map(str::trim).filter(|s| !s.is_empty()));
    let Some(raw) = raw else {
        return Ok((nanosiem_core::query::Dataset::Logs, None));
    };
    match nanosiem_core::query::Dataset::from_selector_strict(raw) {
        Some(ds) => Ok((ds, Some(raw.to_ascii_lowercase()))),
        None => Err(SearchError::QueryError(format!(
            "Unknown dataset '{}': expected logs, signals, spans, metrics or risk",
            raw.chars().take(64).collect::<String>()
        ))),
    }
}

/// Response for fetch_log endpoint
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct FetchLogResponse {
    /// The full log event as JSON
    pub event: Option<serde_json::Value>,
}

/// Fetch a single log event by ID (for row expansion)
///
/// Used when user expands a row in table_view mode to fetch full event data.
/// Much faster than SELECT * for all results since it only fetches one row.
#[utoipa::path(
    post,
    path = "/api/search/log",
    tag = "search",
    params(FetchLogQuery),
    request_body = FetchLogRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Full log event data", body = FetchLogResponse),
        (status = 400, description = "Query error or unknown dataset", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "dataset=signals without detections:view"),
    )
)]
pub async fn fetch_log(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    axum::extract::Query(params): axum::extract::Query<FetchLogQuery>,
    Json(request): Json<FetchLogRequest>,
) -> Result<Json<FetchLogResponse>, SearchError> {
    // NAN-2028: fetch-by-id is a search-surface read (returns a full log event),
    // so it takes the same search:execute gate — effective_scope below is a
    // deny-set that defaults OPEN and is not an authz check on its own.
    require_search_execute(&auth)?;
    // NAN-6140: the row may come from a non-logs dataset; validate it and apply
    // the same dataset gate as /api/search (signals needs detections:view).
    let (dataset, dataset_name) =
        resolve_fetch_log_dataset(request.dataset.as_deref(), params.dataset.as_deref())?;
    super::require_dataset_access(&auth, dataset_name.as_deref(), "")?;
    // A signals row's `source_type` is the MATCHED log's source, not the stored
    // finding's, so it must not narrow the lookup.
    let source_type_hint = match dataset {
        nanosiem_core::query::Dataset::Logs => request.source_type.as_deref(),
        _ => None,
    };
    // NAN-694 / NAN-1799: callers must not retrieve denied rows by direct id —
    // audit (without audit:view) or any source-scope-denied source_type. The
    // composed ScopeSet is applied at the SQL layer to match the rest of the
    // search surface.
    let scope = effective_scope(&auth);

    if let Some(ref nano) = state.nano_ocsf {
        let start = Instant::now();
        let caller_tenant = auth.explicit_tenant_id();
        let (id, tenant) = (request.id.clone(), caller_tenant.clone());
        let window = request
            .time_range
            .as_ref()
            .map(|tr| (tr.start.timestamp_millis(), tr.end.timestamp_millis()));
        let source_type = source_type_hint.map(str::to_string);
        let result = run_companion(&state, &auth, "agent-log", nano, Default::default(), |nano| async move {
            nano.fetch_log_by_id_with_hints_for_tenant(
                &id,
                &scope,
                tenant.as_deref(),
                window,
                source_type.as_deref(),
            )
            .await
        })
        .await;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("fetch_log", duration_ms, result.is_ok());
        let mut event = result?;
        if let Some(ref mut row) = event {
            nanosiem_core::search::external_executor::redact_log_row_for_tenant(
                row,
                caller_tenant.as_deref(),
            )
            .await;
        }
        return Ok(Json(FetchLogResponse { event }));
    }

    let _agent_permit = acquire_agent_companion_permit(&state, &auth, "agent-log").await?;
    if matches!(dataset, nanosiem_core::query::Dataset::Deviations) {
        return Err(clickhouse_deviations_unsupported_error());
    }
    let start = Instant::now();
    let result = state
        .search
        .fetch_log_by_id_in_dataset(
            &request.id,
            request.time_range.as_ref(),
            source_type_hint,
            dataset,
            &scope,
        )
        .await;
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    record_search_query("fetch_log", duration_ms, result.is_ok());

    match result {
        Ok(event) => Ok(Json(FetchLogResponse { event })),
        Err(e) => {
            tracing::error!(error = %e, log_id = %request.id, "Failed to fetch log");
            Err(SearchError::QueryError(
                "Failed to fetch log event".to_string(),
            ))
        }
    }
}

/// Get prevalence artifacts for a search query
///
/// Extracts distinct domains, hashes, and IPs from logs matching the query,
/// then returns their prevalence data for visualization. This runs asynchronously
/// after the main search to avoid slowing down initial results.
#[utoipa::path(
    post,
    path = "/api/search/prevalence-artifacts",
    tag = "search",
    request_body = SearchRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Prevalence scatter data for matched artifacts", body = PrevalenceScatterData),
        (status = 400, description = "Query error", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 500, description = "Internal server error", body = ErrorResponse),
    )
)]
pub async fn prevalence_artifacts(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    crate::cache::CacheBypass(bypass): crate::cache::CacheBypass,
    Json(request): Json<SearchRequest>,
) -> Result<(axum::http::HeaderMap, Json<PrevalenceScatterData>), SearchError> {
    // NAN-2028: runs a query over the log store — same search:execute gate.
    require_search_execute(&auth)?;
    // Carbon-15 P1-6: enforce dataset=signals access gate consistently with /api/search.
    super::require_dataset_access(&auth, request.dataset.as_deref(), &request.query)?;
    enforce_ai_query_policy(&state, &request.query, "prevalence_artifacts").await?;
    if state.nano_ocsf.is_none() {
        reject_clickhouse_deviations_dataset(&request.query, request.dataset.as_deref())?;
    }
    // NAN-1799: the service injects the composed deny-set into the nPL path
    // itself — no more pre-rewrite of request.query here.
    let scope = effective_scope(&auth);
    let caller_tenant = auth.explicit_tenant_id();

    // NAN-1593: the prevalence-artifacts scatter fires on every search-page
    // load / shared-link follow, separately from the main search — cache it
    // through the same Valkey layer so reloads don't re-extract artifacts
    // and re-run their prevalence lookups. Keyed on the tenant, raw `query`,
    // time range, dataset, and caller's effective deny-set.
    let norm_query = crate::cache::normalize_query(&request.query);
    let cache_key = crate::cache::SearchResultCache::companion_key(
        "prevart",
        &[
            caller_tenant.as_deref().unwrap_or("").as_bytes(),
            norm_query.as_bytes(),
            request.time_range.start.timestamp_micros().to_string().as_bytes(),
            request.time_range.end.timestamp_micros().to_string().as_bytes(),
            request.dataset.as_deref().unwrap_or("logs").as_bytes(),
        ],
        &scope,
    );
    let nano_cache_ttl = state.nano_ocsf.is_some().then(|| {
        nano_companion_cache_ttl_secs(&request.query, request.time_range.end, chrono::Utc::now())
    });
    let read_cache = !bypass && nano_cache_ttl.map_or(true, |ttl| ttl.is_some());
    if read_cache {
        if let Some(cache) = state.result_cache.as_ref() {
            if let Some(mut cached) = cache
                .get_cached::<PrevalenceScatterData>(&cache_key)
                .await
                .filter(should_cache_prevalence_scatter)
            {
                redact_prevalence_scatter_for_tenant(&mut cached, caller_tenant.as_deref()).await;
                record_search_query("prevalence_artifacts_cached", 0.0, true);
                let age = cache.age_secs(&cache_key).await;
                return Ok((crate::cache::cache_status_headers(true, age), Json(cached)));
            }
        }
    }

    if let Some(ref nano) = state.nano_ocsf {
        let start = Instant::now();
        let tenant = caller_tenant.clone();
        let result = run_companion(&state, &auth, "agent-prevart", nano, Default::default(), |nano| async move {
            nano.prevalence_artifacts_for_tenant(&request, &scope, tenant.as_deref()).await
        })
        .await;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("prevalence_artifacts", duration_ms, result.is_ok());
        let mut response = result?;
        redact_prevalence_scatter_for_tenant(&mut response, caller_tenant.as_deref()).await;
        if should_cache_prevalence_scatter(&response) {
            if let (Some(cache), Some(Some(ttl_secs))) =
                (state.result_cache.as_ref(), nano_cache_ttl)
            {
                let cache = cache.clone();
                let resp = response.clone();
                tokio::spawn(async move {
                    cache.set_cached_with_ttl(&cache_key, &resp, ttl_secs).await;
                });
            }
        }
        return Ok((crate::cache::cache_status_headers(false, None), Json(response)));
    }

    let _agent_permit = acquire_agent_companion_permit(&state, &auth, "agent-prevart").await?;
    let start = Instant::now();
    let result = state.search.get_prevalence_artifacts(&request, &scope).await;
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    record_search_query("prevalence_artifacts", duration_ms, result.is_ok());

    match &result {
        Ok(_) => tracing::info!("Prevalence artifacts completed in {:.2}ms", duration_ms),
        Err(e) => log_prevalence_artifacts_failure(e),
    }

    let mut response = result?;
    redact_prevalence_scatter_for_tenant(&mut response, caller_tenant.as_deref()).await;
    if should_cache_prevalence_scatter(&response) {
        if let Some(cache) = state.result_cache.as_ref() {
            let cache = cache.clone();
            let resp = response.clone();
            tokio::spawn(async move {
                cache.set_cached(&cache_key, &resp).await;
            });
        }
    }

    Ok((crate::cache::cache_status_headers(false, None), Json(response)))
}

/// Get field statistics for a search query (async, separate from main search)
///
/// Called in the background after search results load. Returns topK values
/// and cardinality (uniq) for all fields, enabling accurate field panel badges.
#[utoipa::path(
    post,
    path = "/api/search/field-stats",
    tag = "search",
    request_body = FieldStatsRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Field statistics with cardinality", body = FieldStatsResponse),
        (status = 400, description = "Query error", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
    )
)]
pub async fn field_stats_for_query(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    crate::cache::CacheBypass(bypass): crate::cache::CacheBypass,
    Json(request): Json<FieldStatsRequest>,
) -> Result<(axum::http::HeaderMap, Json<FieldStatsResponse>), SearchError> {
    // NAN-2028: runs a query over the log store — same search:execute gate.
    require_search_execute(&auth)?;
    // NAN-5612: dataset=signals also needs detections:view.
    super::require_dataset_access(&auth, request.dataset.as_deref(), &request.query)?;
    enforce_ai_query_policy(&state, &request.query, "field_stats").await?;
    // NAN-1799: the service injects the composed deny-set into the nPL path
    // itself — no more pre-rewrite of the query here.
    let scope = effective_scope(&auth);
    let caller_tenant = auth.explicit_tenant_id();
    let query = request.query.clone();
    if state.nano_ocsf.is_none() {
        reject_clickhouse_deviations_dataset(&query, request.dataset.as_deref())?;
    }

    let time_range = TimeRangeInput {
        start: request.start,
        end: request.end,
    };

    // NAN-1593: the field-stats panel fires on every search-page load and
    // shared-link follow, separately from the main search — cache it through
    // the same Valkey layer so reloads don't re-run the aggregation. Keyed
    // on tenant, raw `query`, time range, column subset, dataset, and scope.
    let norm_query = crate::cache::normalize_query(&query);
    let cache_key = crate::cache::SearchResultCache::companion_key(
        "fstats",
        &[
            caller_tenant.as_deref().unwrap_or("").as_bytes(),
            norm_query.as_bytes(),
            request.start.timestamp_micros().to_string().as_bytes(),
            request.end.timestamp_micros().to_string().as_bytes(),
            // JSON-encode (not join) so a comma in a column name can't shift the
            // boundary — ["a,b"] must not collide with ["a","b"] (NAN-1593 review).
            serde_json::to_string(&request.columns).unwrap_or_default().as_bytes(),
            request.dataset.as_deref().unwrap_or("logs").as_bytes(),
        ],
        &scope,
    );
    let nano_cache_ttl = state.nano_ocsf.is_some().then(|| {
        nano_companion_cache_ttl_secs(&request.query, request.end, chrono::Utc::now())
    });
    let read_cache = !bypass && nano_cache_ttl.map_or(true, |ttl| ttl.is_some());
    if read_cache {
        if let Some(cache) = state.result_cache.as_ref() {
            if let Some(mut cached) = cache
                .get_cached::<FieldStatsResponse>(&cache_key)
                .await
                .filter(should_cache_field_stats)
            {
                redact_field_stats_response_for_tenant(&mut cached, caller_tenant.as_deref()).await;
                record_search_query("field_stats_cached", 0.0, true);
                let age = cache.age_secs(&cache_key).await;
                return Ok((crate::cache::cache_status_headers(true, age), Json(cached)));
            }
        }
    }

    if let Some(ref nano) = state.nano_ocsf {
        let cancel_token =
            std::sync::Arc::new(crate::nano_ocsf::agentlane::AgentLaneCancelToken::new());
        let cancel_id = if let Some(rid) = request.request_id.clone() {
            reserve_query_owner(&state, rid.clone(), auth.credential_principal_id()).await?;
            format!("{rid}-fstats")
        } else {
            format!("fstats-{}", uuid::Uuid::now_v7())
        };
        nano.register_inflight_cancel(cancel_id.clone(), std::sync::Arc::clone(&cancel_token));
        let _cancel_guard = CompanionInflightCancelGuard {
            nano: std::sync::Arc::clone(nano),
            cancel_id,
            cancel_token: std::sync::Arc::clone(&cancel_token),
        };
        let start = Instant::now();
        let tenant = caller_tenant.clone();
        let result = run_companion(&state, &auth, "agent-fstats", nano, cancel_token, |nano| async move {
            nano.field_stats_for_query_for_tenant_with_cancel(&request, &scope, tenant.as_deref(), None)
                .await
        })
        .await;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("field_stats", duration_ms, result.is_ok());
        let mut response = result?;
        redact_field_stats_response_for_tenant(&mut response, caller_tenant.as_deref()).await;
        if should_cache_field_stats(&response) {
            if let (Some(cache), Some(Some(ttl_secs))) =
                (state.result_cache.as_ref(), nano_cache_ttl)
            {
                let cache = cache.clone();
                let resp = response.clone();
                tokio::spawn(async move {
                    cache.set_cached_with_ttl(&cache_key, &resp, ttl_secs).await;
                });
            }
        }
        return Ok((crate::cache::cache_status_headers(false, None), Json(response)));
    }

    // NAN-1428: reserve ownership of the request_id so the cancel endpoint
    // can authorize killing the derived `{request_id}-fstats` query even
    // after the main search has completed and unregistered the id.
    if let Some(rid) = request.request_id.clone() {
        // NAN-2100: reserve under the CREDENTIAL (see `reserve_query_owner`).
        reserve_query_owner(&state, rid, auth.credential_principal_id()).await?;
    }

    // NAN-1427: admission-gated, with the derived companion query_id and
    // per-priority CH settings. `columns` (when sent by the UI) reduces the
    // stat'd column set to what the field panel actually renders.
    let outcome = state
        .search
        .get_field_stats_with_admission(
            &query,
            &time_range,
            request.columns.as_deref(),
            request.request_id.as_deref(),
            super::admission_user(&auth)?,
            companion_query_priority(&auth),
            request.dataset.as_deref(),
            &scope,
        )
        .await?;
    let sampled = outcome.sampled();
    let partial_reason = outcome.partial_reason().map(str::to_string);
    let fields = outcome.fields;
    let total_events = fields.iter().map(|f| f.count).max().unwrap_or(0);

    let mut response = FieldStatsResponse {
        fields,
        total_events,
        rows_examined: outcome.rows_examined,
        row_cap: outcome.row_cap,
        sampled,
        partial: partial_reason.is_some(),
        partial_reason,
    };
    redact_field_stats_response_for_tenant(&mut response, caller_tenant.as_deref()).await;
    if should_cache_field_stats(&response) {
        if let Some(cache) = state.result_cache.as_ref() {
            let cache = cache.clone();
            let resp = response.clone();
            tokio::spawn(async move {
                cache.set_cached(&cache_key, &resp).await;
            });
        }
    }

    Ok((crate::cache::cache_status_headers(false, None), Json(response)))
}

/// Get top values for a SINGLE field (on-demand, Kibana-style)
///
/// Called when user expands a field in the sidebar.
#[utoipa::path(
    post,
    path = "/api/search/field-values",
    tag = "search",
    request_body = FieldValuesRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Top field values with counts", body = FieldValuesResponse),
        (status = 400, description = "Query error", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
    )
)]
pub async fn field_values(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    crate::cache::CacheBypass(bypass): crate::cache::CacheBypass,
    Json(request): Json<FieldValuesRequest>,
) -> Result<(axum::http::HeaderMap, Json<FieldValuesResponse>), SearchError> {
    let start = Instant::now();

    // NAN-2028: returns log-derived field values — same search:execute gate.
    require_search_execute(&auth)?;
    // NAN-5612: dataset=signals also needs detections:view.
    super::require_dataset_access(&auth, request.dataset.as_deref(), &request.query)?;
    enforce_ai_query_policy(&state, &request.query, "field_values").await?;
    if state.nano_ocsf.is_none() {
        reject_clickhouse_deviations_dataset(&request.query, request.dataset.as_deref())?;
    }
    validate_field_values_limit(request.limit)?;
    // NAN-1799: the service injects the composed deny-set into the nPL path
    // itself — no more pre-rewrite of the query here.
    let scope = effective_scope(&auth);
    let caller_tenant = auth.explicit_tenant_id();
    let query = request.query.clone();

    let time_range = TimeRangeInput {
        start: request.start,
        end: request.end,
    };

    // NAN-1593: drill-in field values are re-requested whenever the user
    // re-expands a field, and re-fetched on shared-link follow — cache them
    // through the same Valkey layer. Keyed on tenant, field, query, time range,
    // limit, dataset, and caller's effective scope.
    let norm_query = crate::cache::normalize_query(&query);
    let cache_key = crate::cache::SearchResultCache::companion_key(
        // NAN-2344: response metadata now distinguishes returned top-N
        // coverage from the full population. Version the cache namespace so a
        // rolling deploy never asks the new response type to deserialize the
        // older, ambiguous shape.
        "fvalues-v2",
        &[
            caller_tenant.as_deref().unwrap_or("").as_bytes(),
            request.field.as_bytes(),
            norm_query.as_bytes(),
            request.start.timestamp_micros().to_string().as_bytes(),
            request.end.timestamp_micros().to_string().as_bytes(),
            request.limit.to_string().as_bytes(),
            request.dataset.as_deref().unwrap_or("logs").as_bytes(),
        ],
        &scope,
    );
    let nano_cache_ttl = state.nano_ocsf.is_some().then(|| {
        nano_companion_cache_ttl_secs(&query, request.end, chrono::Utc::now())
    });
    let read_cache = !bypass && nano_cache_ttl.map_or(true, |ttl| ttl.is_some());
    if read_cache {
        if let Some(cache) = state.result_cache.as_ref() {
            if let Some(mut cached) = cache
                .get_cached::<FieldValuesResponse>(&cache_key)
                .await
                .filter(should_cache_field_values)
            {
                redact_field_values_response_for_tenant(&mut cached, caller_tenant.as_deref())
                    .await;
                record_search_query("field_values_cached", 0.0, true);
                let age = cache.age_secs(&cache_key).await;
                return Ok((crate::cache::cache_status_headers(true, age), Json(cached)));
            }
        }
    }

    if let Some(ref nano) = state.nano_ocsf {
        let cancel_token =
            std::sync::Arc::new(crate::nano_ocsf::agentlane::AgentLaneCancelToken::new());
        let cancel_id = format!("fvalues-{}", uuid::Uuid::now_v7());
        nano.register_inflight_cancel(cancel_id.clone(), std::sync::Arc::clone(&cancel_token));
        let _cancel_guard = CompanionInflightCancelGuard {
            nano: std::sync::Arc::clone(nano),
            cancel_id,
            cancel_token: std::sync::Arc::clone(&cancel_token),
        };
        let tenant = caller_tenant.clone();
        let result = run_companion(&state, &auth, "agent-fvalues", nano, cancel_token, |nano| async move {
            nano.field_values_for_tenant_with_cancel(&request, &scope, tenant.as_deref(), None).await
        })
        .await;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("field_values", duration_ms, result.is_ok());
        let mut response = result?;
        redact_field_values_response_for_tenant(&mut response, caller_tenant.as_deref()).await;
        if should_cache_field_values(&response) {
            if let (Some(cache), Some(Some(ttl_secs))) =
                (state.result_cache.as_ref(), nano_cache_ttl)
            {
                let cache = cache.clone();
                let resp = response.clone();
                tokio::spawn(async move {
                    cache.set_cached_with_ttl(&cache_key, &resp, ttl_secs).await;
                });
            }
        }
        return Ok((crate::cache::cache_status_headers(false, None), Json(response)));
    }

    let _agent_permit = acquire_agent_companion_permit(&state, &auth, "agent-fvalues").await?;
    let result = state
        .search
        .get_field_values(
            &request.field,
            &query,
            &time_range,
            request.limit,
            request.dataset.as_deref(),
            &scope,
        )
        .await;
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    record_search_query("field_values", duration_ms, result.is_ok());

    let values = result?;
    let mut response = field_values_response(request.field, values, request.limit);
    redact_field_values_response_for_tenant(&mut response, caller_tenant.as_deref()).await;
    if should_cache_field_values(&response) {
        if let Some(cache) = state.result_cache.as_ref() {
            let cache = cache.clone();
            let resp = response.clone();
            tokio::spawn(async move {
                cache.set_cached(&cache_key, &resp).await;
            });
        }
    }

    Ok((crate::cache::cache_status_headers(false, None), Json(response)))
}

/// Request for on-demand field values
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct FieldValuesRequest {
    /// Field name to get values for
    pub field: String,
    /// The piped query string to filter events
    pub query: String,
    /// Start of time range
    pub start: chrono::DateTime<chrono::Utc>,
    /// End of time range
    pub end: chrono::DateTime<chrono::Utc>,
    /// Maximum number of values to return (default 100)
    #[serde(default = "default_field_values_limit")]
    #[schema(minimum = 1, maximum = 1000)]
    pub limit: usize,
    /// Per-query dataset selector (NAN-1559): `logs` (default), `spans`,
    /// `metrics`, or `risk`. Drill-in must resolve the field and base source
    /// against the same dataset the search targeted, else a spans/metrics/risk
    /// field reads the UDM `logs` table and returns nothing.
    #[serde(default)]
    pub dataset: Option<String>,
}

fn default_field_values_limit() -> usize {
    100
}

const MAX_FIELD_VALUES_LIMIT: usize = 1_000;

fn validate_field_values_limit(limit: usize) -> Result<(), SearchError> {
    if (1..=MAX_FIELD_VALUES_LIMIT).contains(&limit) {
        Ok(())
    } else {
        Err(SearchError::BadRequest(format!(
            "field-values limit must be between 1 and {MAX_FIELD_VALUES_LIMIT}"
        )))
    }
}

/// Response for field values
#[derive(Debug, Clone, Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct FieldValuesResponse {
    /// The field name
    pub field: String,
    /// Top values with counts
    pub values: Vec<FieldValueInfo>,
    /// Number of top values returned in `values`.
    pub returned_value_count: usize,
    /// Event count covered by the returned top values. This is NOT the total
    /// event population when more distinct values exist beyond the requested
    /// top-N.
    pub covered_event_count: u64,
    /// True when the response filled the requested top-N and additional
    /// distinct values may exist. Conservative: an exact-cardinality tie at
    /// the limit also reports true because proving completeness needs another
    /// full aggregation.
    pub may_have_more_values: bool,
    /// Backwards-compatible alias of `covered_event_count`.
    ///
    /// This field historically sounded like the full matching population even
    /// though it only summed the returned top values. New clients should use
    /// the explicit fields above.
    pub total_count: u64,
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction to `FieldValuesResponse` so erased
/// data subjects never leak via field-values facet endpoints (live or cached).
async fn redact_field_values_response_for_tenant(
    resp: &mut FieldValuesResponse,
    tenant_id: Option<&str>,
) {
    if resp.field == "tenant_id" || resp.field == "metadata.tenant_uid" {
        return;
    }
    let Some(redactor) = load_active_gdpr_redactor_for_tenant(tenant_id).await else {
        return;
    };
    for item in &mut resp.values {
        if let Some(masked) = redactor.mask(&item.value) {
            item.value = masked;
        }
    }
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction to `FieldStatsResponse` so erased
/// data subjects never leak via sidebar field-stats top values (live or cached).
async fn redact_field_stats_response_for_tenant(
    resp: &mut FieldStatsResponse,
    tenant_id: Option<&str>,
) {
    let Some(redactor) = load_active_gdpr_redactor_for_tenant(tenant_id).await else {
        return;
    };
    for field in &mut resp.fields {
        if field.name == "tenant_id" || field.name == "metadata.tenant_uid" {
            continue;
        }
        for (val, _) in &mut field.top_values {
            if let Some(masked) = redactor.mask(val) {
                *val = masked;
            }
        }
    }
}

/// Apply tenant-scoped GDPR Art. 17 read-time PII redaction to `PrevalenceScatterData` so erased
/// IPs, domains, or hashes never leak via prevalence-artifacts facet scatter endpoints.
async fn redact_prevalence_scatter_for_tenant(
    resp: &mut PrevalenceScatterData,
    tenant_id: Option<&str>,
) {
    let Some(redactor) = load_active_gdpr_redactor_for_tenant(tenant_id).await else {
        return;
    };
    for list in [
        &mut resp.hash_points,
        &mut resp.domain_points,
        &mut resp.ip_points,
        &mut resp.registered_domain_points,
        &mut resp.src_ip_points,
        &mut resp.web_src_ip_points,
        &mut resp.process_points,
        &mut resp.parent_child_points,
    ] {
        for pt in list.iter_mut() {
            if let Some(masked) = redactor.mask(&pt.artifact) {
                pt.artifact = masked;
            }
        }
    }
}

async fn load_active_gdpr_redactor_for_tenant(
    tenant_id: Option<&str>,
) -> Option<nanosiem_core::search::external_executor::GdprRedactor> {
    use nanosiem_core::search::external_executor::{
        current_gdpr_tenant, global_gdpr_redaction_cache, normalize_gdpr_tenant_id,
        resolve_default_gdpr_tenant_id,
    };
    let caller_tenant = tenant_id
        .map(normalize_gdpr_tenant_id)
        .or_else(current_gdpr_tenant)
        .unwrap_or_else(resolve_default_gdpr_tenant_id);
    let cache = global_gdpr_redaction_cache();
    let tombstones = cache.tombstones_for_tenant(&caller_tenant).await;
    if tombstones.is_empty() {
        return None;
    }
    Some(nanosiem_core::search::external_executor::GdprRedactor::new(&tombstones, cache.salt().as_deref()))
}

fn field_values_response(
    field: String,
    values: Vec<FieldValueInfo>,
    requested_limit: usize,
) -> FieldValuesResponse {
    let returned_value_count = values.len();
    let covered_event_count = values.iter().map(|value| value.count).sum();
    FieldValuesResponse {
        field,
        values,
        returned_value_count,
        covered_event_count,
        may_have_more_values: requested_limit > 0 && returned_value_count >= requested_limit,
        total_count: covered_event_count,
    }
}

/// Request for async field stats
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct FieldStatsRequest {
    /// The piped query string
    pub query: String,
    /// Start of time range
    pub start: chrono::DateTime<chrono::Utc>,
    /// End of time range
    pub end: chrono::DateTime<chrono::Utc>,
    /// Client request id of the originating search (NAN-1428). When set, the
    /// field-stats query runs under the derived ClickHouse query_id
    /// `{request_id}-fstats`, so `DELETE /api/search/{request_id}` cancels it
    /// together with the data query.
    #[serde(default)]
    pub request_id: Option<String>,
    /// Optional column subset to compute stats for (NAN-1427). The stats
    /// query's I/O scales with the number of columns aggregated, so callers
    /// should send only the columns they render. Names are intersected with
    /// the live table inventory (unknown names dropped; an empty intersection
    /// falls back to the full set). Omit for the full column inventory.
    #[serde(default)]
    pub columns: Option<Vec<String>>,
    /// Per-query dataset selector (NAN-1559): `logs` (default), `spans`,
    /// `metrics`, or `risk`. The companion enumerates the dataset's columns and
    /// wraps the dataset's base SQL — without it a spans/metrics search's field
    /// panel runs the UDM column list against `otel_spans` and ClickHouse 47's.
    #[serde(default)]
    pub dataset: Option<String>,
}

/// Response for field stats
#[derive(Debug, Clone, Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct FieldStatsResponse {
    /// Field information list
    pub fields: Vec<nanosiem_core::search::FieldInfo>,
    /// Total number of events in the time range
    pub total_events: u64,
    /// NAN-5485: matched rows the stats were computed over.
    #[serde(default)]
    pub rows_examined: Option<u64>,
    /// NAN-5485: the most matched rows the stats aggregate (primary-key order).
    #[serde(default)]
    pub row_cap: Option<u64>,
    /// NAN-5485: the stats did not see every matched row (`rows_examined`
    /// reached `row_cap`): a head sample in primary-key order, in which a
    /// whole source of a multi-source search can be absent. The panel says so.
    #[serde(default)]
    pub sampled: bool,
    /// NAN-5485: the stats may be missing fields or values; `partial_reason`
    /// says why (`row_cap`: a head sample, see `sampled`; `columns_dropped`:
    /// columns ClickHouse could not resolve for this search were left out).
    #[serde(default)]
    pub partial: bool,
    #[serde(default)]
    pub partial_reason: Option<String>,
}

/// Request for the fields panel's on-demand inventory (NAN-5485).
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct FieldInventoryRequest {
    /// The piped query string (its base search scopes the scan).
    pub query: String,
    /// Start of time range
    pub start: chrono::DateTime<chrono::Utc>,
    /// End of time range
    pub end: chrono::DateTime<chrono::Utc>,
    /// `spill` (default): bare keys of the JSON spill (UDM `ext`, OCSF
    /// `unmapped`). `extended`: dotted OCSF attributes stored in `event`.
    #[serde(default)]
    pub bucket: Option<nanosiem_core::search::service::DynamicFieldBucket>,
    /// Client request id of the originating search: the scan runs under
    /// `{request_id}-inv-<bucket>`, so `DELETE /api/search/{request_id}`
    /// cancels it with the search.
    #[serde(default)]
    pub request_id: Option<String>,
    /// The search's dataset (`logs` default). Spans, metrics and risk have no
    /// on-demand JSON inventory: the response is partial, `dataset_not_supported`.
    #[serde(default)]
    pub dataset: Option<String>,
}

/// Local `Serialize`/`Deserialize` cache mirror for `nanosiem_core::search::service::DynamicFieldInventory`
/// (which only derives `Serialize` in `nanosiem-core`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedDynamicFieldInventory {
    names: Vec<String>,
    partial: bool,
    reason: Option<String>,
    rows_examined: Option<u64>,
    row_limit: Option<u64>,
}

impl CachedDynamicFieldInventory {
    fn from_inventory(inv: &nanosiem_core::search::service::DynamicFieldInventory) -> Self {
        use nanosiem_core::search::service::InventoryGap;
        let reason = inv.reason.map(|g| match g {
            InventoryGap::RowLimit => "row_limit",
            InventoryGap::OutputCap => "output_cap",
            InventoryGap::ScanFailed => "scan_failed",
            InventoryGap::QueryNotScanned => "query_not_scanned",
            InventoryGap::SubsearchRowsNotScanned => "subsearch_rows_not_scanned",
            InventoryGap::SampledFallback => "sampled_fallback",
            InventoryGap::DerivedFieldsNotListed => "derived_fields_not_listed",
            InventoryGap::DatasetNotSupported => "dataset_not_supported",
        }.to_string());
        Self {
            names: inv.names.clone(),
            partial: inv.partial,
            reason,
            rows_examined: inv.rows_examined,
            row_limit: inv.row_limit,
        }
    }

    fn into_inventory(self) -> nanosiem_core::search::service::DynamicFieldInventory {
        use nanosiem_core::search::service::InventoryGap;
        let reason = self.reason.as_deref().and_then(|s| match s {
            "row_limit" => Some(InventoryGap::RowLimit),
            "output_cap" => Some(InventoryGap::OutputCap),
            "scan_failed" => Some(InventoryGap::ScanFailed),
            "query_not_scanned" => Some(InventoryGap::QueryNotScanned),
            "subsearch_rows_not_scanned" => Some(InventoryGap::SubsearchRowsNotScanned),
            "sampled_fallback" => Some(InventoryGap::SampledFallback),
            "derived_fields_not_listed" => Some(InventoryGap::DerivedFieldsNotListed),
            "dataset_not_supported" => Some(InventoryGap::DatasetNotSupported),
            _ => None,
        });
        nanosiem_core::search::service::DynamicFieldInventory {
            names: self.names,
            partial: self.partial,
            reason,
            rows_examined: self.rows_examined,
            row_limit: self.row_limit,
        }
    }
}

/// The fields panel's on-demand field inventory and whether it is complete
/// (NAN-5485). Reads the rows the search MATCHES (up to a bound), admitted in
/// the auxiliary lane like field stats and cancelled with the search; a scan
/// that cannot list everything says so (`partial` + `reason`) instead of
/// silently returning fewer names.
#[utoipa::path(
    post,
    path = "/api/search/field-inventory",
    tag = "search",
    request_body = FieldInventoryRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Field names and whether the list is complete", body = nanosiem_core::search::service::DynamicFieldInventory),
        (status = 400, description = "Query error", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
    )
)]
pub async fn field_inventory(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    crate::cache::CacheBypass(bypass): crate::cache::CacheBypass,
    Json(request): Json<FieldInventoryRequest>,
) -> Result<Json<nanosiem_core::search::service::DynamicFieldInventory>, SearchError> {
    require_search_execute(&auth)?;
    // NAN-5612 / NAN-6084: dataset=signals requires detections:view on field-inventory too.
    super::require_dataset_access(&auth, request.dataset.as_deref(), &request.query)?;
    enforce_ai_query_policy(&state, &request.query, "field_inventory").await?;
    let scope = effective_scope(&auth);
    if let Some(ref nano) = state.nano_ocsf {
        let caller_tenant = auth.explicit_tenant_id();
        let probes_hidden_source =
            crate::inflight::names_denied_source(&request.query, scope.deny_set());
        let cacheable = !probes_hidden_source && nano_query_cacheable(&request.query);
        let cache_key =
            nano_field_inventory_cache_key(&request, &scope, caller_tenant.as_deref());
        let ttl_secs =
            nano_field_inventory_cache_ttl_secs(request.end, chrono::Utc::now());
        if cacheable && !bypass {
            if let Some(ref cache) = state.result_cache {
                if let Some(cached) = cache
                    .get_cached::<CachedDynamicFieldInventory>(&cache_key)
                    .await
                    .filter(|c| !c.partial && !c.names.is_empty())
                {
                    record_search_query("field_inventory_cached", 0.0, true);
                    return Ok(Json(cached.into_inventory()));
                }
            }
        }
        let cancel_token =
            std::sync::Arc::new(crate::nano_ocsf::agentlane::AgentLaneCancelToken::new());
        let cancel_id = if let Some(rid) = request.request_id.clone() {
            reserve_query_owner(&state, rid.clone(), auth.credential_principal_id()).await?;
            let suffix = match request.bucket.unwrap_or_default() {
                nanosiem_core::search::service::DynamicFieldBucket::Spill => "inv-spill",
                nanosiem_core::search::service::DynamicFieldBucket::Extended => "inv-extended",
            };
            format!("{rid}-{suffix}")
        } else {
            format!("finv-{}", uuid::Uuid::now_v7())
        };
        nano.register_inflight_cancel(cancel_id.clone(), std::sync::Arc::clone(&cancel_token));
        let _cancel_guard = CompanionInflightCancelGuard {
            nano: std::sync::Arc::clone(nano),
            cancel_id,
            cancel_token: std::sync::Arc::clone(&cancel_token),
        };
        let start = Instant::now();
        let result = run_companion(&state, &auth, "agent-finv", nano, cancel_token, |nano| async move {
            nano.field_inventory_for_tenant_with_cancel(&request, &scope, caller_tenant.as_deref(), None)
                .await
        })
        .await;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("field_inventory", duration_ms, result.is_ok());
        let inventory = result?;
        // Fable R2 P2-20: never cache partial inventories (e.g. after a transient deadline
        // skip) for up to 3600s.
        if should_cache_nano_field_inventory(cacheable, &inventory) {
            if let Some(ref cache) = state.result_cache {
                let cache = cache.clone();
                let cached_dto = CachedDynamicFieldInventory::from_inventory(&inventory);
                tokio::spawn(async move {
                    cache
                        .set_cached_with_ttl(&cache_key, &cached_dto, ttl_secs)
                        .await;
                });
            }
        }
        return Ok(Json(inventory));
    }
    reject_clickhouse_deviations_dataset(&request.query, request.dataset.as_deref())?;
    if let Some(rid) = request.request_id.clone() {
        // NAN-2100: reserve under the CREDENTIAL (see `reserve_query_owner`).
        reserve_query_owner(&state, rid, auth.credential_principal_id()).await?;
    }
    let time_range = TimeRangeInput { start: request.start, end: request.end };
    let inventory = state
        .search
        .get_dynamic_field_inventory_with_admission(
            request.bucket.unwrap_or_default(),
            Some(request.query.as_str()),
            Some(&time_range),
            request.request_id.as_deref(),
            super::admission_user(&auth)?,
            companion_query_priority(&auth),
            request.dataset.as_deref(),
            &scope,
        )
        .await?;
    Ok(Json(inventory))
}

// NAN-2030: the `require_search_execute` gate + its under-scoped-key regression
// test now live in `handlers/mod.rs` and `handlers/authz_guard.rs` so every
// handler shares one gate under one contract.

fn clickhouse_deviations_unsupported_error() -> SearchError {
    SearchError::QueryError(
        "dataset=deviations is only supported on nano/spool storage (not ClickHouse)".to_string(),
    )
}

fn reject_clickhouse_deviations_dataset(
    query: &str,
    explicit_dataset: Option<&str>,
) -> Result<(), SearchError> {
    if crate::nano_ocsf::adapter::is_deviations_dataset_request(query, explicit_dataset) {
        return Err(clickhouse_deviations_unsupported_error());
    }
    Ok(())
}

#[cfg(test)]
mod field_values_endpoint_tests {
    use nanosiem_core::search::FieldValueInfo;

    /// NAN-2149: the search drill-in endpoint must keep delegating field
    /// resolution to SearchService. Resolving a column in the handler would
    /// bypass the shared OCSF class-split/enum display expression and diverge
    /// from GET /api/fields/{name}/values.
    #[test]
    fn search_field_values_endpoint_delegates_to_shared_service_path() {
        let src = include_str!("search.rs");
        const MARKER: &str = "pub async fn ";
        let start = src
            .find(&format!("{MARKER}field_values("))
            .expect("field_values handler not found");
        let end = src
            .match_indices(MARKER)
            .map(|(i, _)| i)
            .find(|&i| i > start)
            .unwrap_or(src.len());
        let body = &src[start..end];

        assert!(
            body.contains(".get_field_values("),
            "POST /api/search/field-values must delegate to SearchService"
        );
        assert!(
            body.contains("request.dataset.as_deref()"),
            "field-values must preserve the request's dataset/profile selector"
        );
        assert!(
            !body.contains("field_access_expr"),
            "the endpoint must not grow its own schema-resolution path"
        );
    }

    #[test]
    fn field_values_names_top_n_coverage_without_claiming_population_completeness() {
        let response = super::field_values_response(
            "dest_ip".to_string(),
            vec![
                FieldValueInfo {
                    value: "10.1.1.1".to_string(),
                    count: 9,
                    percentage: 52.9,
                },
                FieldValueInfo {
                    value: "10.1.1.2".to_string(),
                    count: 8,
                    percentage: 47.1,
                },
            ],
            2,
        );

        assert_eq!(response.returned_value_count, 2);
        assert_eq!(response.covered_event_count, 17);
        assert_eq!(response.total_count, response.covered_event_count);
        assert!(response.may_have_more_values);
    }

    #[test]
    fn a_short_field_values_page_is_known_complete() {
        let response = super::field_values_response(
            "dest_ip".to_string(),
            vec![FieldValueInfo {
                value: "10.1.1.1".to_string(),
                count: 9,
                percentage: 100.0,
            }],
            40,
        );

        assert!(!response.may_have_more_values);
    }

    #[test]
    fn field_values_limit_is_bounded_before_query_execution() {
        assert!(super::validate_field_values_limit(1).is_ok());
        assert!(super::validate_field_values_limit(1_000).is_ok());
        assert!(super::validate_field_values_limit(0).is_err());
        assert!(super::validate_field_values_limit(1_001).is_err());
    }

    #[test]
    fn p0_9_all_clickhouse_search_handlers_reject_deviations_and_singular_deviation() {
        // 1. Helper rejects both plural `deviations` and singular `deviation` (explicit & inline).
        assert!(super::reject_clickhouse_deviations_dataset("*", Some("deviations")).is_err());
        assert!(super::reject_clickhouse_deviations_dataset("*", Some("deviation")).is_err());
        assert!(super::reject_clickhouse_deviations_dataset("dataset=deviations *", None).is_err());
        assert!(super::reject_clickhouse_deviations_dataset("dataset=deviation *", None).is_err());
        assert!(super::reject_clickhouse_deviations_dataset("*", Some("logs")).is_ok());
        assert!(super::reject_clickhouse_deviations_dataset("*", None).is_ok());

        // 2. Structural guard: EVERY ClickHouse-capable handler in `search.rs` MUST guard `deviations`!
        let src = include_str!("search.rs");
        let marker = concat!("pub ", "async fn ");
        for handler in [
            "search(",
            "explain(",
            "fetch_log(",
            "prevalence_artifacts(",
            "field_stats_for_query(",
            "field_values(",
            "field_inventory(",
        ] {
            let start = src
                .find(&format!("{marker}{handler}"))
                .unwrap_or_else(|| panic!("handler {handler} not found"));
            let end = src
                .match_indices(marker)
                .map(|(i, _)| i)
                .find(|&i| i > start)
                .unwrap_or(src.len());
            let body = &src[start..end];
            assert!(
                body.contains("reject_clickhouse_deviations_dataset")
                    || body.contains("clickhouse_deviations_unsupported_error"),
                "ClickHouse handler `{handler}` is missing the dataset=deviations rejection guard!"
            );
        }
    }
}

/// NAN-2219: `nanosiem-search` carries its OWN `AuthContext` and composes its
/// own scope, so the row-filter / derived-artifact split has to be pinned HERE
/// as well as at `nanosiem-api`'s `AuthContext::effective_viewer_scope`. Both
/// delegate to `nanosiem_core::auth::compose_viewer_scope`; these assertions are
/// what catches this crate re-inlining the composition and losing the split —
/// which would silently restore the inverted `| prevalence` numbers this issue
/// fixed, on the primary search surface.
#[cfg(test)]
mod effective_scope_split_tests {
    use nanosiem_core::auth::{types::TokenClaims, ApiKeyInfo, ArtifactScope, ScopeSet};
    use std::collections::BTreeSet;
    use uuid::Uuid;

    // The permission IDS, not the `permissions::*` constants. `authz_guard`'s
    // `every_handler_is_authorization_accounted_for` splits this file on the
    // literal `pub async fn ` — which also occurs inside a string in
    // `field_values_endpoint_tests` — and runs the resulting phantom region to
    // EOF. Naming `SEARCH_EXECUTE` here would land inside that region and
    // silently satisfy the guard for it, muting part of a pre-existing
    // (unrelated) failure. Matches how the sibling scope tests in
    // `nanosiem-api-lib::auth_context` spell these.
    const SEARCH_EXECUTE_ID: &str = "search:execute";
    const AUDIT_VIEW_ID: &str = "audit:view";

    fn jwt_auth(permissions: &[&str]) -> crate::AuthContext {
        crate::AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: "test".to_string(),
            aud: "test".to_string(),
            sub: Uuid::now_v7(),
            roles: vec![],
            permissions: permissions.iter().map(|item| item.to_string()).collect(),
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    fn api_key_auth(permissions: &[&str]) -> crate::AuthContext {
        crate::AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "effective-scope-split-test".to_string(),
            permissions: permissions.iter().map(|item| item.to_string()).collect(),
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        })
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    /// The NAN-2219 case: an ordinary analyst on a tenant whose
    /// `restricted_source_types` registry is empty. `audit:view` is Admin-only,
    /// so its absence must NOT be read as a per-source boundary.
    #[test]
    fn unscoped_caller_without_audit_view_is_row_restricted_but_not_artifact_restricted() {
        for auth in [jwt_auth(&[SEARCH_EXECUTE_ID]), api_key_auth(&[SEARCH_EXECUTE_ID])] {
            let scope = super::effective_scope(&auth);

            // Row filter: audit event rows stay denied (NAN-1801 unchanged).
            assert_eq!(scope.deny_set(), &set(&["audit"]));
            assert!(scope.is_restricted());

            // Artifacts: no per-source boundary exists, so none is invented —
            // `| prevalence` keeps the source-less dictionary fast path instead
            // of the aggregates migration 170 never backfilled.
            assert!(scope.artifact_deny_set().is_empty());
            assert!(ArtifactScope::from_scope(&scope).is_unrestricted());
        }
    }

    /// A GENUINELY source-scoped caller keeps its real per-source denies in
    /// BOTH halves; only the `audit:view` gate is split off.
    #[test]
    fn a_source_scoped_caller_keeps_its_real_denies_in_both_halves() {
        for mut auth in [jwt_auth(&[SEARCH_EXECUTE_ID]), api_key_auth(&[SEARCH_EXECUTE_ID])] {
            auth.denied_sources = ScopeSet::from_denied(set(&["insider_threat"]));
            let scope = super::effective_scope(&auth);

            assert_eq!(scope.deny_set(), &set(&["audit", "insider_threat"]));
            assert_eq!(scope.artifact_deny_set(), &set(&["insider_threat"]));
            assert!(!ArtifactScope::from_scope(&scope).is_unrestricted());
        }
    }

    /// A tenant that registers `audit` in `restricted_source_types` has a REAL
    /// per-source boundary on it, so it is denied in BOTH halves regardless of
    /// the permission. The split must not launder a registry deny into
    /// artifact visibility.
    #[test]
    fn registry_restricted_audit_survives_in_both_halves() {
        for mut auth in [
            jwt_auth(&[SEARCH_EXECUTE_ID]),
            jwt_auth(&[SEARCH_EXECUTE_ID, AUDIT_VIEW_ID]),
            api_key_auth(&[SEARCH_EXECUTE_ID]),
            api_key_auth(&[SEARCH_EXECUTE_ID, AUDIT_VIEW_ID]),
        ] {
            auth.denied_sources = ScopeSet::from_denied(set(&["audit"]));
            let scope = super::effective_scope(&auth);

            assert_eq!(scope.deny_set(), &set(&["audit"]));
            assert_eq!(scope.artifact_deny_set(), &set(&["audit"]));
            assert!(!ArtifactScope::from_scope(&scope).is_unrestricted());
        }
    }

    /// An unrestricted `audit:view` holder still yields the fully EMPTY scope
    /// both halves — the contract that keeps downstream SQL byte-identical to
    /// the pre-scoping form.
    #[test]
    fn an_unrestricted_audit_viewer_yields_an_empty_scope() {
        // NAN-5612: with detections:view too, the scope is exactly unrestricted;
        // without it, only the signals flag is set (no deny values).
        for auth in [
            jwt_auth(&[SEARCH_EXECUTE_ID, AUDIT_VIEW_ID, "detections:view"]),
            api_key_auth(&[SEARCH_EXECUTE_ID, AUDIT_VIEW_ID, "detections:view"]),
        ] {
            assert_eq!(super::effective_scope(&auth), ScopeSet::unrestricted());
        }
        for auth in [
            jwt_auth(&[SEARCH_EXECUTE_ID, AUDIT_VIEW_ID]),
            api_key_auth(&[SEARCH_EXECUTE_ID, AUDIT_VIEW_ID]),
        ] {
            let scope = super::effective_scope(&auth);
            assert!(scope.deny_set().is_empty() && scope.artifact_deny_set().is_empty());
            assert!(scope.signals_denied());
        }
    }

    #[test]
    fn p0_3_agent_credential_unconditionally_excludes_audit_in_effective_scope() {
        let mut agent_auth = api_key_auth(&[SEARCH_EXECUTE_ID, AUDIT_VIEW_ID, "detections:view"]);
        agent_auth.agent_credential = true;
        let scope = super::effective_scope(&agent_auth);
        assert!(
            scope.deny_set().contains("audit"),
            "agent credentials MUST exclude `audit` even with `audit:view`"
        );
        assert_eq!(
            super::companion_query_priority(&agent_auth),
            nanosiem_core::search::QueryPriority::Analytics
        );
    }

    #[tokio::test]
    async fn nan_6090_cache_keys_cacheability_ttls_and_inflight_coalescing() {
        use chrono::{DateTime, Duration, Utc};
        use nanosiem_core::{SearchRequest, SearchResponse, TimeRangeInput};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let start = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let end = start + Duration::hours(1);
        let mk_req = |query: &str| SearchRequest {
            query: query.to_string(),
            time_range: TimeRangeInput { start, end },
            limit: None,
            offset: None,
            include_sql: None,
            skip_histogram: false,
            skip_field_stats: false,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let scope = ScopeSet::unrestricted();

        // 1. `limit: None` collapses to `limit: Some(100)`, whitespace normalizes, and
        //    `skip_histogram` / `skip_field_stats` / `include_sql` / `tenant_id` / `ScopeSet`
        //    all produce distinct keys!
        let r_default = mk_req("class_uid=1007 | stats count by device.hostname");
        let mut r_100 = mk_req("  class_uid=1007   |   stats  count  by  device.hostname  ");
        r_100.limit = Some(100);
        assert_eq!(
            super::nano_search_cache_key(&r_default, &scope, Some("t1")),
            super::nano_search_cache_key(&r_100, &scope, Some("t1")),
            "limit None == Some(100) and normalized whitespace must share one cache key"
        );

        let mut r_skip_hist = r_default.clone();
        r_skip_hist.skip_histogram = true;
        assert_ne!(
            super::nano_search_cache_key(&r_default, &scope, Some("t1")),
            super::nano_search_cache_key(&r_skip_hist, &scope, Some("t1")),
            "skip_histogram must not poison non-skip_histogram cache key"
        );

        let mut r_skip_fs = r_default.clone();
        r_skip_fs.skip_field_stats = true;
        assert_ne!(
            super::nano_search_cache_key(&r_default, &scope, Some("t1")),
            super::nano_search_cache_key(&r_skip_fs, &scope, Some("t1")),
            "skip_field_stats must not poison non-skip_field_stats cache key"
        );

        let mut r_sql = r_default.clone();
        r_sql.include_sql = Some(true);
        assert_ne!(
            super::nano_search_cache_key(&r_default, &scope, Some("t1")),
            super::nano_search_cache_key(&r_sql, &scope, Some("t1")),
            "include_sql must produce distinct cache keys"
        );

        assert_ne!(
            super::nano_search_cache_key(&r_default, &scope, Some("t1")),
            super::nano_search_cache_key(&r_default, &scope, Some("t2")),
            "distinct tenants must never collide"
        );

        // 2. `nano_query_cacheable` rejects external-state & clock-dependent queries.
        assert!(super::nano_query_cacheable(
            "class_uid=1007 | stats count by device.hostname"
        ));
        for uncacheable in [
            r#"* | lookup threat_intel src_ip OUTPUT score"#,
            r#"* | inputlookup url="https://example.test/iocs.csv" format=csv"#,
            r#"ioc_match(src_ip)"#,
            r#"* | resolve_identity field=src_ip"#,
            r#"src_endpoint.ip="10.0.0.1" | asset"#,
            r#"* | eval t = now()"#,
            r#"earliest=-1h class_uid=1007"#,
            r#"* | sample 50"#,
            r#"* | ai prompt="summarize""#,
            r#"| | invalid syntax"#,
        ] {
            assert!(
                !super::nano_query_cacheable(uncacheable),
                "query must NOT be cacheable: {uncacheable}"
            );
        }

        // 3. Settled vs hot TTLs (`3600s` settled for both search & field_inventory; `300s`/`60s` hot).
        let now = Utc::now();
        assert_eq!(
            super::nano_search_cache_ttl_secs(now - Duration::minutes(10), now),
            3_600
        );
        assert_eq!(
            super::nano_search_cache_ttl_secs(now - Duration::minutes(1), now),
            300
        );
        assert_eq!(
            super::nano_field_inventory_cache_ttl_secs(now - Duration::minutes(10), now),
            3_600
        );
        assert_eq!(
            super::nano_field_inventory_cache_ttl_secs(now - Duration::minutes(1), now),
            60
        );

        // 3b. Companion cache TTL gate rejects stateful/clock/identity queries even on settled windows.
        assert_eq!(
            super::nano_companion_cache_ttl_secs(
                "class_uid=1007 status=200",
                now - Duration::minutes(10),
                now
            ),
            Some(3_600)
        );
        assert_eq!(
            super::nano_companion_cache_ttl_secs(
                "class_uid=1007 status=200",
                now - Duration::minutes(1),
                now
            ),
            Some(300)
        );
        for uncacheable in [
            "earliest=-1h class_uid=1007",
            "* | resolve_identity field=src_ip",
            "* | eval u = resolve_identity(actor.user.name)",
            "* | lookup threat_intel src_ip OUTPUT score",
        ] {
            assert_eq!(
                super::nano_companion_cache_ttl_secs(
                    uncacheable,
                    now - Duration::minutes(10),
                    now
                ),
                None,
                "companion cache must skip non-cacheable query: {uncacheable}"
            );
        }

        // 4. Field inventory cache key normalizes whitespace & isolates tenant/scope/bucket.
        let inv1 = super::FieldInventoryRequest {
            query: "class_uid=1007   status=200".into(),
            start,
            end,
            bucket: None,
            request_id: None,
            dataset: None,
        };
        let inv2 = super::FieldInventoryRequest {
            query: "class_uid=1007 status=200".into(),
            start,
            end,
            bucket: None,
            request_id: None,
            dataset: None,
        };
        assert_eq!(
            super::nano_field_inventory_cache_key(&inv1, &scope, Some("t1")),
            super::nano_field_inventory_cache_key(&inv2, &scope, Some("t1"))
        );
        assert_ne!(
            super::nano_field_inventory_cache_key(&inv1, &scope, Some("t1")),
            super::nano_field_inventory_cache_key(&inv1, &scope, Some("t2"))
        );

        // 5. `InFlight` coalescer runs 12 concurrent identical requests as 1 scan (1 leader + 11 followers).
        let inflight = Arc::new(crate::inflight::InFlight::<SearchResponse, crate::error::SearchError>::default());
        let executions = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(12));
        let mut tasks = Vec::new();
        for _ in 0..12 {
            let inf = Arc::clone(&inflight);
            let execs = Arc::clone(&executions);
            let bar = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                bar.wait().await;
                inf.run(
                    "nano-inflight-test-key",
                    || {
                        let execs = Arc::clone(&execs);
                        async move {
                            execs.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                            Ok(SearchResponse::empty())
                        }
                    },
                    super::nano_query_determined_failure,
                )
                .await
            }));
        }
        let mut leaders = 0usize;
        let mut followers = 0usize;
        for t in tasks {
            let (res, role) = t.await.unwrap();
            assert!(res.is_ok());
            match role {
                crate::inflight::Role::Leader => leaders += 1,
                crate::inflight::Role::Follower => followers += 1,
            }
        }
        assert_eq!(executions.load(Ordering::SeqCst), 1, "12 concurrent loads must execute 1 scan");
        assert_eq!(leaders, 1);
        assert_eq!(followers, 11);

        // `ResourceExhausted` and `QueryTimeout` are shared across followers to avoid stampeding.
        assert!(matches!(
            super::nano_query_determined_failure(&crate::error::SearchError::ResourceExhausted(
                "Out of Memory".into()
            )),
            Some(crate::error::SearchError::ResourceExhausted(_))
        ));
        assert!(matches!(
            super::nano_query_determined_failure(&crate::error::SearchError::QueryTimeout(
                "deadline exceeded".into()
            )),
            Some(crate::error::SearchError::QueryTimeout(_))
        ));
        assert!(super::nano_query_determined_failure(&crate::error::SearchError::Cancelled).is_none());
    }

    #[tokio::test]
    async fn rc4_p1_4_sync_inflight_leader_timeout_shared_with_followers_zero_stampede() {
        use nanosiem_core::SearchResponse;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let inflight = Arc::new(crate::inflight::InFlight::<
            Arc<SearchResponse>,
            crate::error::SearchError,
            super::NanoInflightMeta,
        >::default());
        let executions = Arc::new(AtomicUsize::new(0));
        let on_timeout_calls = Arc::new(AtomicUsize::new(0));
        let cancelled_leaders = Arc::new(AtomicUsize::new(0));
        let callers = 8usize;
        let barrier = Arc::new(tokio::sync::Barrier::new(callers));
        let sync_timeout = Duration::from_millis(60);
        let outer_safety = sync_timeout + Duration::from_secs(5);
        let started = Instant::now();

        let mut tasks = Vec::with_capacity(callers);
        for _ in 0..callers {
            let inf = Arc::clone(&inflight);
            let execs = Arc::clone(&executions);
            let on_to = Arc::clone(&on_timeout_calls);
            let cancelled = Arc::clone(&cancelled_leaders);
            let bar = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                let tracker = Arc::new(crate::nano_ocsf::SearchProgressTracker::start_now());
                let cancel_token = Arc::new(crate::nano_ocsf::agentlane::AgentLaneCancelToken::new());
                bar.wait().await;
                let res_tuple = tokio::time::timeout(
                    outer_safety,
                    inf.run_with_meta(
                        "rc4-p1-4-sync-timeout-key",
                        move || super::NanoInflightMeta::with_progress(Arc::clone(&tracker)),
                        |_| {},
                        |_| {
                            let execs = Arc::clone(&execs);
                            let on_to = Arc::clone(&on_to);
                            let cancel_token = Arc::clone(&cancel_token);
                            let cancelled = Arc::clone(&cancelled);
                            async move {
                                let res = super::run_sync_leader_with_timeout(
                                    sync_timeout,
                                    false,
                                    started,
                                    &cancel_token,
                                    || {
                                        on_to.fetch_add(1, Ordering::SeqCst);
                                    },
                                    async move {
                                        execs.fetch_add(1, Ordering::SeqCst);
                                        tokio::time::sleep(Duration::from_secs(10)).await;
                                        Ok(Arc::new(SearchResponse::empty()))
                                    },
                                )
                                .await;
                                if cancel_token.is_cancelled() {
                                    cancelled.fetch_add(1, Ordering::SeqCst);
                                }
                                res
                            }
                        },
                        super::nano_query_determined_failure,
                    ),
                )
                .await
                .expect("outer safety timeout must not fire when leader broadcasts QueryTimeout");
                (res_tuple.0, res_tuple.1)
            }));
        }

        let mut leaders = 0usize;
        let mut followers = 0usize;
        for t in tasks {
            let (res, role) = t.await.unwrap();
            assert!(
                matches!(res, Err(crate::error::SearchError::QueryTimeout(_))),
                "every coalesced sync caller must receive shared QueryTimeout, got: {res:?}"
            );
            match role {
                crate::inflight::Role::Leader => leaders += 1,
                crate::inflight::Role::Follower => followers += 1,
            }
        }
        assert_eq!(
            executions.load(Ordering::SeqCst),
            1,
            "sync leader timeout inside InFlight::run_with_meta must prevent follower stampede"
        );
        assert_eq!(leaders, 1);
        assert_eq!(followers, callers - 1);
        assert_eq!(on_timeout_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cancelled_leaders.load(Ordering::SeqCst), 1);
        assert_eq!(inflight.len(), 0);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "all callers must finish promptly at sync_timeout without sequential retries"
        );
    }

    #[tokio::test]
    async fn nan_6092_preflight_cost_gate_routes_async_and_preserves_s5_for_sync() {
        use axum::extract::{Extension, State};
        use axum::http::{HeaderMap, StatusCode};
        use chrono::{Duration, Utc};
        use futures::StreamExt;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig, TIER_L0,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::{DualPool, SearchRequest, TimeRangeInput};
        use std::sync::Arc;

        let tmp = std::env::temp_dir().join(format!(
            "nan_6092_preflight_handler_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let st_id = nano_spool::ingest::deterministic_source_type_id("sysmon");
        let records: Vec<OcsfRecord> = (0..20u64)
            .map(|i| OcsfRecord {
                id: mint_uuidv8(now_ms - 5_000 + (i as i64) * 10, 1007, 1, i + 1),
                event_time_ms: now_ms - 5_000 + (i as i64) * 10,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: st_id,
                source_type: "sysmon".to_string(),
                payload: serde_json::json!({
                    "class_uid": 1007,
                    "device": { "hostname": format!("host-{i}") },
                    "process": { "name": "powershell.exe" }
                }),
                wire_bytes: 160,
                matched_rule_ids: Vec::new(),
            })
            .collect();

        let coord = ManifestCoordinator::open(&tmp).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            tmp.join("preflight_test.seg"),
            records,
            WriterConfig {
                segment_id: "preflight_seg_1".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "preflight_test.seg".into(), TIER_L0),
                None,
            )
            .unwrap();

        let nano = Arc::new(crate::nano_ocsf::NanoOcsfBackend::open(&tmp).unwrap());
        // Lower preflight row cap to 5 so the 20-row segment deterministically triggers pre-flight!
        nano.set_preflight_config(crate::nano_ocsf::PreflightCostConfig {
            max_interactive_rows_normal: 5,
            max_interactive_rows_pressured: 5,
            max_cold_bytes: 512 * 1024 * 1024,
            max_cold_files: 32,
        });

        let dual_pool =
            DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/nanosiem").unwrap();
        let state = crate::SearchState::new_standalone(
            dual_pool,
            crate::AuthState::disabled(),
            Arc::clone(&nano),
        )
        .await;
        let auth = jwt_auth(&[SEARCH_EXECUTE_ID, AUDIT_VIEW_ID, "detections:view"]);
        let make_req = || SearchRequest {
            query: "class_uid=1007 | stats count by device.hostname".to_string(),
            time_range: TimeRangeInput::new(
                now - Duration::hours(1),
                now + Duration::minutes(1),
            ),
            limit: Some(100),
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

        // 1. REST `/api/search` with `accept_async = true` (`x-nano-accept-async: 1`) MUST
        //    immediately return 202 Accepted + `x-nano-search-job` + `JobOrigin::Escalated`!
        let (status, headers, axum::Json(body)) = super::search(
            State(state.clone()),
            Extension(auth.clone()),
            crate::cache::CacheBypass(true),
            crate::handlers::background_jobs::AcceptAsync(true),
            HeaderMap::new(),
            super::SearchBody {
                request: make_req(),
                explicit_use_cache: Some(false),
            },
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        let job_hdr = headers
            .get(crate::handlers::background_jobs::HEADER_SEARCH_JOB)
            .and_then(|v| v.to_str().ok())
            .expect("202 preflight response must carry x-nano-search-job");
        match body {
            crate::handlers::SearchResultResponse::Async(async_resp) => {
                assert_eq!(async_resp.job_id, job_hdr);
                assert_eq!(
                    async_resp.origin,
                    Some(nanosiem_core::search::background::JobOrigin::Escalated)
                );
                // Wait briefly for the Heavy Long-Haul background job to finish & verify Zstd pages!
                let id = nanosiem_core::search::background::decode_job_id(&async_resp.job_id)
                    .expect("valid sjob id");
                let mut completed_job = None;
                for _ in 0..50 {
                    if let Some(j) = nano.background_jobs().get(id) {
                        if j.state == nanosiem_core::search::SearchJobStatus::Completed {
                            completed_job = Some(j);
                            break;
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                let done_job = completed_job.expect("escalated job must complete");
                let page = nano.background_jobs().results_page(&done_job, 0, 50).unwrap();
                assert_eq!(page.row_count, 20);
                assert_eq!(page.rows.len(), 20);
            }
            crate::handlers::SearchResultResponse::Sync(_) => {
                panic!("expected 202 Async pre-flight escalation when accept_async=true");
            }
        }

        // 2. REST `/api/search` with `accept_async = false` MUST preserve invariant S5 (200 Sync)!
        let (sync_status, _sync_headers, axum::Json(sync_body)) = super::search(
            State(state.clone()),
            Extension(auth.clone()),
            crate::cache::CacheBypass(true),
            crate::handlers::background_jobs::AcceptAsync(false),
            HeaderMap::new(),
            super::SearchBody {
                request: make_req(),
                explicit_use_cache: Some(false),
            },
        )
        .await
        .unwrap();
        assert_eq!(sync_status, StatusCode::OK);
        match sync_body {
            crate::handlers::SearchResultResponse::Sync(resp) => {
                assert_eq!(resp.results.len(), 20);
            }
            crate::handlers::SearchResultResponse::Async(_) => {
                panic!("S5 violation: accept_async=false must NEVER return a job answer");
            }
        }

        // 3. SSE `/api/search/stream` with `accept_async = true` immediately yields `event: job`!
        let (_stream_headers, sse_resp) = crate::handlers::streaming::search_stream(
            State(state.clone()),
            Extension(auth.clone()),
            crate::cache::CacheBypass(true),
            crate::handlers::background_jobs::AcceptAsync(true),
            HeaderMap::new(),
            super::SearchBody {
                request: make_req(),
                explicit_use_cache: Some(false),
            },
        )
        .await
        .unwrap();
        use axum::response::IntoResponse;
        let http_resp = sse_resp.into_response();
        let mut body_stream = http_resp.into_body().into_data_stream();
        let mut raw_sse = String::new();
        while let Some(Ok(chunk)) = body_stream.next().await {
            raw_sse.push_str(&String::from_utf8_lossy(&chunk));
        }
        assert!(
            raw_sse.contains("event: job") && raw_sse.contains("\"origin\":\"escalated\""),
            "SSE pre-flight escalation must emit event: job with origin=escalated, got: {raw_sse}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn gdpr_facet_redaction_scrubs_field_values_field_stats_and_prevalence_for_erased_tenant() {
        use nanosiem_core::prevalence::{
            ArtifactType, PrevalenceScatterData, PrevalenceScatterPoint,
        };
        use nanosiem_core::search::external_executor::{
            record_active_gdpr_tombstone, GdprTombstone, GDPR_REDACTED_PLACEHOLDER,
        };
        use nanosiem_core::search::{FieldInfo, FieldValueInfo};

        let erased_tenant = format!("gdpr-facet-test-{}", uuid::Uuid::new_v4());
        let other_tenant = format!("gdpr-facet-other-{}", uuid::Uuid::new_v4());
        record_active_gdpr_tombstone(GdprTombstone {
            tenant_id: erased_tenant.clone(),
            subject_identifier: "erased.user@example.com".to_string(),
            subject_hash: None,
            subject_type: "email".to_string(),
            request_id: uuid::Uuid::new_v4(),
        });
        record_active_gdpr_tombstone(GdprTombstone {
            tenant_id: erased_tenant.clone(),
            subject_identifier: "198.51.100.77".to_string(),
            subject_hash: None,
            subject_type: "ip".to_string(),
            request_id: uuid::Uuid::new_v4(),
        });

        // 1. FieldValuesResponse
        let mut fv = super::field_values_response(
            "user.email_addr".to_string(),
            vec![
                FieldValueInfo {
                    value: "erased.user@example.com".to_string(),
                    count: 4,
                    percentage: 80.0,
                },
                FieldValueInfo {
                    value: "keep@example.com".to_string(),
                    count: 1,
                    percentage: 20.0,
                },
            ],
            10,
        );
        let mut fv_other = fv.clone();
        super::redact_field_values_response_for_tenant(&mut fv, Some(&erased_tenant)).await;
        super::redact_field_values_response_for_tenant(&mut fv_other, Some(&other_tenant)).await;
        assert_eq!(fv.values[0].value, GDPR_REDACTED_PLACEHOLDER);
        assert_eq!(fv.values[1].value, "keep@example.com");
        assert_eq!(fv_other.values[0].value, "erased.user@example.com");

        // 2. FieldStatsResponse
        let mut f_info = FieldInfo::new("user.email_addr".to_string(), "string".to_string());
        f_info.count = 5;
        f_info.top_values = vec![
            ("erased.user@example.com".to_string(), 4),
            ("keep@example.com".to_string(), 1),
        ];
        let mut fs = super::FieldStatsResponse {
            fields: vec![f_info],
            total_events: 5,
            rows_examined: Some(5),
            row_cap: None,
            sampled: false,
            partial: false,
            partial_reason: None,
        };
        super::redact_field_stats_response_for_tenant(&mut fs, Some(&erased_tenant)).await;
        assert_eq!(fs.fields[0].top_values[0].0, GDPR_REDACTED_PLACEHOLDER);
        assert_eq!(fs.fields[0].top_values[1].0, "keep@example.com");

        // 3. PrevalenceScatterData
        let now = chrono::Utc::now();
        let mut scatter = PrevalenceScatterData {
            hash_points: Vec::new(),
            domain_points: Vec::new(),
            ip_points: vec![
                PrevalenceScatterPoint {
                    artifact: "198.51.100.77".to_string(),
                    artifact_type: ArtifactType::IpAddress,
                    host_count: Some(2),
                    first_seen: now,
                    last_seen: now,
                    total_occurrences: 10,
                    is_rare: true,
                    prevalence_score: 10,
                },
                PrevalenceScatterPoint {
                    artifact: "203.0.113.5".to_string(),
                    artifact_type: ArtifactType::IpAddress,
                    host_count: Some(5),
                    first_seen: now,
                    last_seen: now,
                    total_occurrences: 20,
                    is_rare: false,
                    prevalence_score: 50,
                },
            ],
            registered_domain_points: Vec::new(),
            src_ip_points: Vec::new(),
            web_src_ip_points: Vec::new(),
            process_points: Vec::new(),
            parent_child_points: Vec::new(),
            rarity_threshold: 5,
            product_state: None,
        };
        super::redact_prevalence_scatter_for_tenant(&mut scatter, Some(&erased_tenant)).await;
        assert_eq!(scatter.ip_points[0].artifact, GDPR_REDACTED_PLACEHOLDER);
        assert_eq!(scatter.ip_points[1].artifact, "203.0.113.5");
    }

    #[test]
    fn cp12_parsed_search_query_parses_once_and_matches_all_predicates() {
        use std::collections::BTreeSet;
        let query = r#"class_uid=3002 status_id=2 | stats count by src_endpoint.ip | sort -count"#;
        let mut parsed = super::ParsedSearchQuery::parse(query);
        assert_eq!(parsed.parse_count(), 1);

        let headers = axum::http::HeaderMap::new();
        let deny_set: BTreeSet<String> = ["hr_secret".to_string()].into_iter().collect();

        // Run every preflight/validation/scope/cacheability/shareability check and verify
        // byte-identical results with the standalone helpers at ZERO additional parses.
        assert_eq!(
            parsed.wants_progressive_view(&headers),
            super::wants_progressive_view(&headers, query)
        );
        assert_eq!(
            parsed.handoff_eligible(),
            crate::handlers::background_jobs::handoff_eligible(query)
        );
        assert_eq!(
            parsed.names_denied_source(&deny_set),
            crate::inflight::names_denied_source(query, &deny_set)
        );
        assert_eq!(
            parsed.nano_query_cacheable(),
            super::nano_query_cacheable(query)
        );
        assert_eq!(
            parsed.share_eligible(&deny_set),
            crate::inflight::share_eligible(query, &deny_set)
        );
        assert_eq!(
            nanosiem_core::search::touches_signals_dataset_parsed(None, query, parsed.as_ast()),
            nanosiem_core::search::touches_signals_dataset(None, query)
        );
        assert!(parsed.enforce_ai_command_policy(&[], "search").is_ok());

        // No-op refresh (query unchanged by freeze_time_window) must NOT re-parse.
        parsed.refresh_if_changed(query);
        assert_eq!(parsed.parse_count(), 1);

        // Actual query rewrite (outer time modifier stripped) triggers exactly 1 re-parse.
        let rewritten = "class_uid=3002 status_id=2";
        parsed.refresh_if_changed(rewritten);
        assert_eq!(parsed.parse_count(), 2);
        assert!(parsed.nano_query_cacheable());

        // Denied-source query is caught accurately via the single-parsed AST.
        let probing = super::ParsedSearchQuery::parse(r#"source_type="hr_secret" | stats count"#);
        assert_eq!(probing.parse_count(), 1);
        assert!(probing.names_denied_source(&deny_set));
        assert!(!probing.share_eligible(&deny_set));
    }

    #[tokio::test]
    async fn untrusted_http_priority0_request_is_clamped_to_interactive_while_internal_token_admits() {
        use axum::body::Body;
        use axum::extract::FromRequest;
        use axum::http::{HeaderMap, HeaderName, HeaderValue, Request};
        use nanosiem_core::auth::service_credential::ServiceCredential;
        use nanosiem_core::search::QueryPriority;

        use crate::nano_ocsf::duckdb_pushdown::SearchLane;
        use crate::nano_ocsf::lanes::{
            authorize_internal_priority_caller, clamp_untrusted_request_priority,
            resolve_http_lanes, INTERNAL_TOKEN_HEADER, PRIORITY_LANE_HEADER,
        };
        use crate::nano_ocsf::{QueryLane, QueryLaneConfig, QueryLaneController};

        // 1. JSON body specifying integer `"priority": 0` deserializes via `SearchBody` as `Some("0")`.
        let payload = serde_json::json!({
            "query": "class_uid=3002",
            "time_range": {
                "start": "2026-01-01T00:00:00Z",
                "end": "2026-01-01T01:00:00Z"
            },
            "priority": 0
        });
        let http_req = Request::builder()
            .method("POST")
            .uri("/api/search")
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        let super::SearchBody { mut request, .. } =
            super::SearchBody::from_request(http_req, &()).await.expect("parse SearchBody");
        assert_eq!(request.priority.as_deref(), Some("0"));

        // 2. Untrusted user/UI request (no internal token) specifying `priority: 0` (and even a
        //    spoofed `x-nano-priority-lane: priority0` header) is silently clamped to Interactive!
        let mut untrusted_headers = HeaderMap::new();
        untrusted_headers.insert(
            HeaderName::from_static(PRIORITY_LANE_HEADER),
            HeaderValue::from_static("priority0"),
        );
        let configured_internal = Some("p0-shared-secret");
        let is_internal = authorize_internal_priority_caller(
            &untrusted_headers,
            configured_internal,
            &ServiceCredential::default(),
        );
        assert!(!is_internal);

        let resolved_untrusted =
            resolve_http_lanes(request.priority.as_deref(), &untrusted_headers, is_internal);
        assert_eq!(resolved_untrusted.query_lane, QueryLane::Interactive);
        assert_eq!(resolved_untrusted.search_lane, SearchLane::Interactive);
        assert_eq!(resolved_untrusted.admission_priority, QueryPriority::Interactive);
        assert!(resolved_untrusted.downgraded_from_priority0);

        clamp_untrusted_request_priority(&mut request, &resolved_untrusted);
        assert_eq!(
            request.priority, None,
            "clamped untrusted request must clear priority so no downstream code sees Priority 0"
        );

        // 3. Verify enforcement against a saturated Interactive lane: untrusted caller is rejected
        //    by Interactive saturation, while an internal-token caller enters Priority 0 immediately.
        let lanes = QueryLaneController::new(QueryLaneConfig {
            priority0_max_concurrent: 1,
            interactive_max_concurrent: 1,
            background_max_concurrent: 1,
            wait_timeout: std::time::Duration::from_millis(60),
        });
        let _sat = lanes.acquire(QueryLane::Interactive, None).await.unwrap();

        let untrusted_admit = lanes.acquire(resolved_untrusted.query_lane, None).await;
        assert!(
            matches!(untrusted_admit, Err(crate::SearchError::AdmissionDenied(_))),
            "clamped untrusted request must NOT steal a Priority 0 permit"
        );

        let mut internal_headers = HeaderMap::new();
        internal_headers.insert(
            HeaderName::from_static(INTERNAL_TOKEN_HEADER),
            HeaderValue::from_static("p0-shared-secret"),
        );
        assert!(authorize_internal_priority_caller(
            &internal_headers,
            configured_internal,
            &ServiceCredential::default()
        ));
        let resolved_internal = resolve_http_lanes(Some("0"), &internal_headers, true);
        assert_eq!(resolved_internal.query_lane, QueryLane::Priority0);
        assert_eq!(resolved_internal.search_lane, SearchLane::Priority0);
        assert_eq!(resolved_internal.admission_priority, QueryPriority::Detection);
        assert!(!resolved_internal.downgraded_from_priority0);

        let p0_permit = lanes
            .acquire(resolved_internal.query_lane, None)
            .await
            .expect("authenticated internal Priority 0 caller must admit immediately");
        assert_eq!(p0_permit.lane(), QueryLane::Priority0);

        // 4. Direct `POST /api/search/jobs` uses `SearchBody` (normalizing integer `priority: 0`)
        //    and records `elevation_denied_total` when an untrusted caller attempts Priority 0.
        let jobs_req = Request::builder()
            .method("POST")
            .uri("/api/search/jobs")
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        let super::SearchBody {
            request: mut jobs_search_req,
            ..
        } = super::SearchBody::from_request(jobs_req, &())
            .await
            .expect("POST /api/search/jobs SearchBody must normalize integer priority: 0");
        assert_eq!(jobs_search_req.priority.as_deref(), Some("0"));
        let jobs_resolved =
            resolve_http_lanes(jobs_search_req.priority.as_deref(), &HeaderMap::new(), false);
        assert!(jobs_resolved.downgraded_from_priority0);
        clamp_untrusted_request_priority(&mut jobs_search_req, &jobs_resolved);
        assert_eq!(jobs_search_req.priority, None);
        lanes.record_elevation_denied();
        assert_eq!(lanes.lane_headroom_snapshot().elevation_denied_total, 1);
    }

    #[test]
    fn fable_p1_7_nano_search_skips_cache_on_degraded_or_partial_warnings() {
        use super::should_cache_nano_search_response;
        use nanosiem_core::search::{QueryWarningOutput, SearchResponse};

        let mut resp = SearchResponse::empty();
        resp.results = vec![serde_json::json!({"id": "1"})];
        resp.total_count = 1;
        assert!(should_cache_nano_search_response(true, false, &resp));
        assert!(!should_cache_nano_search_response(true, true, &resp));
        assert!(!should_cache_nano_search_response(false, false, &resp));

        // Benign advisory warning remains cacheable.
        resp.warnings = Some(vec![QueryWarningOutput {
            severity: "info".to_string(),
            code: "AUTO_SORT_APPLIED".to_string(),
            message: "sorted".to_string(),
            suggestion: None,
            impact: None,
        }]);
        assert!(should_cache_nano_search_response(true, false, &resp));

        // Degraded / partial / unavailable warnings MUST skip cache write.
        for code in [
            "PARTIAL_RESULTS_DEGRADED",
            "JOIN_SUBSEARCH_TRUNCATED",
            "PREVALENCE_UNAVAILABLE",
        ] {
            resp.warnings = Some(vec![QueryWarningOutput {
                severity: "warning".to_string(),
                code: code.to_string(),
                message: "degraded".to_string(),
                suggestion: None,
                impact: None,
            }]);
            assert!(
                !should_cache_nano_search_response(true, false, &resp),
                "response with `{code}` must not be written to SearchResultCache"
            );
        }
    }

    #[test]
    fn fable_r2_p2_20_partial_field_inventory_is_never_cached() {
        use super::should_cache_nano_field_inventory;
        use nanosiem_core::search::service::{DynamicFieldInventory, InventoryGap};

        let complete = DynamicFieldInventory {
            names: vec!["unmapped.foo".to_string()],
            partial: false,
            reason: None,
            rows_examined: Some(100),
            row_limit: Some(50_000),
        };
        assert!(should_cache_nano_field_inventory(true, &complete));
        assert!(!should_cache_nano_field_inventory(false, &complete));

        let partial = DynamicFieldInventory {
            names: vec!["unmapped.foo".to_string()],
            partial: true,
            reason: Some(InventoryGap::ScanFailed),
            rows_examined: Some(10),
            row_limit: Some(50_000),
        };
        assert!(
            !should_cache_nano_field_inventory(true, &partial),
            "partial field inventory must never be cached"
        );
        // Rolling-upgrade read guard: pre-existing cached partial DTOs are also bypassed on hit.
        let cached_partial = super::CachedDynamicFieldInventory::from_inventory(&partial);
        assert!(Some(cached_partial).filter(|c| !c.partial && !c.names.is_empty()).is_none());
        let cached_complete = super::CachedDynamicFieldInventory::from_inventory(&complete);
        assert!(Some(cached_complete).filter(|c| !c.partial && !c.names.is_empty()).is_some());

        // RC3 P1-1: empty field inventory is also never cached.
        let empty = DynamicFieldInventory {
            names: vec![],
            partial: false,
            reason: None,
            rows_examined: Some(0),
            row_limit: Some(50_000),
        };
        assert!(!should_cache_nano_field_inventory(true, &empty));
    }

    #[test]
    fn rc3_p1_1_companion_cache_guards_skip_empty_and_degraded_responses() {
        use super::{
            should_cache_field_stats, should_cache_field_values, should_cache_prevalence_scatter,
            FieldStatsResponse, FieldValuesResponse,
        };
        use nanosiem_core::prevalence::{
            ArtifactType, PrevalenceCoverageState, PrevalenceProductState, PrevalenceScatterData,
            PrevalenceScatterPoint,
        };
        use nanosiem_core::search::{FieldInfo, FieldValueInfo};

        let sample_field = FieldInfo {
            name: "actor.user.name".to_string(),
            field_type: "string".to_string(),
            count: 5,
            cardinality: Some(2),
            top_values: vec![("alice".to_string(), 5)],
        };

        // field-stats: empty, 0 events, partial, or partial_reason must be skipped.
        assert!(!should_cache_field_stats(&FieldStatsResponse {
            fields: vec![],
            total_events: 0,
            rows_examined: Some(0),
            row_cap: None,
            sampled: false,
            partial: false,
            partial_reason: None,
        }));
        assert!(!should_cache_field_stats(&FieldStatsResponse {
            fields: vec![sample_field.clone()],
            total_events: 0,
            rows_examined: Some(0),
            row_cap: None,
            sampled: false,
            partial: false,
            partial_reason: None,
        }));
        assert!(!should_cache_field_stats(&FieldStatsResponse {
            fields: vec![sample_field.clone()],
            total_events: 5,
            rows_examined: Some(5),
            row_cap: None,
            sampled: false,
            partial: true,
            partial_reason: Some("degraded_segments".to_string()),
        }));
        assert!(should_cache_field_stats(&FieldStatsResponse {
            fields: vec![sample_field],
            total_events: 5,
            rows_examined: Some(5),
            row_cap: None,
            sampled: false,
            partial: false,
            partial_reason: None,
        }));

        // field-values: empty must be skipped.
        assert!(!should_cache_field_values(&FieldValuesResponse {
            field: "actor.user.name".to_string(),
            values: vec![],
            returned_value_count: 0,
            covered_event_count: 0,
            may_have_more_values: false,
            total_count: 0,
        }));
        assert!(should_cache_field_values(&FieldValuesResponse {
            field: "actor.user.name".to_string(),
            values: vec![FieldValueInfo {
                value: "alice".to_string(),
                count: 5,
                percentage: 100.0,
            }],
            returned_value_count: 1,
            covered_event_count: 5,
            may_have_more_values: false,
            total_count: 5,
        }));

        // prevalence-artifacts: empty or warming/stale/partial must be skipped.
        let empty_scatter = PrevalenceScatterData {
            hash_points: vec![],
            domain_points: vec![],
            ip_points: vec![],
            registered_domain_points: vec![],
            src_ip_points: vec![],
            web_src_ip_points: vec![],
            process_points: vec![],
            parent_child_points: vec![],
            rarity_threshold: 3,
            product_state: None,
        };
        assert!(!should_cache_prevalence_scatter(&empty_scatter));

        let now = chrono::Utc::now();
        let mut populated_scatter = empty_scatter.clone();
        populated_scatter.domain_points.push(PrevalenceScatterPoint {
            artifact: "example.com".to_string(),
            artifact_type: ArtifactType::Domain,
            host_count: Some(1),
            is_rare: true,
            prevalence_score: 1,
            total_occurrences: 1,
            first_seen: now,
            last_seen: now,
        });
        assert!(should_cache_prevalence_scatter(&populated_scatter));

        let mut warming_scatter = populated_scatter.clone();
        warming_scatter.product_state = Some(PrevalenceProductState {
            state: PrevalenceCoverageState::Warming,
            warming: true,
            stale: false,
            partial: false,
            covered_since: None,
            refreshed_at: None,
            ingest_head: None,
            window_start: now,
            retry_after_s: Some(30),
            age_s: None,
        });
        assert!(!should_cache_prevalence_scatter(&warming_scatter));
    }

    #[test]
    fn nano_response_truncated_flag_is_consistent_on_cache_hit_and_miss() {
        use super::apply_nano_response_truncated_flag;
        use chrono::Utc;
        use nanosiem_core::search::{SearchRequest, SearchResponse};

        let now = Utc::now();
        let tr = nanosiem_core::search::TimeRangeInput::new(
            now - chrono::Duration::hours(1),
            now,
        );
        let mk_resp = || SearchResponse {
            results: vec![serde_json::json!({"id": "1"})],
            total_count: 500,
            execution_time_ms: 5,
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

        // 1. Agent header with explicit limit & more total rows than returned -> truncated=true
        //    identically on both cache miss (fresh) and cache hit (cloned from cache).
        let req_agent = SearchRequest {
            query: "*".to_string(),
            time_range: tr.clone(),
            limit: Some(1),
            offset: Some(0),
            include_sql: None,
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
        let mut agent_headers = axum::http::HeaderMap::new();
        agent_headers.insert(
            "x-nano-query-class",
            axum::http::HeaderValue::from_static("agent"),
        );

        let cached_raw = mk_resp();
        let mut miss_resp = cached_raw.clone();
        let mut hit_resp = cached_raw;
        apply_nano_response_truncated_flag(&mut miss_resp, &req_agent, &agent_headers);
        apply_nano_response_truncated_flag(&mut hit_resp, &req_agent, &agent_headers);
        assert!(miss_resp.truncated);
        assert_eq!(hit_resp.truncated, miss_resp.truncated);

        // 2. Non-agent interactive request with no explicit limit and partial results -> truncated=true
        //    identically on hit and miss.
        let req_default_limit = SearchRequest {
            limit: None,
            ..req_agent.clone()
        };
        let empty_headers = axum::http::HeaderMap::new();
        let mut miss_default = mk_resp();
        let mut hit_default = mk_resp();
        apply_nano_response_truncated_flag(&mut miss_default, &req_default_limit, &empty_headers);
        apply_nano_response_truncated_flag(&mut hit_default, &req_default_limit, &empty_headers);
        assert!(miss_default.truncated);
        assert_eq!(hit_default.truncated, miss_default.truncated);

        // 3. Explicit UI page (limit=Some(1), non-agent, no warnings) stays truncated=false on both.
        let mut miss_ui = mk_resp();
        let mut hit_ui = mk_resp();
        apply_nano_response_truncated_flag(&mut miss_ui, &req_agent, &empty_headers);
        apply_nano_response_truncated_flag(&mut hit_ui, &req_agent, &empty_headers);
        assert!(!miss_ui.truncated);
        assert_eq!(hit_ui.truncated, miss_ui.truncated);
    }

    #[test]
    fn r3_18_sync_search_cacheability_rejects_nested_identity_enrichment() {
        // Plain event query stays cacheable.
        let plain = "class_uid=4001 | stats count() by src_endpoint.ip";
        assert!(nanosiem_core::query::parse_query(plain).is_ok());
        assert!(super::nano_query_cacheable(plain));
        assert!(super::ParsedSearchQuery::parse(plain).nano_query_cacheable());
        assert!(!crate::nano_ocsf::backend::query_uses_identity_enrichment(plain));

        // Direct AND nested identity-enrichment queries MUST be rejected by BOTH
        // `ParsedSearchQuery::nano_query_cacheable`, `nano_query_cacheable`, and
        // `reads_state_outside_the_events_parsed`.
        let identity_queries = [
            "class_uid=4001 | resolve_identity src_endpoint.ip",
            "class_uid=4001 | asset src_endpoint.ip",
            "class_uid=4001 | where src_endpoint.ip IN [search class_uid=4001 | resolve_identity src_endpoint.ip | fields src_endpoint.ip]",
            "class_uid=4001 | streamstats count(eval(resolve_identity(src_endpoint.ip))) as c",
            r#"class_uid=4001 | transaction src_endpoint.ip startswith=(resolve_identity(src_endpoint.ip)="host-a")"#,
            r#"class_uid=4001 | sequence by src_endpoint.ip [class_uid=4001 | where resolve_identity(src_endpoint.ip)="host-a"]"#,
            "class_uid=4001 | risk score=resolve_identity(src_endpoint.ip)",
        ];
        for q in identity_queries {
            assert!(
                crate::nano_ocsf::backend::query_uses_identity_enrichment(q),
                "recursive identity walker must detect identity enrichment in: {q}"
            );
            let parsed = super::ParsedSearchQuery::parse(q);
            assert!(
                !parsed.nano_query_cacheable(),
                "R3-18: ParsedSearchQuery::nano_query_cacheable must reject identity query: {q}"
            );
            assert!(
                !super::nano_query_cacheable(q),
                "R3-18: nano_query_cacheable must reject identity query: {q}"
            );
            assert!(
                crate::cache::reads_state_outside_the_events_parsed(parsed.as_ast()),
                "R3-18: reads_state_outside_the_events_parsed must reject identity query: {q}"
            );
        }

        // Also assert directly against a syntactically valid parsed AST containing a nested
        // `resolve_identity(...)` inside `Command::Transaction` (a node NOT traversed by the
        // older `nano_query_ast_cacheable` walker!) so we prove the AST walker itself rejects it.
        let nested_tx_ast = nanosiem_core::query::Query::Piped {
            source: Box::new(nanosiem_core::query::parse_query("*").unwrap()),
            command: nanosiem_core::query::Command::Transaction {
                fields: vec!["src_endpoint.ip".to_string()],
                maxspan: None,
                maxevents: None,
                startswith: Some(nanosiem_core::query::SearchExpr::EvalPredicate(
                    nanosiem_core::query::EvalExpression::FunctionCall {
                        name: "resolve_identity".to_string(),
                        args: vec![nanosiem_core::query::EvalExpression::Field(
                            "src_endpoint.ip".to_string(),
                        )],
                    },
                )),
                endswith: None,
            },
        };
        assert!(
            crate::nano_ocsf::backend::query_ast_uses_identity_enrichment(&nested_tx_ast),
            "recursive AST walker must detect resolve_identity inside Command::Transaction"
        );
        assert!(
            crate::cache::reads_state_outside_the_events_parsed(Some(&nested_tx_ast)),
            "R3-18: reads_state_outside_the_events_parsed must reject nested Transaction identity AST"
        );
        let parsed_nested = super::ParsedSearchQuery {
            raw: "synthetic".to_string(),
            parsed: Some(nested_tx_ast),
            has_outer_time_modifiers: false,
            parse_count: 1,
        };
        assert!(
            !parsed_nested.nano_query_cacheable(),
            "R3-18: ParsedSearchQuery::nano_query_cacheable must reject nested Transaction identity AST"
        );
    }
}

/// Apply consistent `SearchResponse.truncated` semantics on BOTH cache hit and cache miss.
fn apply_nano_response_truncated_flag(
    response: &mut SearchResponse,
    request: &SearchRequest,
    request_headers: &axum::http::HeaderMap,
) {
    let is_agent_query = request_headers
        .get("x-nano-query-class")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("agent"))
        || nanosiem_core::search::ai_command_policy::current_search_origin()
            == nanosiem_core::search::ai_command_policy::SearchOrigin::Ai;
    if !response.truncated
        && (nanosiem_core::search::compute_truncated_from_warnings(response.warnings.as_deref())
            || ((is_agent_query || request.limit.is_none())
                && request.offset.unwrap_or(0) == 0
                && (response.results.len() as u64) < response.total_count))
    {
        response.truncated = true;
    }
}

/// Decide whether a completed `nano_ocsf` search response may be written to `SearchResultCache`.
///
/// Skips followers (the leader writes the cache), empty result sets (NAN-1027), and any response
/// carrying degraded/partial/unavailable warnings (Fable rc17 P1 #7).
fn should_cache_nano_search_response(
    cacheable: bool,
    follower: bool,
    response: &SearchResponse,
) -> bool {
    cacheable
        && !follower
        && !response.results.is_empty()
        && !crate::cache::response_has_uncacheable_warnings(response.warnings.as_deref())
}

/// Decide whether a completed `nano_ocsf` dynamic field inventory may be written to
/// `SearchResultCache` (`Fable R2 P2-20` + RC3 P1-1).
///
/// Skips any `partial == true` OR empty (`names.is_empty()`) inventory so a degraded
/// or empty snapshot is never pinned in cache for up to 3600s.
fn should_cache_nano_field_inventory(
    cacheable: bool,
    inventory: &nanosiem_core::search::service::DynamicFieldInventory,
) -> bool {
    cacheable && !inventory.partial && !inventory.names.is_empty()
}

/// Never cache empty or partial/degraded field-stats responses in Valkey.
pub(crate) fn should_cache_field_stats(resp: &FieldStatsResponse) -> bool {
    !resp.partial
        && resp.partial_reason.is_none()
        && !resp.fields.is_empty()
        && resp.total_events > 0
}

/// Never cache empty field-values responses in Valkey.
pub(crate) fn should_cache_field_values(resp: &FieldValuesResponse) -> bool {
    !resp.values.is_empty() && resp.covered_event_count > 0
}

/// Never cache empty or warming/stale/partial prevalence scatter responses in Valkey.
pub(crate) fn should_cache_prevalence_scatter(resp: &PrevalenceScatterData) -> bool {
    if resp
        .product_state
        .as_ref()
        .is_some_and(|s| s.warming || s.stale || s.partial)
    {
        return false;
    }
    !resp.hash_points.is_empty()
        || !resp.domain_points.is_empty()
        || !resp.ip_points.is_empty()
        || !resp.registered_domain_points.is_empty()
        || !resp.src_ip_points.is_empty()
        || !resp.web_src_ip_points.is_empty()
        || !resp.process_points.is_empty()
        || !resp.parent_child_points.is_empty()
}

/// NAN-5817: a mistyped query lands on the prevalence-artifacts call on every
/// search page load; only an internal failure is a Sentry error.
fn log_prevalence_artifacts_failure(e: &nanosiem_core::SearchError) {
    if e.is_internal() {
        tracing::error!(error = ?e, "Prevalence artifacts failed");
    } else {
        tracing::warn!(error = ?e, "Prevalence artifacts failed");
    }
}

#[cfg(test)]
#[path = "search_log_level_tests.rs"]
mod search_log_level_tests;
