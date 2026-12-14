// SPDX-License-Identifier: AGPL-3.0-or-later

//! Durable background search jobs (NAN-4915): submit / attach, result pages,
//! and the shared authorization + response helpers the batch, stream, and job
//! routes use.
//!
//! Contract (S5, "never a silent empty 200"): a search only ever becomes a job
//! answer for a caller that asked for one — `async_mode: true`, `POST
//! /api/search/jobs`, or the `x-nano-accept-async: 1` header that permits an
//! interactive search to be handed off at the budget. A job answer carries a
//! `job_id` and NO `results` key; pages of a job that is not completed are a
//! 409 `JOB_NOT_READY`, never an empty page.

use axum::{
    Json,
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
};
use nanosiem_core::{
    SearchRequest,
    auth::{ScopeSet, permissions},
    search::{
        AsyncSearchResponse, SearchJobStatus,
        background::{
            DurableSearchJob, JobOrigin, JobResultsPage, SubmitOutcome, decode_job_id,
        },
    },
};
use serde::Deserialize;

use crate::error::ErrorResponse;
use crate::{SearchState, error::SearchError};

/// Request header by which a client accepts a job answer from `POST
/// /api/search` / `POST /api/search/stream` when the search outruns the
/// interactive budget. Clients that do not send it never receive one.
pub const HEADER_ACCEPT_ASYNC: &str = "x-nano-accept-async";

/// Response header naming the job a search was handed off to.
pub const HEADER_SEARCH_JOB: &str = "x-nano-search-job";

/// Extractor for [`HEADER_ACCEPT_ASYNC`] (`1` / `true`).
#[derive(Clone, Copy, Debug)]
pub struct AcceptAsync(pub bool);

impl<S: Sync> axum::extract::FromRequestParts<S> for AcceptAsync {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let accept = parts
            .headers
            .get(HEADER_ACCEPT_ASYNC)
            .and_then(|v| v.to_str().ok())
            .map(|v| {
                let v = v.trim();
                v == "1" || v.eq_ignore_ascii_case("true")
            })
            .unwrap_or(false);
        Ok(AcceptAsync(accept))
    }
}

/// Whether an interactive search may be handed off to a background job
/// (NAN-4915) when it outlives the interactive budget.
///
/// NAN-5277: never for a `| ai` search. Its time goes to the LLM call, not to
/// ClickHouse, so a hand-off re-ran the whole search and paid for the model
/// call twice, and the re-run held one of the few background workers per
/// replica (default 2) for minutes. Every other user's escalated search queued
/// behind it. The `| ai` call is bounded in the search service instead
/// (`ai_pipe_guard`), so the interactive request finishes on its own. A query
/// that does not parse keeps the hand-off (the search fails fast either way).
#[cfg(test)]
pub(crate) fn handoff_eligible(query: &str) -> bool {
    handoff_eligible_parsed(nanosiem_core::query::parse_query(query).ok().as_ref())
}

/// Like [`handoff_eligible`] using a pre-parsed nPL AST (`CP-12`).
pub(crate) fn handoff_eligible_parsed(parsed: Option<&nanosiem_core::query::Query>) -> bool {
    match parsed {
        Some(ast) => nanosiem_core::search::query_processing::extract_ai_command(ast).is_none(),
        None => true,
    }
}

/// The job answer for a submission / attach / hand-off.
pub(crate) fn async_response(outcome: &SubmitOutcome) -> AsyncSearchResponse {
    AsyncSearchResponse {
        job_id: outcome.job.public_id(),
        status: outcome.job.state.to_string(),
        attached: Some(outcome.attached),
        origin: Some(outcome.job.origin),
    }
}

/// Header map stamping `x-nano-search-job` for a job answer.
pub(crate) fn job_headers(mut headers: HeaderMap, outcome: &SubmitOutcome) -> HeaderMap {
    if let Ok(value) = HeaderValue::from_str(&outcome.job.public_id()) {
        headers.insert(HEADER_SEARCH_JOB, value);
    }
    headers
}

/// Submit (or attach) a durable job for `request` under the caller's scope.
pub(crate) async fn submit_job(
    state: &SearchState,
    auth: &crate::AuthContext,
    request: &SearchRequest,
    scope: &ScopeSet,
    origin: JobOrigin,
) -> Result<SubmitOutcome, SearchError> {
    // NAN-5612: every job submission (POST /api/search async, the jobs route,
    // a hand-off) passes here; dataset=signals also needs detections:view.
    super::require_dataset_access(auth, request.dataset.as_deref(), &request.query)?;
    // NAN-5437: enforce AI command policy before queuing a background job.
    {
        let limits = state.search.query_limits();
        let allowed = limits.read().await.ai_allowed_commands().to_vec();
        nanosiem_core::search::ai_command_policy::enforce_text(
            &request.query,
            &allowed,
            "submit_search_job",
        )?;
    }
    let mut sanitized_request = request.clone();
    if sanitized_request
        .priority
        .as_deref()
        .is_some_and(crate::nano_ocsf::lanes::is_priority0_priority)
    {
        sanitized_request.priority = None;
    }
    if let Some(ref nano) = state.nano_ocsf {
        return nano
            .background_jobs()
            .submit(
                std::sync::Arc::clone(nano),
                &sanitized_request,
                auth.claims.sub,
                auth.explicit_tenant_id(),
                scope,
                origin,
            )
            .await;
    }
    state
        .background_jobs
        .submit(&sanitized_request, auth.claims.sub, scope, origin)
        .await
        .map_err(SearchError::from)
}

/// Load a durable job the caller may READ: `search:execute` (checked by the
/// caller first), ownership unless `settings:system` (or a team-wide settled
/// reusable job in the same `(tenant_id, ScopeSet)` on `nano_ocsf`), and the
/// NAN-2096 source-scope re-check against the job's stamp. Every refusal is
/// the same 404 a missing job returns, so this is not an existence oracle.
pub(crate) async fn load_readable_job(
    state: &SearchState,
    auth: &crate::AuthContext,
    public_id: &str,
) -> Result<DurableSearchJob, SearchError> {
    let scope = super::search::effective_scope(auth);
    if let Some(ref nano) = state.nano_ocsf {
        let id = decode_job_id(public_id).ok_or_else(|| not_found(public_id))?;
        let is_admin = auth.claims.has_permission(permissions::SETTINGS_SYSTEM);
        let expected_tenant = auth
            .explicit_tenant_id()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| nano.tenant_filter().map(str::to_string));
        let (job, job_tenant) = nano
            .background_jobs()
            .get_with_tenant_async(id)
            .await
            .ok_or_else(|| not_found(public_id))?;
        if job_tenant != expected_tenant {
            return Err(not_found(public_id));
        }
        let owner_or_admin = is_admin || job.owner_user_id == auth.claims.sub;
        let team_settled_ok = !owner_or_admin
            && nano.background_jobs().is_team_readable_settled(
                job.id,
                expected_tenant.as_deref(),
                &scope,
            );
        if !owner_or_admin && !team_settled_ok {
            return Err(not_found(public_id));
        }
        let visible = job.result_visible_under(scope.deny_set())
            && nano.background_jobs().is_visible_under(job.id, &scope);
        if !visible {
            tracing::warn!(
                job_id = %public_id,
                user_id = %auth.claims.sub,
                "Background search job hidden: caller's source scope narrowed since submission"
            );
            return Err(not_found(public_id));
        }
        return Ok(job);
    }

    let job = load_owned_job(state, auth, public_id).await?;
    let visible = job.result_visible_under(scope.deny_set());
    if !visible {
        tracing::warn!(
            job_id = %public_id,
            user_id = %auth.claims.sub,
            "Background search job hidden: caller's source scope narrowed since submission"
        );
        return Err(not_found(public_id));
    }
    Ok(job)
}

/// Load a durable job the caller owns (or any job for `settings:system`),
/// WITHOUT the scope re-check — used by cancel, which destroys rather than
/// reads (see `cancel_search_job`).
pub(crate) async fn load_owned_job(
    state: &SearchState,
    auth: &crate::AuthContext,
    public_id: &str,
) -> Result<DurableSearchJob, SearchError> {
    let id = decode_job_id(public_id).ok_or_else(|| not_found(public_id))?;
    let is_admin = auth.claims.has_permission(permissions::SETTINGS_SYSTEM);
    if let Some(ref nano) = state.nano_ocsf {
        let expected_tenant = auth
            .explicit_tenant_id()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| nano.tenant_filter().map(str::to_string));
        let (job, job_tenant) = nano
            .background_jobs()
            .get_with_tenant_async(id)
            .await
            .ok_or_else(|| not_found(public_id))?;
        if job_tenant != expected_tenant {
            return Err(not_found(public_id));
        }
        if !is_admin && job.owner_user_id != auth.claims.sub {
            return Err(not_found(public_id));
        }
        return Ok(job);
    }
    let job = state
        .background_jobs
        .get(id)
        .await
        .map_err(SearchError::from)?
        .ok_or_else(|| not_found(public_id))?;
    if !is_admin && job.owner_user_id != auth.claims.sub {
        return Err(not_found(public_id));
    }
    Ok(job)
}

fn not_found(public_id: &str) -> SearchError {
    SearchError::NotFound(format!("Job not found: {public_id}"))
}

/// Submit a background search job
///
/// Runs the search as a durable background job and returns its id
/// immediately. If the caller already has an identical job queued or running
/// (same query, absolute time range, dataset/view flags and source scope), the
/// response attaches to it (`attached: true`) instead of starting a second
/// scan. Poll `GET /api/search/jobs/{job_id}` and page completed results with
/// `GET /api/search/jobs/{job_id}/results`. Jobs and their rows are kept for
/// 24 hours and survive search-service restarts.
#[utoipa::path(
    post,
    path = "/api/search/jobs",
    tag = "search",
    request_body = SearchRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 202, description = "Job created or attached", body = AsyncSearchResponse),
        (status = 400, description = "Invalid query or time range", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Missing search:execute permission", body = ErrorResponse),
    )
)]
pub async fn submit_search_job(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
    request_headers: HeaderMap,
    super::search::SearchBody { mut request, .. }: super::search::SearchBody,
) -> Result<(StatusCode, HeaderMap, Json<AsyncSearchResponse>), SearchError> {
    super::require_search_execute(&auth)?;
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
            "Clamped untrusted Priority 0 background job request"
        );
        if let Some(ref nano) = state.nano_ocsf {
            nano.lane_controller().record_elevation_denied();
        }
    }
    let scope = super::search::effective_scope(&auth);
    let outcome = submit_job(&state, &auth, &request, &scope, JobOrigin::Submitted).await?;
    Ok((
        StatusCode::ACCEPTED,
        job_headers(HeaderMap::new(), &outcome),
        Json(async_response(&outcome)),
    ))
}

/// Paging parameters for a completed job's rows.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct JobResultsQuery {
    /// Offset of the first row (default 0).
    pub offset: Option<u64>,
    /// Page size (default 500, max 10000).
    pub limit: Option<u64>,
}

/// Page through a completed background job's results
///
/// Continuation: reads stored rows, never re-runs the search. Returns 409
/// `JOB_NOT_READY` while the job is queued or running, if it failed or was
/// cancelled, or if the replica serving the read does not yet hold every
/// stored row; 400 for an offset past the stored rows — never an empty or
/// short page that could be mistaken for "no more matches".
#[utoipa::path(
    get,
    path = "/api/search/jobs/{job_id}/results",
    tag = "search",
    params(
        ("job_id" = String, Path, description = "Background search job ID (sjob_…)"),
        JobResultsQuery,
    ),
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "One page of the job's rows (may stop early at the page byte budget; follow next_offset)", body = JobResultsPage),
        (status = 400, description = "offset is beyond the rows this job stored", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Missing search:execute permission", body = ErrorResponse),
        (status = 404, description = "Job not found", body = ErrorResponse),
        (status = 409, description = "Job not completed (running, failed or cancelled), or its rows are still replicating (retry)", body = ErrorResponse),
    )
)]
pub async fn get_search_job_results(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
    Path(job_id): Path<String>,
    Query(page): Query<JobResultsQuery>,
) -> Result<Json<JobResultsPage>, SearchError> {
    super::require_search_execute(&auth)?;
    let job = load_readable_job(&state, &auth, &job_id).await?;
    match job.state {
        SearchJobStatus::Completed => {}
        SearchJobStatus::Queued | SearchJobStatus::Running => {
            return Err(SearchError::JobNotReady(
                "Search job is still running; poll its status until it completes".to_string(),
            ));
        }
        SearchJobStatus::Failed => {
            return Err(SearchError::JobNotReady(format!(
                "Search job failed: {}",
                job.error_message.as_deref().unwrap_or("unknown error")
            )));
        }
        SearchJobStatus::Cancelled => {
            return Err(SearchError::JobNotReady(
                "Search job was cancelled".to_string(),
            ));
        }
    }
    let caller_tenant = auth.explicit_tenant_id();
    if let Some(ref nano) = state.nano_ocsf {
        let mut page = nano.background_jobs().results_page(
            &job,
            page.offset.unwrap_or(0),
            page.limit.unwrap_or(500),
        )?;
        // A6.1: re-redact stored job result pages on read so pre-erasure jobs cannot
        // leak PII erased after the job completed.
        crate::redact_gdpr_values_for_tenant(&mut page.rows, caller_tenant.as_deref()).await;
        return Ok(Json(page));
    }
    let mut page = state
        .background_jobs
        .results_page(&job, page.offset.unwrap_or(0), page.limit.unwrap_or(500))
        .await
        .map_err(SearchError::from)?;
    crate::redact_gdpr_values_for_tenant(&mut page.rows, caller_tenant.as_deref()).await;
    Ok(Json(page))
}

#[cfg(test)]
#[path = "background_jobs_tests.rs"]
mod tests;
