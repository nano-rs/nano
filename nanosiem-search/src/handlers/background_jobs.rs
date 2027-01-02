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
    if auth.agent_credential {
        return Err(SearchError::agent_endpoint_restricted(
            "Agent API keys cannot submit background search jobs (POST /api/search/jobs) because background jobs bypass Agent Lane QPM, concurrency, and row caps. Use POST /api/search, POST /api/search/sql, or /api/agentlane/{npl,sql,schema} instead.",
        ));
    }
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
    sanitized_request.deep_scan = sanitized_request.deep_scan.filter(|&v| v);
    if sanitized_request
        .priority
        .as_deref()
        .is_some_and(crate::nano_ocsf::lanes::is_priority0_priority)
    {
        sanitized_request.priority = None;
    }
    let allow_identity_enrichment = auth.claims.has_permission(permissions::ENRICHMENTS_VIEW);
    if let Some(ref nano) = state.nano_ocsf {
        let scoped_nano = nano.with_identity_enrichment(allow_identity_enrichment);
        return scoped_nano
            .background_jobs()
            .submit(
                std::sync::Arc::clone(&scoped_nano),
                &sanitized_request,
                auth.claims.sub,
                auth.explicit_tenant_id(),
                scope,
                origin,
            )
            .await;
    }
    if crate::nano_ocsf::adapter::is_deviations_dataset_request(
        &sanitized_request.query,
        sanitized_request.dataset.as_deref(),
    ) {
        return Err(SearchError::QueryError(
            "dataset=deviations is only supported on nano/spool storage (not ClickHouse)"
                .to_string(),
        ));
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
        let allow_identity_enrichment = auth.claims.has_permission(permissions::ENRICHMENTS_VIEW);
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
            && nano
                .background_jobs()
                .is_team_readable_settled_with_enrichment(
                    job.id,
                    expected_tenant.as_deref(),
                    &scope,
                    allow_identity_enrichment,
                );
        if !owner_or_admin && !team_settled_ok {
            return Err(not_found(public_id));
        }
        let visible = job.result_visible_under(scope.deny_set())
            && nano.background_jobs().is_visible_under(job.id, &scope)
            && nano
                .background_jobs()
                .is_identity_enrichment_visible(job.id, allow_identity_enrichment);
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
    let visible = job.result_visible_under(scope.deny_set())
        && !(scope.signals_denied()
            && nanosiem_core::search::touches_signals_dataset(
                job.request.dataset.as_deref(),
                &job.request.query,
            ));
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

/// Returns `true` when any stored ClickHouse background-job row carries an
/// embedded `_cloud_overview` that was (or could have been) computed with
/// `detections:view` signal anomalies included (`_cloud_signals_included != false`).
///
/// Used on ClickHouse job-read paths to enforce post-run `detections:view`
/// revocation fail-closed without blocking signal-free `| cloud` deep scans
/// run by callers who never had `detections:view` (NAN-6510).
pub(crate) fn rows_contain_cloud_signals(rows: &[serde_json::Value]) -> bool {
    rows.iter().any(|row| {
        row.get("_cloud_signals_included")
            .and_then(|v| v.as_bool())
            == Some(true)
            || (row.get("_cloud_overview").is_some()
                && row
                    .get("_cloud_signals_included")
                    .and_then(|v| v.as_bool())
                    != Some(false))
    })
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
    // This store records no tenant.
    if !auth.administers_every_tenant() && job.owner_user_id != auth.claims.sub {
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
    if auth.agent_credential {
        return Err(SearchError::agent_endpoint_restricted(
            "Agent API keys cannot submit background search jobs (POST /api/search/jobs) because background jobs bypass Agent Lane QPM, concurrency, and row caps. Use POST /api/search, POST /api/search/sql, or /api/agentlane/{npl,sql,schema} instead.",
        ));
    }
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
    // NAN-6510: normalize `deep_scan: Some(false)` → `None` and explicitly
    // reject `| ai` + `deep_scan: true` with the same message as `POST /api/search`.
    request.deep_scan = request.deep_scan.filter(|&v| v);
    if request.deep_scan == Some(true) && !handoff_eligible(&request.query) {
        return Err(SearchError::BadRequest(
            "`| ai` searches cannot use deep_scan background mode".to_string(),
        ));
    }
    super::search::enforce_ai_query_policy(&state, &request.query, "search_job").await?;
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
        (status = 410, description = "Stored identity-enriched job results were invalidated by a subsequent GDPR erasure; re-run the query", body = ErrorResponse),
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
    let uses_identity =
        crate::nano_ocsf::backend::query_uses_identity_enrichment(&job.request.query);
    if uses_identity {
        crate::check_identity_job_gdpr_invalidation(
            &state,
            caller_tenant.as_deref(),
            job.started_at,
            job.finished_at,
        )
        .await?;
    }
    if let Some(ref nano) = state.nano_ocsf {
        let mut page = nano.background_jobs().results_page(
            &job,
            page.offset.unwrap_or(0),
            page.limit.unwrap_or(500),
        )?;
        // A6.1 + Fable R3-13: For identity-enrichment jobs, drop matching erased rows completely
        // instead of field-by-field redaction so pre-erasure IP-to-hostname bindings are never
        // served after GDPR Art. 17 erasure. The rows that stay are redacted field-by-field.
        if uses_identity {
            let dropped = crate::drop_gdpr_matching_rows_for_tenant(
                &mut page.rows,
                caller_tenant.as_deref(),
            )
            .await;
            if dropped > 0 {
                page.row_count = page.row_count.saturating_sub(dropped as u64);
            }
        }
        crate::redact_gdpr_values_for_tenant(&mut page.rows, caller_tenant.as_deref()).await;
        return Ok(Json(page));
    }
    let mut page = state
        .background_jobs
        .results_page(&job, page.offset.unwrap_or(0), page.limit.unwrap_or(500))
        .await
        .map_err(SearchError::from)?;
    if super::search::effective_scope(&auth).signals_denied()
        && rows_contain_cloud_signals(&page.rows)
    {
        tracing::warn!(
            job_id = %job_id,
            user_id = %auth.claims.sub,
            "Background search job results hidden: caller lacks detections:view for embedded cloud signals"
        );
        return Err(not_found(&job_id));
    }
    if uses_identity {
        let dropped = crate::drop_gdpr_matching_rows_for_tenant(
            &mut page.rows,
            caller_tenant.as_deref(),
        )
        .await;
        if dropped > 0 {
            page.row_count = page.row_count.saturating_sub(dropped as u64);
        }
    }
    crate::redact_gdpr_values_for_tenant(&mut page.rows, caller_tenant.as_deref()).await;
    Ok(Json(page))
}

#[cfg(test)]
#[path = "background_jobs_tests.rs"]
mod tests;

#[cfg(test)]
mod r2_2_identity_enrichment_tests {
    use super::*;
    use chrono::{DateTime, Duration, Utc};
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::entity_directory::{
        save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
        SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
    };
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::{auth::types::TokenClaims, DualPool, TimeRangeInput};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn mk_auth(sub: uuid::Uuid, with_enrichments_view: bool, is_admin: bool) -> crate::AuthContext {
        let mut perms = vec![permissions::SEARCH_EXECUTE.to_string()];
        if with_enrichments_view {
            perms.push(permissions::ENRICHMENTS_VIEW.to_string());
        }
        if is_admin {
            perms.push(permissions::SETTINGS_SYSTEM.to_string());
        }
        crate::AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: "nanosiem".to_string(),
            aud: "nanosiem-search".to_string(),
            sub,
            roles: Vec::new(),
            permissions: perms,
            exp: i64::MAX,
            iat: 0,
            jti: uuid::Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    async fn setup_fixture() -> (std::path::PathBuf, SearchState, Arc<crate::nano_ocsf::NanoOcsfBackend>, i64) {
        let dir = std::env::temp_dir().join(format!("fable_r2_2_bg_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let dhcp_id = deterministic_source_type_id("dhcp");
        let mut builder = EntityDirectoryBuilder::new(90);
        builder.fold_sidecar(&SegmentIdentitySidecar {
            tenant_id: "default".to_string(),
            source_type_names: BTreeMap::from([(dhcp_id, "dhcp".to_string())]),
            ip_intervals: vec![IdentityIpIntervalObservation {
                ip: "10.88.0.15".parse().unwrap(),
                hostname: Some("bg-exec-laptop".to_string()),
                user: Some("bg.alice".to_string()),
                source_type_id: dhcp_id,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                valid_from_ms: now_ms - 60_000,
                valid_to_ms: now_ms,
            }],
            ..Default::default()
        });
        let snap = builder.build_snapshot(now_ms, 0, "rev-bg".to_string());
        save_entity_directory_snapshot(&dir, &snap).unwrap();

        let seg_path = dir.join("ev.seg");
        let fw_id = deterministic_source_type_id("firewall");
        let payload = serde_json::json!({
            "class_uid": 4001,
            "src_endpoint": { "ip": "10.88.0.15" }
        });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &seg_path,
            vec![OcsfRecord {
                id: mint_uuidv8(now_ms - 10_000, 4001, 1, 1),
                event_time_ms: now_ms - 10_000,
                ingest_time_ms: now_ms,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: fw_id,
                source_type: "firewall".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "ev".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        ManifestCoordinator::open(&dir)
            .unwrap()
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "ev.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = Arc::new(crate::nano_ocsf::NanoOcsfBackend::open(&dir).unwrap());
        let pool = DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/nanosiem").unwrap();
        let state =
            SearchState::new_standalone(pool, crate::AuthState::disabled(), Arc::clone(&backend))
                .await;
        (dir, state, backend, now_ms)
    }

    async fn wait_job_complete(
        backend: &crate::nano_ocsf::NanoOcsfBackend,
        id: uuid::Uuid,
    ) -> DurableSearchJob {
        for _ in 0..200 {
            if let Some(job) = backend.background_jobs().get(id) {
                if job.state == SearchJobStatus::Completed {
                    return job;
                }
                assert_ne!(
                    job.state,
                    SearchJobStatus::Failed,
                    "job failed unexpectedly: {:?}",
                    job.error_message
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("background job {id} did not finish in time");
    }

    #[tokio::test]
    async fn r2_2_background_job_propagates_identity_enrichment_and_blocks_cross_priv_reuse() {
        let (dir, state, backend, now_ms) = setup_fixture().await;
        let tr = TimeRangeInput::new(
            DateTime::<Utc>::from_timestamp_millis(now_ms - 3_600_000).unwrap(),
            DateTime::<Utc>::from_timestamp_millis(now_ms + 60_000).unwrap(),
        );
        let req = SearchRequest {
            query: "class_uid=4001 | resolve_identity src_endpoint.ip".to_string(),
            time_range: tr,
            limit: Some(10),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: true,
            priority: None,
            dataset: None,
            deep_scan: None,
        };

        let priv_user = uuid::Uuid::now_v7();
        let unpriv_user = uuid::Uuid::now_v7();
        let auth_priv = mk_auth(priv_user, true, false);
        let auth_unpriv = mk_auth(unpriv_user, false, false);
        let auth_priv_revoked = mk_auth(priv_user, false, false);
        let scope = super::super::search::effective_scope(&auth_priv);

        // 1. Authorized background job (`enrichments:view`) MUST enrich identity fields.
        let priv_outcome = submit_job(&state, &auth_priv, &req, &scope, JobOrigin::Submitted)
            .await
            .unwrap();
        let priv_done = wait_job_complete(&backend, priv_outcome.job.id).await;
        let priv_page = backend
            .background_jobs()
            .results_page(&priv_done, 0, 10)
            .unwrap();
        assert!(
            !priv_page.rows.is_empty(),
            "expected >=1 row in priv_page, got {:?}",
            priv_page.rows
        );
        for row in &priv_page.rows {
            assert_eq!(
                row.get("src_host").and_then(|v| v.as_str()),
                Some("bg-exec-laptop"),
                "authorized background job must populate resolved src_host: {row:?}"
            );
            assert_eq!(
                row.get("user").and_then(|v| v.as_str()),
                Some("bg.alice"),
                "authorized background job must populate resolved user: {row:?}"
            );
        }

        // 2. Unauthorized background job (no `enrichments:view`) MUST fail closed.
        let unpriv_outcome = submit_job(&state, &auth_unpriv, &req, &scope, JobOrigin::Submitted)
            .await
            .unwrap();
        assert_ne!(unpriv_outcome.job.id, priv_outcome.job.id);
        let unpriv_done = wait_job_complete(&backend, unpriv_outcome.job.id).await;
        let unpriv_page = backend
            .background_jobs()
            .results_page(&unpriv_done, 0, 10)
            .unwrap();
        assert!(
            !unpriv_page.rows.is_empty(),
            "expected >=1 row in unpriv_page, got {:?}",
            unpriv_page.rows
        );
        for row in &unpriv_page.rows {
            assert!(
                row.get("src_host").is_none(),
                "unauthorized background job must NOT populate resolved src_host: {row:?}"
            );
            assert!(
                row.get("user").is_none(),
                "unauthorized background job must NOT populate resolved user: {row:?}"
            );
        }

        // 3. Owner whose `enrichments:view` was revoked cannot read their prior enriched job.
        let revoked_read = load_readable_job(&state, &auth_priv_revoked, &priv_done.public_id()).await;
        assert!(
            revoked_read.is_err(),
            "caller without enrichments:view must not read an identity-enriched job"
        );
        let priv_read = load_readable_job(&state, &auth_priv, &priv_done.public_id()).await;
        assert!(priv_read.is_ok());

        // 4. Settled reuse: identity-pipe queries AND mismatched `allow_identity_enrichment`
        //    bits MUST NEVER reuse across callers!
        let settled_now = Utc::now();
        let settled_start = settled_now - Duration::hours(2);
        let settled_end = settled_now - Duration::minutes(30);
        let mk_settled_req = |query: &str| SearchRequest {
            query: query.to_string(),
            time_range: TimeRangeInput::new(settled_start, settled_end),
            limit: Some(10),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: true,
            table_view: false,
            request_id: None,
            async_mode: true,
            priority: None,
            dataset: None,
            deep_scan: None,
        };

        // Plain settled job submitted with `allow_identity_enrichment = true` must NOT be reused
        // by a caller with `allow_identity_enrichment = false` (keyed by bit!).
        let plain_req = mk_settled_req("class_uid=4001 | stats count");
        let plain_outcome = submit_job(&state, &auth_priv, &plain_req, &scope, JobOrigin::Submitted)
            .await
            .unwrap();
        let plain_done = wait_job_complete(&backend, plain_outcome.job.id).await;
        let _ = plain_done;
        // Manually check settled_reuse_with_enrichment across both bits:
        assert!(
            backend
                .background_jobs()
                .settled_reuse_with_enrichment(
                    &plain_req,
                    unpriv_user,
                    None,
                    &scope,
                    false,
                    settled_now,
                )
                .is_none(),
            "caller with allow_identity_enrichment=false must not reuse a job run with true"
        );

        // Identity-enriched queries (`| resolve_identity`, `| asset`, nested subsearch) are
        // ALWAYS excluded from settled_reuse even when both callers have `enrichments:view`.
        for identity_q in [
            "class_uid=4001 | resolve_identity src_endpoint.ip",
            "class_uid=4001 | asset src_endpoint.ip",
            "class_uid=4001 | where src_endpoint.ip IN [search class_uid=4001 | resolve_identity src_endpoint.ip | fields src_endpoint.ip]",
        ] {
            let id_req = mk_settled_req(identity_q);
            assert!(
                crate::nano_ocsf::backend::query_uses_identity_enrichment(identity_q),
                "walker must detect identity enrichment in: {identity_q}"
            );
            assert!(
                backend
                    .background_jobs()
                    .settled_reuse_with_enrichment(
                        &id_req,
                        priv_user,
                        None,
                        &scope,
                        true,
                        settled_now,
                    )
                    .is_none(),
                "identity-enriched query must never hit settled_reuse: {identity_q}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r3_13_gdpr_erasure_drops_matching_identity_job_rows_instead_of_field_redaction() {
        use axum::extract::{Extension, Path, Query, State};
        use nanosiem_core::search::external_executor::{
            record_active_gdpr_tombstone, GdprTombstone, GDPR_REDACTED_PLACEHOLDER,
        };

        let tenant = format!("r313_tenant_{}", uuid::Uuid::now_v7().simple());
        let dir = std::env::temp_dir().join(format!("fable_r3_13_bg_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let dhcp_id = deterministic_source_type_id("dhcp");
        let mut builder = EntityDirectoryBuilder::new(90);
        builder.fold_sidecar(&SegmentIdentitySidecar {
            tenant_id: tenant.clone(),
            source_type_names: BTreeMap::from([(dhcp_id, "dhcp".to_string())]),
            ip_intervals: vec![
                IdentityIpIntervalObservation {
                    ip: "10.88.1.15".parse().unwrap(),
                    hostname: Some("r313-erased-laptop".to_string()),
                    user: Some("r313.alice".to_string()),
                    source_type_id: dhcp_id,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    valid_from_ms: now_ms - 60_000,
                    valid_to_ms: now_ms,
                },
                IdentityIpIntervalObservation {
                    ip: "10.88.1.25".parse().unwrap(),
                    hostname: Some("r313-kept-laptop".to_string()),
                    user: Some("r313.bob".to_string()),
                    source_type_id: dhcp_id,
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    valid_from_ms: now_ms - 60_000,
                    valid_to_ms: now_ms,
                },
            ],
            ..Default::default()
        });
        let snap = builder.build_snapshot(now_ms, 0, "rev-r313".to_string());
        save_entity_directory_snapshot(&dir, &snap).unwrap();

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let seg_path = dir.join("ev-r313.seg");
        let fw_id = deterministic_source_type_id("firewall");
        let p_alice = serde_json::json!({
            "class_uid": 4001,
            "src_endpoint": { "ip": "10.88.1.15" },
            "actor": { "user": { "name": "r313.alice" } },
            "metadata": { "tenant_uid": tenant }
        });
        let p_bob = serde_json::json!({
            "class_uid": 4001,
            "src_endpoint": { "ip": "10.88.1.25" },
            "actor": { "user": { "name": "r313.bob" } },
            "metadata": { "tenant_uid": tenant }
        });
        let (meta, _) = write_segment_atomic_with_sidecar(
            &seg_path,
            vec![
                OcsfRecord {
                    id: mint_uuidv8(now_ms - 10_000, 4001, 1, 1),
                    event_time_ms: now_ms - 10_000,
                    ingest_time_ms: now_ms,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_9,
                    source_type_id: fw_id,
                    source_type: "firewall".to_string(),
                    wire_bytes: serde_json::to_vec(&p_alice).unwrap().len(),
                    payload: p_alice,
                    matched_rule_ids: Vec::new(),
                },
                OcsfRecord {
                    id: mint_uuidv8(now_ms - 9_000, 4001, 1, 2),
                    event_time_ms: now_ms - 9_000,
                    ingest_time_ms: now_ms,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_9,
                    source_type_id: fw_id,
                    source_type: "firewall".to_string(),
                    wire_bytes: serde_json::to_vec(&p_bob).unwrap().len(),
                    payload: p_bob,
                    matched_rule_ids: Vec::new(),
                },
            ],
            WriterConfig {
                segment_id: "ev-r313".to_string(),
                tenant_id: tenant.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "ev-r313.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = Arc::new(crate::nano_ocsf::NanoOcsfBackend::open(&dir).unwrap());
        let pool = DualPool::new_lazy_standalone("postgres://unused@127.0.0.1:1/nanosiem").unwrap();
        let state =
            SearchState::new_standalone(pool, crate::AuthState::disabled(), Arc::clone(&backend))
                .await;

        let user_id = uuid::Uuid::now_v7();
        let auth = crate::AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: "nanosiem".to_string(),
            aud: "nanosiem-search".to_string(),
            sub: user_id,
            roles: vec![format!("tenant:{tenant}")],
            permissions: vec![
                permissions::SEARCH_EXECUTE.to_string(),
                permissions::ENRICHMENTS_VIEW.to_string(),
            ],
            exp: i64::MAX,
            iat: 0,
            jti: uuid::Uuid::now_v7(),
            purpose: "access".to_string(),
        });
        let scope = super::super::search::effective_scope(&auth);
        let tr = TimeRangeInput::new(
            DateTime::<Utc>::from_timestamp_millis(now_ms - 3_600_000).unwrap(),
            DateTime::<Utc>::from_timestamp_millis(now_ms + 60_000).unwrap(),
        );

        // 1. Submit & complete:
        //    - an unprojected identity-enrichment job (`| resolve_identity src_endpoint.ip`)
        //    - a projected identity-enrichment job (`| resolve_identity src_endpoint.ip | table src_endpoint.ip, identity_name`)
        //      where `actor.user.name` is projected away completely (Fable P2-3!)
        //    - a plain non-identity job (`class_uid=4001`)
        //    ALL BEFORE erasure!
        let id_req = SearchRequest {
            query: "class_uid=4001 | resolve_identity src_endpoint.ip".to_string(),
            time_range: tr.clone(),
            limit: Some(10),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: false,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: true,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let projected_id_req = SearchRequest {
            query: "class_uid=4001 | resolve_identity src_endpoint.ip | table src_endpoint.ip, identity_name"
                .to_string(),
            ..id_req.clone()
        };
        let plain_req = SearchRequest {
            query: "class_uid=4001".to_string(),
            ..id_req.clone()
        };

        let id_outcome = submit_job(&state, &auth, &id_req, &scope, JobOrigin::Submitted)
            .await
            .unwrap();
        let id_done = wait_job_complete(&backend, id_outcome.job.id).await;
        let proj_outcome =
            submit_job(&state, &auth, &projected_id_req, &scope, JobOrigin::Submitted)
                .await
                .unwrap();
        let proj_done = wait_job_complete(&backend, proj_outcome.job.id).await;
        let plain_outcome = submit_job(&state, &auth, &plain_req, &scope, JobOrigin::Submitted)
            .await
            .unwrap();
        let plain_done = wait_job_complete(&backend, plain_outcome.job.id).await;

        // Sanity: before erasure, both subjects appear in BOTH stored identity jobs.
        let Json(page_before) = get_search_job_results(
            State(state.clone()),
            Extension(auth.clone()),
            Path(id_done.public_id()),
            Query(JobResultsQuery {
                offset: Some(0),
                limit: Some(10),
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            page_before.rows.len(),
            2,
            "unexpected pre-erasure rows: {:?}",
            page_before.rows
        );
        let Json(proj_before) = get_search_job_results(
            State(state.clone()),
            Extension(auth.clone()),
            Path(proj_done.public_id()),
            Query(JobResultsQuery {
                offset: Some(0),
                limit: Some(10),
            }),
        )
        .await
        .unwrap();
        assert_eq!(proj_before.rows.len(), 2);
        let proj_before_json = serde_json::to_string(&proj_before).unwrap();
        assert!(
            proj_before_json.contains("10.88.1.15")
                && proj_before_json.contains("r313-erased-laptop")
                && !proj_before_json.contains("r313.alice"),
            "projected job should retain IP<->hostname binding while projecting out actor.user.name: {proj_before_json}"
        );

        // 2. Activate GDPR Art. 17 tombstone for `r313.alice` ONLY (username, NOT IP or hostname!).
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        record_active_gdpr_tombstone(GdprTombstone {
            tenant_id: tenant.clone(),
            subject_identifier: "r313.alice".to_string(),
            subject_hash: None,
            subject_type: "username".to_string(),
            request_id: uuid::Uuid::now_v7(),
        });

        // 3. Fable P2-3: BOTH pre-erasure identity jobs — INCLUDING the projected job where
        //    `actor.user.name` was projected away — MUST be refused with `410 Gone` on BOTH
        //    `GET /api/search/jobs/{id}/results` AND `GET /api/search/jobs/{id}`!
        for (label, stale_job) in [("unprojected", &id_done), ("projected", &proj_done)] {
            let res_err = get_search_job_results(
                State(state.clone()),
                Extension(auth.clone()),
                Path(stale_job.public_id()),
                Query(JobResultsQuery {
                    offset: Some(0),
                    limit: Some(10),
                }),
            )
            .await
            .expect_err(&format!(
                "P2-3: pre-erasure {label} identity job /results must fail with 410 Gone"
            ));
            assert_eq!(
                res_err.status_code(),
                axum::http::StatusCode::GONE,
                "{label} /results expected 410 Gone, got: {res_err:?}"
            );
            assert!(
                res_err.to_string().to_ascii_lowercase().contains("re-run"),
                "{label} /results 410 message should direct caller to re-run: {res_err}"
            );

            let status_err = super::super::search_jobs::get_search_job(
                State(state.clone()),
                Extension(auth.clone()),
                Path(stale_job.public_id()),
                Query(super::super::search_jobs::JobStatusQuery { limit: Some(10) }),
            )
            .await
            .expect_err(&format!(
                "P2-3: pre-erasure {label} identity job GET /jobs/{{id}} must fail with 410 Gone"
            ));
            assert_eq!(
                status_err.status_code(),
                axum::http::StatusCode::GONE,
                "{label} GET /jobs/{{id}} expected 410 Gone, got: {status_err:?}"
            );
        }

        // 4. Post-erasure identity job (re-run strictly AFTER the GDPR erasure) MUST succeed with
        //    200 OK; `scrub_resolved_identity_for_gdpr` drops the erased user's IP-to-hostname
        //    binding at execution time while keeping both network events (`r313.alice` redacted,
        //    `r313-erased-laptop` NEVER attached, `r313.bob` + `r313-kept-laptop` intact!).
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let post_id_outcome = submit_job(&state, &auth, &id_req, &scope, JobOrigin::Submitted)
            .await
            .unwrap();
        let post_id_done = wait_job_complete(&backend, post_id_outcome.job.id).await;

        let Json(page_after) = get_search_job_results(
            State(state.clone()),
            Extension(auth.clone()),
            Path(post_id_done.public_id()),
            Query(JobResultsQuery {
                offset: Some(0),
                limit: Some(10),
            }),
        )
        .await
        .unwrap();
        assert_eq!(page_after.rows.len(), 2);
        let page_after_json = serde_json::to_string(&page_after).unwrap();
        assert!(
            !page_after_json.contains("r313.alice")
                && !page_after_json.contains("r313-erased-laptop"),
            "post-erasure re-run must NEVER leak erased username or its IP-to-host binding: {page_after_json}"
        );
        assert!(page_after_json.contains("r313-kept-laptop"));
        assert!(page_after_json.contains("r313.bob"));

        let Json(status_after) = super::super::search_jobs::get_search_job(
            State(state.clone()),
            Extension(auth.clone()),
            Path(post_id_done.public_id()),
            Query(super::super::search_jobs::JobStatusQuery { limit: Some(10) }),
        )
        .await
        .unwrap();
        let inline = status_after.result.expect("inline result must be present");
        assert_eq!(inline.results.len(), 2);
        let inline_json = serde_json::to_string(&inline).unwrap();
        assert!(
            !inline_json.contains("r313.alice") && !inline_json.contains("r313-erased-laptop"),
            "post-erasure inline job response must NEVER leak erased username or hostname: {inline_json}"
        );
        assert!(inline_json.contains("r313-kept-laptop"));

        // 4b. Verify defense-in-depth `drop_gdpr_matching_rows_for_tenant` still drops any raw row
        //     carrying an active tombstone leaf completely (zero IP-to-hostname residue).
        let mut synthetic_rows = vec![
            serde_json::json!({
                "src_endpoint.ip": "10.88.1.15",
                "identity_name": "r313-erased-laptop",
                "actor.user.name": "r313.alice"
            }),
            serde_json::json!({
                "src_endpoint.ip": "10.88.1.25",
                "identity_name": "r313-kept-laptop",
                "actor.user.name": "r313.bob"
            }),
        ];
        let dropped =
            crate::drop_gdpr_matching_rows_for_tenant(&mut synthetic_rows, Some(&tenant)).await;
        assert_eq!(dropped, 1);
        assert_eq!(synthetic_rows.len(), 1);
        assert!(!serde_json::to_string(&synthetic_rows)
            .unwrap()
            .contains("r313-erased-laptop"));

        // 5. Fail-closed checks: missing job timestamp when active erasure exists -> 410 Gone.
        let missing_ts_err = crate::check_identity_job_gdpr_invalidation(
            &state,
            Some(&tenant),
            None,
            Some(Utc::now()),
        )
        .await
        .expect_err("missing job started_at with active erasure must fail closed with 410 Gone");
        assert_eq!(missing_ts_err.status_code(), axum::http::StatusCode::GONE);

        // 6. Ordinary non-identity pre-erasure job MUST preserve field-by-field redaction behavior
        //    (2 rows kept, `r313.alice` redacted to `[REDACTED:GDPR]`).
        let Json(plain_page) = get_search_job_results(
            State(state.clone()),
            Extension(auth.clone()),
            Path(plain_done.public_id()),
            Query(JobResultsQuery {
                offset: Some(0),
                limit: Some(10),
            }),
        )
        .await
        .unwrap();
        assert_eq!(plain_page.rows.len(), 2);
        let plain_json = serde_json::to_string(&plain_page).unwrap();
        assert!(!plain_json.contains("r313.alice"));
        assert!(plain_json.contains(GDPR_REDACTED_PLACEHOLDER));

        // 7. Non-UUIDv7 tombstone (missing extractable timestamp) MUST fail closed even for the
        //    post-erasure job!
        record_active_gdpr_tombstone(GdprTombstone {
            tenant_id: tenant.clone(),
            subject_identifier: "r313.legacy".to_string(),
            subject_hash: None,
            subject_type: "username".to_string(),
            request_id: uuid::Uuid::new_v4(),
        });
        let legacy_err = get_search_job_results(
            State(state.clone()),
            Extension(auth.clone()),
            Path(post_id_done.public_id()),
            Query(JobResultsQuery {
                offset: Some(0),
                limit: Some(10),
            }),
        )
        .await
        .expect_err("non-v7 tombstone without verifiable timestamp must fail closed with 410 Gone");
        assert_eq!(legacy_err.status_code(), axum::http::StatusCode::GONE);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
