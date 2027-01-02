// SPDX-License-Identifier: AGPL-3.0-or-later

//! SSE streaming search endpoint.

use axum::{
    extract::{Extension, State},
    response::sse::{Event, Sse},
};
use futures::stream::Stream;
use nanosiem_core::{
    SearchRequest, SearchResponse,
    search::{QueryPriority, SearchStreamEvent},
};
use std::{convert::Infallible, time::Instant};

use crate::error::ErrorResponse;
use crate::{SearchState, error::SearchError, metrics::record_search_query};

/// Execute a streaming search via Server-Sent Events
///
/// POST /api/search/stream
///
/// Streams search results incrementally as ClickHouse returns them.
/// For non-aggregate queries, rows are sent in batches as they arrive.
/// For aggregate queries, progress is streamed and results are delivered atomically when done.
///
/// SSE event types:
/// - `started`: Search execution started (includes job_id, query_id, is_streaming flag)
/// - `progress`: Rows scanned progress update
/// - `rows`: A batch of result rows
/// - `metadata`: Query metadata (total_count, execution_time, fields, histogram, etc.)
/// - `completed`: Search finished successfully
/// - `error`: Search failed
/// - `job` (NAN-4915, only with `x-nano-accept-async: 1`): the search outran
///   the interactive budget and was handed off to a durable background job.
///   Data is the job answer (`job_id`, `status`, `attached`, `origin`). It is
///   terminal: any rows streamed before it are superseded — attach to the job
///   and page its results instead.
#[utoipa::path(
    post,
    path = "/api/search/stream",
    tag = "search",
    request_body = SearchRequest,
    params(
        ("x-nano-accept-async" = Option<String>, Header, description = "Set to 1 to accept a `job` event when the search outruns the interactive budget"),
        ("x-nano-progressive-views" = Option<String>, Header, description = "1: a terminal `| tree` / `| lateral` streams only its pending dispatcher row (see POST /api/search); the view pages /api/search/tree-page or streams its hops (view_update events) from a plain stream"), // NAN-3077
    ),
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "SSE stream of search results"),
        (status = 400, description = "Invalid query", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Missing search:execute permission", body = ErrorResponse),
    )
)]
pub async fn search_stream(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
    crate::cache::CacheBypass(bypass): crate::cache::CacheBypass,
    super::background_jobs::AcceptAsync(accept_async): super::background_jobs::AcceptAsync,
    request_headers: axum::http::HeaderMap,
    super::search::SearchBody { mut request, explicit_use_cache }: super::search::SearchBody,
) -> Result<(axum::http::HeaderMap, Sse<impl Stream<Item = Result<Event, Infallible>>>), SearchError>
{
    let handler_started = Instant::now();
    // CP-12: parse the nPL query ONCE for this stream request (re-parsing only if
    // `freeze_time_window` rewrites outer time modifiers).
    let mut parsed_query = super::search::ParsedSearchQuery::parse(&request.query);
    // NAN-5277: a `| ai` search is never handed off (see `handoff_eligible`).
    let accept_async = accept_async && parsed_query.handoff_eligible();
    // NAN-3077: a progressive terminal `| tree` / `| lateral` streams only its
    // pending dispatcher; the view then pages (tree) or streams its hops
    // (lateral) itself. Never read from or written to the result cache.
    let progressive = parsed_query.wants_progressive_view(&request_headers);
    let bypass = bypass || progressive;
    // NAN-2030: authN (a valid token) is not authZ — gate the SSE search path on
    // search:execute before any work, exactly like POST /api/search. This path
    // was authenticated but UNAUTHORIZED (a parity gap vs. the batch `search`).
    super::require_search_execute(&auth)?;
    if auth.agent_credential {
        return Err(SearchError::agent_endpoint_restricted(
            "Agent API keys cannot use POST /api/search/stream because SSE streaming bypasses Agent Lane QPM, concurrency, and row caps. Use POST /api/search, POST /api/search/sql, or /api/agentlane/{npl,sql,schema} instead.",
        ));
    }
    // NAN-6510: deep_scan is strictly restricted to durable async background search jobs.
    if request.deep_scan == Some(true) {
        return Err(SearchError::BadRequest(
            "deep_scan is only supported for async background search jobs (POST /api/search with async_mode=true or POST /api/search/jobs)".to_string(),
        ));
    }
    request.deep_scan = None;
    // NAN-5612: dataset=signals also needs detections:view.
    super::require_dataset_access_parsed(
        &auth,
        request.dataset.as_deref(),
        &request.query,
        parsed_query.as_ast(),
    )?;

    // NAN-1799: compose the effective deny-set (per-user source scope ∪ audit
    // gate) ONCE, before the cache lookup below — the scope is folded into
    // the cache key, and the service injects the exclusion into the executed
    // SQL. This replaces the old `enforce_non_audit_query` rewrite of
    // request.query.
    let scope = super::search::effective_scope(&auth);

    // Priority 0 auth boundary: only constant-time authenticated internal/service
    // callers may enter Priority 0; untrusted callers are silently clamped to Interactive.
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
            "Clamped untrusted Priority 0 streaming search request to interactive lane"
        );
    }
    let is_priority0 = resolved_lanes.query_lane == crate::nano_ocsf::QueryLane::Priority0;
    let accept_async = accept_async && !is_priority0;

    // Create event channel
    let (event_tx, mut event_rx) = tokio::sync::mpsc::channel::<SearchStreamEvent>(64);

    let mut cache_age: Option<u64> = None;
    let mut search_task: Option<StreamSearchTask> = None;
    let mut reused_job: Option<nanosiem_core::search::AsyncSearchResponse> = None;
    let mut stream_progress_tracker: Option<
        std::sync::Arc<std::sync::Mutex<std::sync::Arc<crate::nano_ocsf::SearchProgressTracker>>>,
    > = None;
    let stream_was_follower = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut oom_escalated_rx: Option<
        tokio::sync::oneshot::Receiver<Result<nanosiem_core::search::AsyncSearchResponse, String>>,
    > = None;
    let cache_hit: bool;
    let cache_for_task: Option<crate::cache::SearchResultCache>;
    let mut nano_cache_key_for_task: Option<String> = None;
    let mut nano_cache_ttl_for_task: u64 = 300;
    let request_for_cache: SearchRequest;
    let scope_for_cache = scope.clone();
    let handoff_armed_initially: bool;
    let handoff_after = state
        .nano_ocsf
        .as_ref()
        .map(|n| n.background_jobs().interactive_handoff())
        .unwrap_or_else(|| state.background_jobs.config().interactive_handoff);
    let allow_identity_enrichment = auth
        .claims
        .has_permission(nanosiem_core::auth::permissions::ENRICHMENTS_VIEW);
    let handoff_jobs = state.background_jobs.clone();
    let handoff_nano = state
        .nano_ocsf
        .as_ref()
        .map(|n| n.with_identity_enrichment(allow_identity_enrichment));
    let handoff_tenant = auth.explicit_tenant_id();
    let handoff_search = state.search.clone();
    let handoff_request: SearchRequest;
    let handoff_scope = scope.clone();
    let user_id = auth.claims.sub;

    if let Some(nano) = state
        .nano_ocsf
        .as_ref()
        .map(|n| n.with_identity_enrichment(allow_identity_enrichment))
    {
        if resolved_lanes.downgraded_from_priority0 {
            nano.lane_controller().record_elevation_denied();
        }
        // NAN-5437: refuse an AI search's restricted command before any fast path.
        {
            let limits = state.search.query_limits();
            let allowed = limits.read().await.ai_allowed_commands().to_vec();
            parsed_query.enforce_ai_command_policy(&allowed, "search_stream")?;
        }

        if accept_async && request.request_id.is_none() {
            request.request_id = Some(uuid::Uuid::now_v7().to_string());
        }
        if accept_async {
            request = nanosiem_core::search::background::freeze_time_window(
                &request,
                chrono::Utc::now(),
            )
            .map_err(SearchError::from)?;
            parsed_query.refresh_if_changed(&request.query);
        }
        let mut reserved_owner_guard = if let Some(request_id) = request.request_id.clone() {
            super::search::reserve_query_owner(
                &state,
                request_id.clone(),
                auth.credential_principal_id(),
            )
            .await?;
            Some(super::search::NanoInflightCancelGuard {
                nano: std::sync::Arc::clone(&nano),
                search: std::sync::Arc::clone(&state.search),
                request_id,
            })
        } else {
            None
        };
        if request.request_id.is_none() {
            request.request_id = Some(uuid::Uuid::now_v7().to_string());
        }
        let req_id = request.request_id.clone().unwrap_or_default();
        let admission_user = super::admission_user(&auth)?;
        let caller_tenant = auth.explicit_tenant_id();
        let probes_hidden_source = parsed_query.names_denied_source(scope.deny_set());

        let uses_identity_enrichment =
            crate::nano_ocsf::backend::query_uses_identity_enrichment(&request.query);

        if accept_async
            && !progressive
            && !probes_hidden_source
            && !uses_identity_enrichment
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
                record_search_query("nano_ocsf_stream_settled_reuse", 0.0, true);
                cache_age = job
                    .finished_at
                    .map(|finished| (now - finished).num_seconds().max(0) as u64);
                let outcome = nanosiem_core::search::background::SubmitOutcome {
                    job,
                    attached: true,
                };
                reused_job = Some(super::background_jobs::async_response(&outcome));
            }
        }

        // Priority 0 detection/scorer queries always execute fresh and never read/write
        // the analyst Valkey result cache (avoiding stale detections & lane-limit drift).
        let cacheable = !is_priority0
            && !progressive
            && !probes_hidden_source
            && !uses_identity_enrichment
            && parsed_query.nano_query_cacheable();
        let nano_key = super::search::nano_search_cache_key(
            &request,
            &scope,
            caller_tenant.as_deref(),
        );
        let nano_ttl_secs =
            super::search::nano_search_cache_ttl_secs(request.time_range.end, chrono::Utc::now());
        nano_cache_ttl_for_task = nano_ttl_secs;
        cache_hit = reused_job.is_some()
            || if cacheable && crate::cache::reads_result_cache(bypass, explicit_use_cache) {
                if let Some(ref cache) = state.result_cache {
                    if let Some(mut cached) = cache.get_cached::<SearchResponse>(&nano_key).await {
                        // Carbon-14 P0-3: enforce active GDPR redaction tombstones on SSE Valkey HITs.
                        nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                            &mut cached,
                            caller_tenant.as_deref(),
                        )
                        .await;
                        record_search_query("nano_ocsf_stream_cached", 0.0, true);
                        cache_age = cache.age_secs_for_ttl(&nano_key, nano_ttl_secs).await;
                        let tx = event_tx.clone();
                        let total_row_count = cached.results.len() as u64;
                        tokio::spawn(async move {
                            const REPLAY_BATCH_SIZE: usize = 1000;
                            let mut cumulative: u64 = 0;
                            // Carbon #480 #6: drain cached rows zero-clone so memory frees
                            // progressively during slow SSE replay.
                            let mut results_queue =
                                std::collections::VecDeque::from(cached.results);
                            let mut batch_index: u32 = 0;
                            while !results_queue.is_empty() {
                                let take = results_queue.len().min(REPLAY_BATCH_SIZE);
                                let rows: Vec<_> = results_queue.drain(..take).collect();
                                cumulative += rows.len() as u64;
                                if tx
                                    .send(SearchStreamEvent::Rows {
                                        rows,
                                        batch_index,
                                        cumulative_count: cumulative,
                                    })
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                batch_index = batch_index.saturating_add(1);
                                if results_queue.capacity() > REPLAY_BATCH_SIZE * 4
                                    && results_queue.len().saturating_mul(2)
                                        <= results_queue.capacity()
                                {
                                    results_queue.shrink_to_fit();
                                }
                            }
                            let _ = tx
                                .send(SearchStreamEvent::Metadata {
                                    total_count: cached.total_count,
                                    execution_time_ms: cached.execution_time_ms,
                                    server_wall_ms: None,
                                    queue_wait_ms: Some(0),
                                    fields: cached.fields,
                                    histogram: cached.histogram,
                                    warnings: cached.warnings,
                                    cost_score: cached.cost_score,
                                    display_type: cached.display_type,
                                    column_order: cached.column_order,
                                    generated_sql: cached.generated_sql,
                                })
                                .await;
                            let _ = tx
                                .send(SearchStreamEvent::Completed {
                                    total_rows_delivered: total_row_count,
                                })
                                .await;
                        });
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };

        // NAN-6092: `<100 us` Pre-Flight Cost Gate for SSE stream (strictly opt-in via
        // `x-nano-accept-async: 1`, preserving invariant S5!). Immediately yields SSE `event: job`
        // on the Heavy Long-Haul Lane without consuming interactive admission or DuckDB permits!
        let mut preflight_escalated = false;
        if !cache_hit && accept_async && !progressive && !probes_hidden_source {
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
                        "Pre-flight cost gate escalated nano_ocsf stream to Heavy Long-Haul job"
                    );
                    let outcome = nano
                        .background_jobs()
                        .submit(
                            std::sync::Arc::clone(&nano),
                            &request,
                            user_id,
                            caller_tenant.clone(),
                            &scope,
                            nanosiem_core::search::background::JobOrigin::Escalated,
                        )
                        .await?;
                    record_search_query("nano_ocsf_stream_preflight_escalated", 0.0, true);
                    reused_job = Some(super::background_jobs::async_response(&outcome));
                    preflight_escalated = true;
                }
            }
        }

        request_for_cache = request.clone();
        handoff_request = request.clone();
        cache_for_task = if cache_hit || preflight_escalated || !cacheable {
            None
        } else {
            nano_cache_key_for_task = Some(nano_key);
            state.result_cache.clone()
        };
        handoff_armed_initially = accept_async && !cache_hit && !preflight_escalated;

        if !cache_hit && !preflight_escalated {
            let tree_marker =
                if progressive && request.dataset.as_deref().unwrap_or("logs") == "logs" {
                    parsed_query.deferred_tree_marker(&request)?
                } else {
                    None
                };
            let tx = event_tx.clone();
            let req = request.clone();
            let scope_for_stream = scope.clone();
            let search_svc = state.search.clone();
            let priority = resolved_lanes.admission_priority;
            let (admission_lane, effective_query_lane) = nano
                .resolve_interactive_admission_and_query_lane(
                    &request,
                    parsed_query.as_ast(),
                    &scope,
                    caller_tenant.as_deref(),
                    resolved_lanes.query_lane,
                    priority,
                );
            // CP-11: Coalesce concurrent identical `/api/search/stream` requests through the
            // shared `nano_inflight_searches()` singleflight registry (strictly respecting
            // tenant, full RBAC ScopeSet, normalized query, exact time_range, priority,
            // cache bypass, and progressive views!).
            let share_key = nano_stream_inflight_key(
                &request,
                &parsed_query,
                &scope,
                caller_tenant.as_deref(),
                priority,
                progressive,
                bypass,
                explicit_use_cache,
                probes_hidden_source,
                cacheable,
            );
            let kill_on_drop = Some((state.search.clone(), req_id.clone()));
            let nano_kill_on_drop = Some((std::sync::Arc::clone(&nano), req_id.clone()));
            let task_owner_guard = reserved_owner_guard.take();
            let progress_tracker =
                std::sync::Arc::new(crate::nano_ocsf::SearchProgressTracker::start_now());
            let progress_slot = std::sync::Arc::new(std::sync::Mutex::new(std::sync::Arc::clone(
                &progress_tracker,
            )));
            stream_progress_tracker = Some(std::sync::Arc::clone(&progress_slot));
            let was_follower_flag = std::sync::Arc::clone(&stream_was_follower);
            let (oom_tx, oom_rx) = tokio::sync::oneshot::channel();
            if accept_async {
                oom_escalated_rx = Some(oom_rx);
            }
            search_task = Some(StreamSearchTask(
                kill_on_drop,
                nano_kill_on_drop,
                tokio::spawn(nanosiem_core::search::request_actor::with_request_actor(
                    admission_user,
                    async move {
                        let _owner_guard = task_owner_guard;
                        if let Some(marker) = tree_marker {
                            let rows = marker.results;
                            let count = rows.len() as u64;
                            let _ = tx
                                .send(SearchStreamEvent::Rows {
                                    rows,
                                    batch_index: 0,
                                    cumulative_count: count,
                                })
                                .await;
                            let _ = tx
                                .send(SearchStreamEvent::Metadata {
                                    total_count: count,
                                    execution_time_ms: 0,
                                    server_wall_ms: None,
                                    queue_wait_ms: Some(0),
                                    fields: Vec::new(),
                                    histogram: None,
                                    warnings: None,
                                    cost_score: None,
                                    display_type: marker.display_type,
                                    column_order: None,
                                    generated_sql: None,
                                })
                                .await;
                            let _ = tx
                                .send(SearchStreamEvent::Completed {
                                    total_rows_delivered: count,
                                })
                                .await;
                            return;
                        }

                        // Opus M4: Register cancel + progress hooks for EVERY stream (both leader
                        // and follower) BEFORE `InFlight::run_with_meta` so:
                        // - `DELETE /api/search/{follower_id}` cancels ONLY that follower without
                        //   affecting the leader;
                        // - `GET /api/search/{follower_id}/progress` and velocity ETA monitoring
                        //   mirror the leader's live `SearchProgressTracker` via `on_follow`;
                        // - `Started` is emitted immediately before awaiting the shared run.
                        let request_cancel = std::sync::Arc::new(
                            crate::nano_ocsf::agentlane::AgentLaneCancelToken::new(),
                        );
                        let cancel_notify = std::sync::Arc::new(tokio::sync::Notify::new());
                        {
                            let notify_cb = std::sync::Arc::clone(&cancel_notify);
                            request_cancel.register_interrupt(move || notify_cb.notify_one());
                        }
                        nano.register_inflight_cancel(
                            req_id.clone(),
                            std::sync::Arc::clone(&request_cancel),
                        );
                        nano.register_inflight_progress(
                            req_id.clone(),
                            std::sync::Arc::clone(&progress_tracker),
                        );
                        let _request_reg_guard = StreamLeaderCancelGuard {
                            nano: std::sync::Arc::clone(&nano),
                            request_id: req_id.clone(),
                        };

                        let _ = tx
                            .send(SearchStreamEvent::Started {
                                job_id: req_id.clone(),
                                query_id: req_id.clone(),
                                is_streaming: true,
                            })
                            .await;

                        let leader_queue_wait_ms =
                            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                        let start = Instant::now();

                        let run_leader = |meta: super::search::NanoInflightMeta| {
                            let nano = std::sync::Arc::clone(&nano);
                            let search_svc = std::sync::Arc::clone(&search_svc);
                            let req = req.clone();
                            let req_id = req_id.clone();
                            let scope_for_stream = scope_for_stream.clone();
                            let caller_tenant = caller_tenant.clone();
                            let request_cancel = std::sync::Arc::clone(&request_cancel);
                            let progress_slot = std::sync::Arc::clone(&progress_slot);
                            let leader_queue_wait_ms = std::sync::Arc::clone(&leader_queue_wait_ms);
                            async move {
                                // Ensure progress mirrors this leader's tracker (including after
                                // a follower takes over as leader).
                                {
                                    let mut guard = progress_slot
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    *guard = std::sync::Arc::clone(&meta.progress);
                                }
                                nano.register_inflight_progress(
                                    req_id.clone(),
                                    std::sync::Arc::clone(&meta.progress),
                                );

                                // Dropping a leader (client disconnect / escalation) cancels the
                                // underlying scan and hands off via `InFlight`; dropping a follower
                                // never enters `run_leader`, so it never cancels the leader.
                                let mut drop_cancel = crate::nano_ocsf::CancelTokenDropGuard::new(
                                    Some(std::sync::Arc::clone(&request_cancel)),
                                );

                                let adm_started = Instant::now();
                                let _permit = if let Some(controller) =
                                    search_svc.admission_controller()
                                {
                                    Some(
                                        controller
                                            .acquire_in_lane(
                                                &req_id,
                                                admission_user,
                                                priority,
                                                admission_lane,
                                            )
                                            .await
                                            .map_err(|err| {
                                                SearchError::AdmissionDenied(err.to_string())
                                            })?,
                                    )
                                } else {
                                    None
                                };
                                leader_queue_wait_ms.store(
                                    adm_started.elapsed().as_millis() as u64,
                                    std::sync::atomic::Ordering::Relaxed,
                                );

                                let exec_res = nano
                                    .execute_search_with_preclassified_lane(
                                        &req,
                                        &scope_for_stream,
                                        Some(request_cancel),
                                        caller_tenant.as_deref(),
                                        effective_query_lane,
                                        resolved_lanes.search_lane,
                                        Some(std::sync::Arc::clone(&meta.progress)),
                                        None,
                                    )
                                    .await;
                                match exec_res {
                                    Ok(mut resp) => {
                                        drop_cancel.disarm();
                                        nanosiem_core::search::external_executor::redact_search_response_for_tenant(
                                            &mut resp,
                                            caller_tenant.as_deref(),
                                        )
                                        .await;
                                        Ok(std::sync::Arc::new(resp))
                                    }
                                    Err(SearchError::ResourceExhausted(reason)) => {
                                        drop_cancel.disarm();
                                        // Opus M4: Leader escalates ONCE before publishing
                                        // `ResourceExhausted`, so same-owner followers attach to
                                        // this exact job without submitting duplicate Heavy jobs!
                                        if accept_async {
                                            if let Ok(outcome) = nano
                                                .background_jobs()
                                                .submit(
                                                    std::sync::Arc::clone(&nano),
                                                    &req,
                                                    user_id,
                                                    caller_tenant.clone(),
                                                    &scope_for_stream,
                                                    nanosiem_core::search::background::JobOrigin::Escalated,
                                                )
                                                .await
                                            {
                                                record_search_query(
                                                    "nano_ocsf_stream_oom_escalated",
                                                    0.0,
                                                    true,
                                                );
                                                let answer =
                                                    super::background_jobs::async_response(&outcome);
                                                let _ = meta.escalated_job.set((user_id, answer));
                                            }
                                        }
                                        Err(SearchError::ResourceExhausted(reason))
                                    }
                                    Err(err) => {
                                        drop_cancel.disarm();
                                        Err(err)
                                    }
                                }
                            }
                        };

                        let cancel_wait = cancel_notify.notified();
                        tokio::pin!(cancel_wait);
                        cancel_wait.as_mut().enable();
                        let (res, is_follower, inflight_meta) = if request_cancel.is_cancelled() {
                            (Err(SearchError::Cancelled), false, None)
                        } else {
                            let run_fut = async {
                                match share_key.as_deref() {
                                    Some(key) => {
                                        let init_tracker = std::sync::Arc::clone(&progress_tracker);
                                        let follow_slot = std::sync::Arc::clone(&progress_slot);
                                        let follow_nano = std::sync::Arc::clone(&nano);
                                        let follow_req_id = req_id.clone();
                                        let (r, role, meta) =
                                            super::search::nano_inflight_searches()
                                                .run_with_meta(
                                                    key,
                                                    move || {
                                                        super::search::NanoInflightMeta::with_progress(
                                                            std::sync::Arc::clone(&init_tracker),
                                                        )
                                                    },
                                                    move |meta| {
                                                        {
                                                            let mut guard = follow_slot
                                                                .lock()
                                                                .unwrap_or_else(|e| e.into_inner());
                                                            *guard = std::sync::Arc::clone(
                                                                &meta.progress,
                                                            );
                                                        }
                                                        follow_nano.register_inflight_progress(
                                                            follow_req_id.clone(),
                                                            std::sync::Arc::clone(&meta.progress),
                                                        );
                                                    },
                                                    run_leader,
                                                    super::search::nano_query_determined_failure,
                                                )
                                                .await;
                                        (r, role == crate::inflight::Role::Follower, Some(meta))
                                    }
                                    None => {
                                        let meta = super::search::NanoInflightMeta::with_progress(
                                            std::sync::Arc::clone(&progress_tracker),
                                        );
                                        let r = run_leader(meta.clone()).await;
                                        (r, false, Some(meta))
                                    }
                                }
                            };
                            tokio::select! {
                                biased;
                                _ = &mut cancel_wait => (Err(SearchError::Cancelled), false, None),
                                out = run_fut => out,
                            }
                        };
                        was_follower_flag.store(is_follower, std::sync::atomic::Ordering::Relaxed);
                        record_search_query(
                            if is_follower {
                                "nano_ocsf_stream_follower"
                            } else {
                                "nano_ocsf_stream"
                            },
                            start.elapsed().as_secs_f64() * 1000.0,
                            res.is_ok(),
                        );
                        match res {
                            Ok(resp_arc) => {
                                let queue_wait_ms = if is_follower {
                                    0
                                } else {
                                    leader_queue_wait_ms.load(std::sync::atomic::Ordering::Relaxed)
                                };
                                const STREAM_BATCH_SIZE: usize = 500;
                                match std::sync::Arc::try_unwrap(resp_arc) {
                                    Ok(resp) => {
                                        let total_delivered = resp.results.len() as u64;
                                        let mut cumulative: u64 = 0;
                                        // Carbon #480 #6: drain rows zero-clone so memory frees progressively
                                        // even for slow SSE clients (no `.chunks().to_vec()` double-hold).
                                        let mut results_queue =
                                            std::collections::VecDeque::from(resp.results);
                                        let mut batch_index: u32 = 0;
                                        while !results_queue.is_empty() {
                                            let take = results_queue.len().min(STREAM_BATCH_SIZE);
                                            let rows: Vec<_> = results_queue.drain(..take).collect();
                                            cumulative += rows.len() as u64;
                                            if tx
                                                .send(SearchStreamEvent::Rows {
                                                    rows,
                                                    batch_index,
                                                    cumulative_count: cumulative,
                                                })
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                            batch_index = batch_index.saturating_add(1);
                                            if results_queue.capacity() > STREAM_BATCH_SIZE * 4
                                                && results_queue.len().saturating_mul(2)
                                                    <= results_queue.capacity()
                                            {
                                                results_queue.shrink_to_fit();
                                            }
                                        }
                                        let _ = tx
                                            .send(SearchStreamEvent::Metadata {
                                                total_count: resp.total_count,
                                                execution_time_ms: resp.execution_time_ms,
                                                server_wall_ms: None,
                                                queue_wait_ms: Some(queue_wait_ms),
                                                fields: resp.fields,
                                                histogram: resp.histogram,
                                                warnings: resp.warnings,
                                                cost_score: resp.cost_score,
                                                display_type: resp.display_type,
                                                column_order: resp.column_order,
                                                generated_sql: resp.generated_sql,
                                            })
                                            .await;
                                        let _ = tx
                                            .send(SearchStreamEvent::Completed {
                                                total_rows_delivered: total_delivered,
                                            })
                                            .await;
                                    }
                                    Err(resp) => {
                                        // Shared with concurrent InFlight followers: stream 500-row
                                        // slices without cloning the entire `SearchResponse` at once.
                                        let total_delivered = resp.results.len() as u64;
                                        let mut cumulative: u64 = 0;
                                        for (idx, chunk) in
                                            resp.results.chunks(STREAM_BATCH_SIZE).enumerate()
                                        {
                                            let rows = chunk.to_vec();
                                            cumulative += rows.len() as u64;
                                            if tx
                                                .send(SearchStreamEvent::Rows {
                                                    rows,
                                                    batch_index: idx as u32,
                                                    cumulative_count: cumulative,
                                                })
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                        let _ = tx
                                            .send(SearchStreamEvent::Metadata {
                                                total_count: resp.total_count,
                                                execution_time_ms: resp.execution_time_ms,
                                                server_wall_ms: None,
                                                queue_wait_ms: Some(queue_wait_ms),
                                                fields: resp.fields.clone(),
                                                histogram: resp.histogram.clone(),
                                                warnings: resp.warnings.clone(),
                                                cost_score: resp.cost_score,
                                                display_type: resp.display_type,
                                                column_order: resp.column_order.clone(),
                                                generated_sql: resp.generated_sql.clone(),
                                            })
                                            .await;
                                        let _ = tx
                                            .send(SearchStreamEvent::Completed {
                                                total_rows_delivered: total_delivered,
                                            })
                                            .await;
                                    }
                                }
                            }
                            Err(SearchError::ResourceExhausted(reason)) if accept_async => {
                                // Reuse the leader's escalated Heavy job directly when owned by
                                // this same user (`Opus M4`); otherwise submit per-owner (preserving
                                // strict per-user job RBAC ownership while still attaching atomically
                                // for multiple followers of that user inside `NanoBackgroundJobs`).
                                let reused_escalated = inflight_meta
                                    .as_ref()
                                    .and_then(|m| m.escalated_job.get())
                                    .filter(|(owner, _)| *owner == user_id)
                                    .map(|(_, answer)| answer.clone());
                                let submitted = if let Some(answer) = reused_escalated {
                                    Ok(answer)
                                } else {
                                    tracing::warn!(
                                        error = %reason,
                                        "Interactive nano_ocsf stream hit resource limit; auto-escalating to Heavy Long-Haul job"
                                    );
                                    nano.background_jobs()
                                        .submit(
                                            std::sync::Arc::clone(&nano),
                                            &req,
                                            user_id,
                                            caller_tenant.clone(),
                                            &scope_for_stream,
                                            nanosiem_core::search::background::JobOrigin::Escalated,
                                        )
                                        .await
                                        .map(|outcome| {
                                            record_search_query(
                                                "nano_ocsf_stream_oom_escalated",
                                                0.0,
                                                true,
                                            );
                                            super::background_jobs::async_response(&outcome)
                                        })
                                        .map_err(|e| e.to_string())
                                };
                                let _ = oom_tx.send(submitted);
                            }
                            Err(SearchError::AdmissionDenied(message)) => {
                                let _ = tx
                                    .send(SearchStreamEvent::Error {
                                        code: "ADMISSION_DENIED".to_string(),
                                        message,
                                    })
                                    .await;
                            }
                            Err(err) => {
                                let _ = tx
                                    .send(SearchStreamEvent::Error {
                                        code: err.code().to_string(),
                                        message: err.to_string(),
                                    })
                                    .await;
                            }
                        }
                    },
                )),
            ));
        }
    } else {
        // ClickHouse guard: `dataset="deviations"` is strictly `nano/spool`-only.
        if crate::nano_ocsf::adapter::is_deviations_dataset_request(
            &request.query,
            request.dataset.as_deref(),
        ) {
            return Err(SearchError::QueryError(
                "dataset=deviations is only supported on nano/spool storage (not ClickHouse)"
                    .to_string(),
            ));
        }
        // NAN-4915: a hand-off KILLs the interactive query by id, so a
        // hand-off-eligible stream always has one.
        if accept_async && request.request_id.is_none() {
            request.request_id = Some(uuid::Uuid::now_v7().to_string());
        }
        // NAN-4915 (Codex P1-2): freeze relative time modifiers once so the
        // interactive stream and a hand-off job scan the identical window.
        if accept_async {
            request = nanosiem_core::search::background::freeze_time_window(
                &request,
                chrono::Utc::now(),
            )
            .map_err(SearchError::from)?;
            parsed_query.refresh_if_changed(&request.query);
        }

        if let Some(request_id) = request.request_id.clone() {
            // NAN-2100: reserve under the CREDENTIAL (api-key id, or user id for
            // an interactive session) — `cancel_search` compares the same
            // principal. Shares the batch path's helper so the two entry points
            // cannot drift on the identity they record.
            super::search::reserve_query_owner(
                &state,
                request_id,
                auth.credential_principal_id(),
            )
            .await?;
        }
        // NAN-5723: a live stream always runs under an id, so dropping the SSE
        // body can KILL its chunk and companion queries. A server-generated id
        // needs no reservation: no client knows it.
        if request.request_id.is_none() {
            request.request_id = Some(uuid::Uuid::now_v7().to_string());
        }

        // NAN-4928 review P1: admission uses the owning user.
        let admission_user = super::admission_user(&auth)?;

        // NAN-4928 review P2: a probe of a hidden source must reach the audited
        // source gate, so it never takes the reuse or cache fast paths.
        let probes_hidden_source = parsed_query.names_denied_source(scope.deny_set());
        // NAN-5437: refuse an AI search's restricted command before the job
        // reuse / cache replay below can answer it.
        {
            let limits = state.search.query_limits();
            let allowed = limits.read().await.ai_allowed_commands().to_vec();
            parsed_query.enforce_ai_command_policy(&allowed, "search_stream")?;
        }
        if accept_async
            && !progressive
            && !probes_hidden_source
            && crate::cache::reads_result_cache(bypass, explicit_use_cache)
        {
            let now = chrono::Utc::now();
            if let Some(job) = state
                .background_jobs
                .settled_reuse(&request, user_id, &scope, now)
                .await
                .map_err(SearchError::from)?
            {
                record_search_query("stream_settled_reuse", 0.0, true);
                cache_age = job
                    .finished_at
                    .map(|finished| (now - finished).num_seconds().max(0) as u64);
                let outcome =
                    nanosiem_core::search::background::SubmitOutcome { job, attached: true };
                tracing::info!(
                    job_id = %outcome.job.public_id(),
                    "Settled stream re-served from a finished background job"
                );
                reused_job = Some(super::background_jobs::async_response(&outcome));
            }
        }

        cache_hit = reused_job.is_some()
            || if !bypass && !probes_hidden_source {
                if let Some(ref cache) = state.result_cache {
                    if let Some(cached) = cache.get(&request, &scope).await {
                        record_search_query("stream_cached", 0.0, true);
                        cache_age = cache
                            .age_secs(&crate::cache::SearchResultCache::cache_key(
                                &request, &scope,
                            ))
                            .await;
                        let tx = event_tx.clone();
                        let total_row_count = cached.results.len() as u64;
                        tokio::spawn(async move {
                            const REPLAY_BATCH_SIZE: usize = 1000;
                            let mut cumulative: u64 = 0;
                            // Carbon #480 #6: drain cached rows zero-clone so memory frees
                            // progressively during slow SSE replay.
                            let mut results_queue =
                                std::collections::VecDeque::from(cached.results);
                            let mut batch_index: u32 = 0;
                            while !results_queue.is_empty() {
                                let take = results_queue.len().min(REPLAY_BATCH_SIZE);
                                let rows: Vec<_> = results_queue.drain(..take).collect();
                                cumulative += rows.len() as u64;
                                if tx
                                    .send(SearchStreamEvent::Rows {
                                        rows,
                                        batch_index,
                                        cumulative_count: cumulative,
                                    })
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                batch_index = batch_index.saturating_add(1);
                                if results_queue.capacity() > REPLAY_BATCH_SIZE * 4
                                    && results_queue.len().saturating_mul(2)
                                        <= results_queue.capacity()
                                {
                                    results_queue.shrink_to_fit();
                                }
                            }
                            let _ = tx
                                .send(SearchStreamEvent::Metadata {
                                    total_count: cached.total_count,
                                    execution_time_ms: cached.execution_time_ms,
                                    server_wall_ms: None,
                                    queue_wait_ms: Some(0),
                                    fields: cached.fields,
                                    histogram: cached.histogram,
                                    warnings: None,
                                    cost_score: None,
                                    display_type: cached.display_type,
                                    column_order: cached.column_order,
                                    generated_sql: cached.generated_sql,
                                })
                                .await;
                            let _ = tx
                                .send(SearchStreamEvent::Completed {
                                    total_rows_delivered: total_row_count,
                                })
                                .await;
                        });
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };

        cache_for_task = if cache_hit {
            None
        } else {
            state.result_cache.clone()
        };
        handoff_armed_initially = accept_async && !cache_hit;
        request_for_cache = request.clone();
        handoff_request = request.clone();
        if !cache_hit {
            let search_service = state.search.clone();
            let event_tx_clone = event_tx.clone();
            let scope_for_search = scope.clone();
            let priority = resolved_lanes.admission_priority;
            let tree_marker =
                if progressive && request.dataset.as_deref().unwrap_or("logs") == "logs" {
                    parsed_query.deferred_tree_marker(&request)?
                } else {
                    None
                };
            let kill_on_drop = request
                .request_id
                .clone()
                .map(|id| (state.search.clone(), id));
            search_task = Some(StreamSearchTask(
                kill_on_drop,
                None,
                tokio::spawn(nanosiem_core::search::request_actor::inherit(async move {
                    if let Some(marker) = tree_marker {
                        let rows = marker.results;
                        let count = rows.len() as u64;
                        let _ = event_tx_clone
                            .send(SearchStreamEvent::Rows {
                                rows,
                                batch_index: 0,
                                cumulative_count: count,
                            })
                            .await;
                        let _ = event_tx_clone
                            .send(SearchStreamEvent::Metadata {
                                total_count: count,
                                execution_time_ms: 0,
                                server_wall_ms: None,
                                queue_wait_ms: Some(0),
                                fields: Vec::new(),
                                histogram: None,
                                warnings: None,
                                cost_score: None,
                                display_type: marker.display_type,
                                column_order: None,
                                generated_sql: None,
                            })
                            .await;
                        let _ = event_tx_clone
                            .send(SearchStreamEvent::Completed {
                                total_rows_delivered: count,
                            })
                            .await;
                        return;
                    }
                    nanosiem_core::search::streaming::DEFER_LATERAL_VIEW
                        .scope(
                            progressive,
                            search_service.search_streaming_with_admission(
                                request,
                                event_tx_clone,
                                admission_user,
                                priority,
                                &scope_for_search,
                            ),
                        )
                        .await;
                })),
            ));
        }
    }
    // Drop our sender so the channel closes when the spawned task finishes
    drop(event_tx);

    // Read streaming cache cap from hot-reloadable query safety settings
    let max_cache_rows: usize = state
        .search
        .query_limits()
        .read()
        .await
        .max_streaming_cache_rows as usize;

    // Build SSE stream from event channel with keepalive
    // Also collect rows + metadata for caching after completion
    let keepalive_interval = std::time::Duration::from_secs(15);
    let stream = async_stream::stream! {
        // Owned by the stream: dropping the SSE body aborts the search task.
        let _search_task = search_task;
        if let Some(answer) = reused_job {
            yield Ok(Event::default()
                .event("job")
                .data(serde_json::to_string(&answer).unwrap_or_default()));
            yield Ok(Event::default().event("done").data(""));
            return;
        }
        let mut interval = tokio::time::interval(keepalive_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        const MAX_STREAM_CACHE_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
        let mut all_rows: Vec<serde_json::Value> = Vec::new();
        let mut all_rows_est_bytes: usize = 0;
        let mut cache_overflow = cache_for_task.is_none() || progressive;
        let mut meta_total_count: u64 = 0;
        // NAN-1597: capture the live query's execution time from the Metadata
        // event so it can be persisted into the cached payload (and replayed on
        // a later cache hit) instead of being dropped and stored as 0.
        let mut meta_execution_time_ms: u64 = 0;
        let mut meta_fields: Vec<nanosiem_core::search::FieldInfo> = Vec::new();
        let mut meta_histogram: Option<Vec<nanosiem_core::search::HistogramBucket>> = None;
        let mut meta_warnings: Option<Vec<nanosiem_core::search::QueryWarningOutput>> = None;
        let mut meta_cost_score: Option<u32> = None;
        let mut meta_display_type: Option<nanosiem_core::search::DisplayType> = None;
        let mut meta_column_order: Option<Vec<String>> = None;
        let mut meta_generated_sql: Option<nanosiem_core::search::display_sql::DisplaySql> = None;
        let mut completed_ok = false;
        // The branch always ends the stream, so it fires at most once.
        let handoff_armed = handoff_armed_initially;
        let handoff_timer = tokio::time::sleep(handoff_after);
        tokio::pin!(handoff_timer);
        let velocity_armed = handoff_armed && handoff_nano.is_some() && stream_progress_tracker.is_some();
        let velocity_check_delay = handoff_nano
            .as_ref()
            .map(|n| n.velocity_config().check_after_ms)
            .unwrap_or(crate::nano_ocsf::workload_monitor::DEFAULT_VELOCITY_CHECK_MS);
        let mut velocity_interval = tokio::time::interval_at(
            tokio::time::Instant::now() + std::time::Duration::from_millis(velocity_check_delay),
            std::time::Duration::from_millis(250),
        );
        velocity_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut oom_escalated_rx = oom_escalated_rx;

        loop {
            tokio::select! {
                _ = velocity_interval.tick(), if velocity_armed => {
                    if let (Some(ref nano), Some(ref tracker_slot)) = (&handoff_nano, &stream_progress_tracker) {
                        let tracker = tracker_slot
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0);
                        let pressure = nano.workload_monitor().pressure_state();
                        let vcfg = nano.velocity_config();
                        if tracker.should_velocity_escalate(now_ms, pressure, &vcfg) {
                            if let Some(request_id) = handoff_request.request_id.as_deref() {
                                nano.cancel_inflight_query(request_id);
                            }
                            tracing::info!(
                                reason = crate::nano_ocsf::workload_monitor::ESCALATION_REASON_VELOCITY_ETA,
                                pressure = pressure.as_str(),
                                "Adaptive velocity ETA escalated interactive nano_ocsf stream to Heavy Long-Haul job"
                            );
                            match nano
                                .background_jobs()
                                .submit(
                                    std::sync::Arc::clone(nano),
                                    &handoff_request,
                                    user_id,
                                    handoff_tenant.clone(),
                                    &handoff_scope,
                                    nanosiem_core::search::background::JobOrigin::Escalated,
                                )
                                .await
                            {
                                Ok(outcome) => {
                                    record_search_query("nano_ocsf_stream_velocity_escalated", 0.0, true);
                                    let answer = super::background_jobs::async_response(&outcome);
                                    yield Ok(Event::default()
                                        .event("job")
                                        .data(serde_json::to_string(&answer).unwrap_or_default()));
                                }
                                Err(e) => {
                                    tracing::error!(error = %e, "Velocity ETA escalation failed on interactive stream");
                                    let err = SearchStreamEvent::Error {
                                        code: "JOB_HANDOFF_FAILED".to_string(),
                                        message: "The search exceeded interactive velocity SLA and could not be moved to a background job".to_string(),
                                    };
                                    yield Ok(Event::default()
                                        .event("error")
                                        .data(serde_json::to_string(&err).unwrap_or_default()));
                                }
                            }
                            break;
                        }
                    }
                }
                oom_res = async {
                    match oom_escalated_rx.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                }, if oom_escalated_rx.is_some() => {
                    oom_escalated_rx = None;
                    match oom_res {
                        Ok(Ok(answer)) => {
                            yield Ok(Event::default()
                                .event("job")
                                .data(serde_json::to_string(&answer).unwrap_or_default()));
                            break;
                        }
                        Ok(Err(e)) => {
                            tracing::error!(error = %e, "Reactive OOM auto-escalation failed on interactive stream");
                            let err = SearchStreamEvent::Error {
                                code: "JOB_HANDOFF_FAILED".to_string(),
                                message: "The search exhausted interactive memory and could not be moved to a background job".to_string(),
                            };
                            yield Ok(Event::default()
                                .event("error")
                                .data(serde_json::to_string(&err).unwrap_or_default()));
                            break;
                        }
                        Err(_) => {
                            // Task completed normally without hitting OOM; keep draining `event_rx`.
                        }
                    }
                }
                _ = &mut handoff_timer, if handoff_armed => {
                    // Kill the interactive query (releasing its admission slot
                    // when the streaming task unwinds), then continue the search
                    // as a durable job. Rows already streamed are superseded.
                    if let Some(request_id) = handoff_request.request_id.as_deref() {
                        if let Some(ref nano) = handoff_nano {
                            // NAN-6090: cancel the in-flight DuckDB scan synchronously BEFORE
                            // submitting the escalated heavy job so interactive + heavy scans
                            // never double-run!
                            nano.cancel_inflight_query(request_id);
                        } else if let Err(e) = handoff_search.cancel_query(request_id).await {
                            tracing::warn!(error = %e, %request_id, "Could not KILL the interactive stream being handed off");
                        }
                    }
                    let submitted = if let Some(ref nano) = handoff_nano {
                        nano.background_jobs()
                            .submit(
                                std::sync::Arc::clone(nano),
                                &handoff_request,
                                user_id,
                                handoff_tenant.clone(),
                                &handoff_scope,
                                nanosiem_core::search::background::JobOrigin::Escalated,
                            )
                            .await
                            .map_err(|e| e.to_string())
                    } else {
                        handoff_jobs
                            .submit(
                                &handoff_request,
                                user_id,
                                &handoff_scope,
                                nanosiem_core::search::background::JobOrigin::Escalated,
                            )
                            .await
                            .map_err(|e| e.to_string())
                    };
                    match submitted {
                        Ok(outcome) => {
                            tracing::info!(
                                job_id = %outcome.job.public_id(),
                                attached = outcome.attached,
                                "Interactive stream handed off to a background job"
                            );
                            let answer = super::background_jobs::async_response(&outcome);
                            yield Ok(Event::default()
                                .event("job")
                                .data(serde_json::to_string(&answer).unwrap_or_default()));
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "Handing off the interactive stream failed");
                            let err = SearchStreamEvent::Error {
                                code: "JOB_HANDOFF_FAILED".to_string(),
                                message: "The search outran the interactive budget and could not be moved to a background job".to_string(),
                            };
                            yield Ok(Event::default()
                                .event("error")
                                .data(serde_json::to_string(&err).unwrap_or_default()));
                        }
                    }
                    break;
                }
                Some(event) = event_rx.recv() => {
                    let event = match event {
                        SearchStreamEvent::Metadata {
                            total_count,
                            execution_time_ms,
                            queue_wait_ms,
                            fields,
                            histogram,
                            warnings,
                            cost_score,
                            display_type,
                            column_order,
                            generated_sql,
                            ..
                        } => SearchStreamEvent::Metadata {
                            total_count,
                            execution_time_ms,
                            server_wall_ms: Some(handler_started.elapsed().as_millis() as u64),
                            queue_wait_ms,
                            fields,
                            histogram,
                            warnings,
                            cost_score,
                            display_type,
                            column_order,
                            generated_sql,
                        },
                        other => other,
                    };
                    let (event_type, is_terminal) = match &event {
                        SearchStreamEvent::Queued { .. } => ("queued", false),
                        SearchStreamEvent::Started { .. } => ("started", false),
                        SearchStreamEvent::Progress { .. } => ("progress", false),
                        SearchStreamEvent::Rows { ref rows, .. } => {
                            if cache_for_task.is_some() && !cache_overflow {
                                if all_rows.len() + rows.len() > max_cache_rows {
                                    cache_overflow = true;
                                    all_rows.clear();
                                    all_rows.shrink_to_fit();
                                    tracing::debug!("Streaming cache: row count exceeds {}, skipping cache for this query", max_cache_rows);
                                } else {
                                    let batch_bytes: usize = rows
                                        .iter()
                                        .map(crate::nano_ocsf::backend::estimate_json_value_bytes)
                                        .sum();
                                    if all_rows_est_bytes.saturating_add(batch_bytes)
                                        > MAX_STREAM_CACHE_UNCOMPRESSED_BYTES
                                    {
                                        cache_overflow = true;
                                        all_rows.clear();
                                        all_rows.shrink_to_fit();
                                        tracing::debug!(
                                            max_bytes = MAX_STREAM_CACHE_UNCOMPRESSED_BYTES,
                                            "Streaming cache: estimated payload exceeds 16 MiB cap, skipping cache for this query"
                                        );
                                    } else {
                                        all_rows_est_bytes =
                                            all_rows_est_bytes.saturating_add(batch_bytes);
                                        all_rows.extend(rows.iter().cloned());
                                    }
                                }
                            }
                            ("rows", false)
                        }
                        SearchStreamEvent::Metadata {
                            total_count,
                            execution_time_ms,
                            ref fields,
                            ref histogram,
                            ref warnings,
                            cost_score,
                            ref display_type,
                            ref column_order,
                            ref generated_sql,
                            ..
                        } => {
                            meta_total_count = *total_count;
                            meta_execution_time_ms = *execution_time_ms;
                            meta_fields = fields.clone();
                            meta_histogram = histogram.clone();
                            meta_warnings = warnings.clone();
                            meta_cost_score = *cost_score;
                            meta_display_type = display_type.clone();
                            meta_column_order = column_order.clone();
                            meta_generated_sql = generated_sql.clone();
                            ("metadata", false)
                        }
                        SearchStreamEvent::Completed { .. } => {
                            completed_ok = true;
                            ("completed", true)
                        }
                        SearchStreamEvent::Error { .. } => ("error", true),
                        // NAN-3077: a cumulative `| lateral` graph after a hop.
                        SearchStreamEvent::ViewUpdate { .. } => ("view_update", false),
                    };

                    let event_json = serde_json::to_string(&event).unwrap_or_default();
                    yield Ok(Event::default()
                        .event(event_type)
                        .data(event_json));

                    if is_terminal {
                        break;
                    }
                }
                _ = interval.tick() => {
                    yield Ok(Event::default().comment("keepalive"));
                }
                else => {
                    // Channel closed without terminal event
                    break;
                }
            }
        }

        // Cache the result in the background on successful completion (skip if too large,
        // if this stream followed an in-flight leader that already writes the cache, or if
        // the stream emitted degraded/partial warnings).
        if completed_ok
            && !cache_overflow
            && !progressive
            && !stream_was_follower.load(std::sync::atomic::Ordering::Relaxed)
        {
            if let Some(cache) = cache_for_task {
                if let Some(response) = build_stream_cache_response(
                    all_rows,
                    meta_total_count,
                    meta_execution_time_ms,
                    meta_fields,
                    meta_generated_sql,
                    meta_histogram,
                    meta_warnings,
                    meta_cost_score,
                    meta_display_type,
                    meta_column_order,
                ) {
                    if let Some(nano_key) = nano_cache_key_for_task {
                        if !response.results.is_empty() {
                            tokio::spawn(async move {
                                cache
                                    .set_cached_with_ttl(
                                        &nano_key,
                                        &response,
                                        nano_cache_ttl_for_task,
                                    )
                                    .await;
                            });
                        }
                    } else {
                        let req = request_for_cache;
                        let scope = scope_for_cache;
                        tokio::spawn(async move {
                            cache.set(&req, &response, &scope).await;
                        });
                    }
                }
            }
        }

        // Send done event
        yield Ok(Event::default()
            .event("done")
            .data(""));
    };

    // NAN-1595: the frontend reads the stream via fetch + getReader(), so it can
    // read these response headers — surfacing "served from cache + age" even on a
    // shared-link follow (whose client cache is cold).
    Ok((
        crate::cache::cache_status_headers(cache_hit, cache_age),
        Sse::new(stream),
    ))
}

/// Assemble the `SearchResponse` to persist into `SearchResultCache` after a streaming search
/// completes. Preserves the stream's actual `warnings` and `cost_score` instead of dropping them,
/// and returns `None` when any warning indicates partial/degraded results (Fable rc17 P1 #7).
#[allow(clippy::too_many_arguments)]
fn build_stream_cache_response(
    results: Vec<serde_json::Value>,
    total_count: u64,
    execution_time_ms: u64,
    fields: Vec<nanosiem_core::search::FieldInfo>,
    generated_sql: Option<nanosiem_core::search::display_sql::DisplaySql>,
    histogram: Option<Vec<nanosiem_core::search::HistogramBucket>>,
    warnings: Option<Vec<nanosiem_core::search::QueryWarningOutput>>,
    cost_score: Option<u32>,
    display_type: Option<nanosiem_core::search::DisplayType>,
    column_order: Option<Vec<String>>,
) -> Option<SearchResponse> {
    if crate::cache::response_has_uncacheable_warnings(warnings.as_deref()) {
        return None;
    }
    let truncated =
        nanosiem_core::search::compute_truncated_from_warnings(warnings.as_deref());
    Some(SearchResponse {
        results,
        total_count,
        // NAN-1597: persist the real query time so a later cache hit
        // replays it instead of "0ms".
        execution_time_ms,
        server_wall_ms: None,
        queue_wait_ms: None,
        fields,
        generated_sql,
        histogram,
        warnings,
        cost_score,
        display_type,
        column_order,
        truncated,
        deep_scan: None,
    })
}

/// NAN-3077: a streaming search task that is aborted when its SSE body is
/// dropped (the client left), so no hop keeps running for nobody.
///
/// NAN-5723: aborting only drops the Rust futures; ClickHouse keeps scanning
/// until it is told to stop, and the chunk / count / histogram queries run in
/// detached tasks. An unfinished task therefore also KILLs every query of
/// the request (`cancel_query` = the data id plus all derived ids).
struct StreamSearchTask(
    Option<(std::sync::Arc<nanosiem_core::search::SearchService>, String)>,
    Option<(std::sync::Arc<crate::nano_ocsf::NanoOcsfBackend>, String)>,
    tokio::task::JoinHandle<()>,
);

impl Drop for StreamSearchTask {
    fn drop(&mut self) {
        if self.2.is_finished() {
            return;
        }
        self.2.abort();
        if let Some((nano, request_id)) = self.1.take() {
            nano.cancel_inflight_query(&request_id);
        }
        if let (Some((search, request_id)), Ok(rt)) =
            (self.0.take(), tokio::runtime::Handle::try_current())
        {
            rt.spawn(async move {
                if let Err(error) = search.cancel_query(&request_id).await {
                    tracing::warn!(%error, %request_id, "Could not KILL an abandoned stream's queries");
                }
            });
        }
    }
}

/// Unregisters only this leader execution's cancel/progress entries on `NanoOcsfBackend`
/// when `run_leader` ends or drops (leaving query-tracker ownership to `task_owner_guard`).
struct StreamLeaderCancelGuard {
    nano: std::sync::Arc<crate::nano_ocsf::NanoOcsfBackend>,
    request_id: String,
}

impl Drop for StreamLeaderCancelGuard {
    fn drop(&mut self) {
        self.nano.unregister_inflight_cancel(&self.request_id);
        self.nano.unregister_inflight_progress(&self.request_id);
    }
}

/// Compute the `InFlight` coalescing key for `/api/search/stream` (`CP-11`).
///
/// Returns `None` (never coalesces) when cache bypass (`x-nano-cache-bypass` or
/// `use_cache: false`), progressive view mode, denied-source probing, uncacheable
/// queries, or non-shareable queries (`lookup`/`ai`/`earliest=`/`latest=`) are active.
/// Otherwise delegates to [`super::search::nano_search_inflight_key`], folding
/// normalized query, exact microsecond `time_range`, `tenant_id`, full `ScopeSet`
/// (all 3 halves), dataset, pagination/flags, `include_sql`, and admission `priority`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn nano_stream_inflight_key(
    request: &SearchRequest,
    parsed_query: &super::search::ParsedSearchQuery,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
    priority: QueryPriority,
    progressive: bool,
    bypass: bool,
    explicit_use_cache: Option<bool>,
    probes_hidden_source: bool,
    cacheable: bool,
) -> Option<String> {
    if progressive
        || bypass
        || explicit_use_cache == Some(false)
        || probes_hidden_source
        || !cacheable
        || !parsed_query.share_eligible(scope.deny_set())
    {
        return None;
    }
    Some(super::search::nano_search_inflight_key(
        request, scope, tenant_id, priority,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use nanosiem_core::{auth::ScopeSet, TimeRangeInput};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn sample_req(query: &str, start_secs: i64, end_secs: i64) -> SearchRequest {
        SearchRequest {
            query: query.to_string(),
            time_range: TimeRangeInput::new(
                Utc.timestamp_opt(start_secs, 0).unwrap(),
                Utc.timestamp_opt(end_secs, 0).unwrap(),
            ),
            limit: Some(100),
            offset: Some(0),
            async_mode: false,
            priority: None,
            include_sql: Some(false),
            table_view: false,
            skip_histogram: false,
            skip_field_stats: false,
            use_cache: true,
            request_id: None,
            dataset: None,
            deep_scan: None,
        }
    }

    #[test]
    fn cp11_stream_inflight_key_respects_tenant_scope_query_time_range_and_bypass() {
        let req = sample_req("class_uid=3002 status_id=2", 1_700_000_000, 1_700_003_600);
        let parsed = super::super::search::ParsedSearchQuery::parse(&req.query);
        let scope_open = ScopeSet::unrestricted();
        let scope_denied =
            ScopeSet::from_denied(std::iter::once("hr_secret".to_string()).collect());

        let k_base = nano_stream_inflight_key(
            &req,
            &parsed,
            &scope_open,
            Some("tenant-a"),
            QueryPriority::Interactive,
            false,
            false,
            None,
            false,
            true,
        )
        .expect("normal cacheable stream must coalesce");

        // Bypass header or explicit `use_cache: false` must disable coalescing.
        assert!(nano_stream_inflight_key(
            &req,
            &parsed,
            &scope_open,
            Some("tenant-a"),
            QueryPriority::Interactive,
            false,
            true,
            None,
            false,
            true,
        )
        .is_none());
        assert!(nano_stream_inflight_key(
            &req,
            &parsed,
            &scope_open,
            Some("tenant-a"),
            QueryPriority::Interactive,
            false,
            false,
            Some(false),
            false,
            true,
        )
        .is_none());

        // Different tenant -> distinct key.
        let k_other_tenant = nano_stream_inflight_key(
            &req,
            &parsed,
            &scope_open,
            Some("tenant-b"),
            QueryPriority::Interactive,
            false,
            false,
            None,
            false,
            true,
        )
        .unwrap();
        assert_ne!(k_base, k_other_tenant);

        // Different RBAC scope -> distinct key.
        let k_denied_scope = nano_stream_inflight_key(
            &req,
            &parsed,
            &scope_denied,
            Some("tenant-a"),
            QueryPriority::Interactive,
            false,
            false,
            None,
            false,
            true,
        )
        .unwrap();
        assert_ne!(k_base, k_denied_scope);

        // Different time range -> distinct key.
        let req_other_time = sample_req("class_uid=3002 status_id=2", 1_700_000_000, 1_700_007_200);
        let k_other_time = nano_stream_inflight_key(
            &req_other_time,
            &parsed,
            &scope_open,
            Some("tenant-a"),
            QueryPriority::Interactive,
            false,
            false,
            None,
            false,
            true,
        )
        .unwrap();
        assert_ne!(k_base, k_other_time);

        // Different query -> distinct key.
        let req_other_q = sample_req("class_uid=3002 status_id=1", 1_700_000_000, 1_700_003_600);
        let parsed_other = super::super::search::ParsedSearchQuery::parse(&req_other_q.query);
        let k_other_q = nano_stream_inflight_key(
            &req_other_q,
            &parsed_other,
            &scope_open,
            Some("tenant-a"),
            QueryPriority::Interactive,
            false,
            false,
            None,
            false,
            true,
        )
        .unwrap();
        assert_ne!(k_base, k_other_q);
    }

    #[tokio::test]
    async fn cp11_stream_inflight_coalesces_concurrent_identical_runs_into_one_leader() {
        let req = sample_req("class_uid=3002 status_id=2 | stats count", 1_700_100_000, 1_700_103_600);
        let parsed = super::super::search::ParsedSearchQuery::parse(&req.query);
        let scope = ScopeSet::unrestricted();
        let key = nano_stream_inflight_key(
            &req,
            &parsed,
            &scope,
            Some("cp11-stream-coalesce-test"),
            QueryPriority::Interactive,
            false,
            false,
            None,
            false,
            true,
        )
        .unwrap();

        let executions = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());
        let entered = Arc::new(tokio::sync::Notify::new());

        let k1 = key.clone();
        let e1 = Arc::clone(&executions);
        let g1 = Arc::clone(&gate);
        let ent1 = Arc::clone(&entered);
        let t1 = tokio::spawn(async move {
            super::super::search::nano_inflight_searches()
                .run(
                    &k1,
                    || {
                        let e = Arc::clone(&e1);
                        let g = Arc::clone(&g1);
                        let ent = Arc::clone(&ent1);
                        async move {
                            e.fetch_add(1, Ordering::SeqCst);
                            ent.notify_one();
                            g.notified().await;
                            let mut resp = SearchResponse::empty();
                            resp.total_count = 42;
                            Ok(Arc::new(resp))
                        }
                    },
                    super::super::search::nano_query_determined_failure,
                )
                .await
        });

        entered.notified().await;

        let k2 = key.clone();
        let e2 = Arc::clone(&executions);
        let t2 = tokio::spawn(async move {
            super::super::search::nano_inflight_searches()
                .run(
                    &k2,
                    || {
                        let e = Arc::clone(&e2);
                        async move {
                            e.fetch_add(1, Ordering::SeqCst);
                            Ok(Arc::new(SearchResponse::empty()))
                        }
                    },
                    super::super::search::nano_query_determined_failure,
                )
                .await
        });

        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        gate.notify_waiters();

        let (r1, role1) = t1.await.unwrap();
        let (r2, role2) = t2.await.unwrap();
        assert_eq!(executions.load(Ordering::SeqCst), 1, "must run only 1 leader");
        assert_eq!(role1, crate::inflight::Role::Leader);
        assert_eq!(role2, crate::inflight::Role::Follower);
        assert_eq!(r1.unwrap().total_count, 42);
        assert_eq!(r2.unwrap().total_count, 42);
    }

    #[tokio::test]
    async fn cp11_opus_m4_follower_mirrors_progress_cancels_independently_and_shares_escalation() {
        let inflight = Arc::new(crate::inflight::InFlight::<
            SearchResponse,
            crate::error::SearchError,
            super::super::search::NanoInflightMeta,
        >::default());
        let key = "cp11-m4-stream-test";
        let owner = uuid::Uuid::now_v7();
        let leader_tracker = Arc::new(crate::nano_ocsf::SearchProgressTracker::start_now());
        leader_tracker.set_totals(10, 1000);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release_leader = Arc::new(tokio::sync::Notify::new());

        // Leader starts and populates progress + simulated escalated job on ResourceExhausted.
        let inf1 = Arc::clone(&inflight);
        let lt1 = Arc::clone(&leader_tracker);
        let ent1 = Arc::clone(&entered);
        let rel1 = Arc::clone(&release_leader);
        let leader_handle = tokio::spawn(async move {
            inf1.run_with_meta(
                key,
                move || super::super::search::NanoInflightMeta::with_progress(Arc::clone(&lt1)),
                |_| {},
                move |meta| {
                    let ent = Arc::clone(&ent1);
                    let rel = Arc::clone(&rel1);
                    async move {
                        meta.progress.add_progress(4, 400, 8_192);
                        ent.notify_one();
                        rel.notified().await;
                        let async_resp = nanosiem_core::search::AsyncSearchResponse {
                            job_id: "job-shared-1".to_string(),
                            status: "queued".to_string(),
                            attached: Some(false),
                            origin: Some(nanosiem_core::search::background::JobOrigin::Escalated),
                        };
                        let _ = meta.escalated_job.set((owner, async_resp));
                        Err(crate::error::SearchError::ResourceExhausted(
                            "out of memory".to_string(),
                        ))
                    }
                },
                super::super::search::nano_query_determined_failure,
            )
            .await
        });

        entered.notified().await;

        // Follower 1 attaches, mirrors leader's live progress immediately, then gets cancelled
        // independently via its own `AgentLaneCancelToken` WITHOUT cancelling the leader!
        let f1_cancel = Arc::new(crate::nano_ocsf::agentlane::AgentLaneCancelToken::new());
        let f1_notify = Arc::new(tokio::sync::Notify::new());
        {
            let n = Arc::clone(&f1_notify);
            f1_cancel.register_interrupt(move || n.notify_one());
        }
        let mirrored_stripes = Arc::new(AtomicUsize::new(0));
        let inf2 = Arc::clone(&inflight);
        let ms2 = Arc::clone(&mirrored_stripes);
        let f1_notify_task = Arc::clone(&f1_notify);
        let f1_handle = tokio::spawn(async move {
            let cw = f1_notify_task.notified();
            tokio::pin!(cw);
            tokio::select! {
                biased;
                _ = &mut cw => Err::<(), ()>(()),
                _ = inf2.run_with_meta(
                    key,
                    super::super::search::NanoInflightMeta::default,
                    move |meta| {
                        ms2.store(
                            meta.progress.stripes_done.load(Ordering::Relaxed) as usize,
                            Ordering::SeqCst,
                        );
                    },
                    |_| async { Ok(SearchResponse::empty()) },
                    super::super::search::nano_query_determined_failure,
                ) => Ok(()),
            }
        });

        // Follower 2 (same owner) stays attached until leader hits ResourceExhausted and
        // MUST receive the leader's already-submitted `escalated_job` directly!
        let inf3 = Arc::clone(&inflight);
        let f2_handle = tokio::spawn(async move {
            inf3.run_with_meta(
                key,
                super::super::search::NanoInflightMeta::default,
                |_| {},
                |_| async { Ok(SearchResponse::empty()) },
                super::super::search::nano_query_determined_failure,
            )
            .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(
            mirrored_stripes.load(Ordering::SeqCst),
            4,
            "follower must mirror leader's live SearchProgressTracker immediately on attach"
        );

        // Cancel follower 1 independently -> completes promptly as cancelled while leader keeps running!
        f1_cancel.cancel();
        let f1_res = tokio::time::timeout(std::time::Duration::from_secs(1), f1_handle)
            .await
            .expect("cancelled follower must exit promptly")
            .unwrap();
        assert!(f1_res.is_err(), "cancelled follower must exit via cancel branch");
        assert!(!leader_handle.is_finished(), "cancelling follower must NOT cancel leader");

        // Release leader -> leader + follower 2 both see the single shared escalated job!
        release_leader.notify_waiters();
        let (l_res, l_role, l_meta) = leader_handle.await.unwrap();
        let (f2_res, f2_role, f2_meta) = f2_handle.await.unwrap();
        assert_eq!(l_role, crate::inflight::Role::Leader);
        assert_eq!(f2_role, crate::inflight::Role::Follower);
        assert!(matches!(l_res, Err(crate::error::SearchError::ResourceExhausted(_))));
        assert!(matches!(f2_res, Err(crate::error::SearchError::ResourceExhausted(_))));
        let (l_owner, l_job) = l_meta.escalated_job.get().expect("leader stored escalated job");
        let (f2_owner, f2_job) = f2_meta.escalated_job.get().expect("follower sees leader's escalated job");
        assert_eq!(*l_owner, owner);
        assert_eq!(*f2_owner, owner);
        assert_eq!(l_job.job_id, "job-shared-1");
        assert_eq!(f2_job.job_id, "job-shared-1");
    }

    #[test]
    fn fable_p1_7_stream_cache_preserves_benign_warnings_and_skips_degraded_warnings() {
        use nanosiem_core::search::QueryWarningOutput;

        let benign = vec![QueryWarningOutput {
            severity: "info".to_string(),
            code: "AUTO_SORT_APPLIED".to_string(),
            message: "Results sorted by count descending".to_string(),
            suggestion: None,
            impact: None,
        }];
        let cached = build_stream_cache_response(
            vec![serde_json::json!({"id": "1"})],
            1,
            42,
            Vec::new(),
            None,
            None,
            Some(benign.clone()),
            Some(12),
            None,
            None,
        )
        .expect("benign info warning must remain cacheable and be preserved");
        assert_eq!(
            cached.warnings.as_ref().map(|w| w.len()),
            Some(1),
            "streaming cache must preserve actual metadata warnings instead of dropping to None"
        );
        assert_eq!(cached.warnings.as_ref().unwrap()[0].code, "AUTO_SORT_APPLIED");
        assert_eq!(cached.cost_score, Some(12));

        for degraded_code in [
            "PARTIAL_RESULTS_DEGRADED",
            "JOIN_SUBSEARCH_TRUNCATED",
            "PREVALENCE_UNAVAILABLE",
        ] {
            let degraded = vec![QueryWarningOutput {
                severity: "warning".to_string(),
                code: degraded_code.to_string(),
                message: "partial scan".to_string(),
                suggestion: None,
                impact: None,
            }];
            assert!(
                build_stream_cache_response(
                    vec![serde_json::json!({"id": "1"})],
                    1,
                    42,
                    Vec::new(),
                    None,
                    None,
                    Some(degraded),
                    Some(12),
                    None,
                    None,
                )
                .is_none(),
                "streaming cache must skip degraded warning `{degraded_code}`"
            );
        }
    }

    #[tokio::test]
    async fn r2_2_search_stream_propagates_enrichments_view_for_resolve_identity() {
        use axum::response::IntoResponse;
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
            SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
        };
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::{auth::permissions, auth::types::TokenClaims, DualPool};
        use std::collections::BTreeMap;

        let dir = std::env::temp_dir().join(format!("fable_r2_2_stream_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let dhcp_id = deterministic_source_type_id("dhcp");
        let mut builder = EntityDirectoryBuilder::new(90);
        builder.fold_sidecar(&SegmentIdentitySidecar {
            tenant_id: "default".to_string(),
            source_type_names: BTreeMap::from([(dhcp_id, "dhcp".to_string())]),
            ip_intervals: vec![IdentityIpIntervalObservation {
                ip: "10.77.0.9".parse().unwrap(),
                hostname: Some("stream-exec-laptop".to_string()),
                user: Some("stream.bob".to_string()),
                source_type_id: dhcp_id,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                valid_from_ms: now_ms - 60_000,
                valid_to_ms: now_ms,
            }],
            ..Default::default()
        });
        let snap = builder.build_snapshot(now_ms, 0, "rev-stream".to_string());
        save_entity_directory_snapshot(&dir, &snap).unwrap();

        let seg_path = dir.join("ev.seg");
        let fw_id = deterministic_source_type_id("firewall");
        let payload = serde_json::json!({
            "class_uid": 4001,
            "src_endpoint": { "ip": "10.77.0.9" }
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

        let mk_auth = |with_enrichments_view: bool| -> crate::AuthContext {
            let mut perms = vec![permissions::SEARCH_EXECUTE.to_string()];
            if with_enrichments_view {
                perms.push(permissions::ENRICHMENTS_VIEW.to_string());
            }
            crate::AuthContext::from_jwt(TokenClaims {
                sid: None,
                iss: "nanosiem".to_string(),
                aud: "nanosiem-search".to_string(),
                sub: uuid::Uuid::now_v7(),
                roles: Vec::new(),
                permissions: perms,
                exp: i64::MAX,
                iat: 0,
                jti: uuid::Uuid::now_v7(),
                purpose: "access".to_string(),
            })
        };

        let mk_req = || SearchRequest {
            query: "class_uid=4001 | resolve_identity src_endpoint.ip".to_string(),
            time_range: TimeRangeInput::new(
                chrono::DateTime::<Utc>::from_timestamp_millis(now_ms - 3_600_000).unwrap(),
                chrono::DateTime::<Utc>::from_timestamp_millis(now_ms + 60_000).unwrap(),
            ),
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

        // 1. Authorized streaming caller (`enrichments:view`) receives resolved hostname + user!
        let (_, sse_allowed) = search_stream(
            State(state.clone()),
            Extension(mk_auth(true)),
            crate::cache::CacheBypass(true),
            super::super::background_jobs::AcceptAsync(false),
            axum::http::HeaderMap::new(),
            super::super::search::SearchBody {
                request: mk_req(),
                explicit_use_cache: Some(false),
            },
        )
        .await
        .unwrap();
        let allowed_body = String::from_utf8(
            axum::body::to_bytes(sse_allowed.into_response().into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            allowed_body.contains("stream-exec-laptop") && allowed_body.contains("stream.bob"),
            "authorized /api/search/stream must return resolved identity fields: {allowed_body}"
        );
        assert!(
            !allowed_body.contains("RESOLVE_IDENTITY_UNAVAILABLE"),
            "authorized /api/search/stream must not emit RESOLVE_IDENTITY_UNAVAILABLE: {allowed_body}"
        );

        // 2. Unauthorized streaming caller (no `enrichments:view`) fails closed!
        let (_, sse_denied) = search_stream(
            State(state.clone()),
            Extension(mk_auth(false)),
            crate::cache::CacheBypass(true),
            super::super::background_jobs::AcceptAsync(false),
            axum::http::HeaderMap::new(),
            super::super::search::SearchBody {
                request: mk_req(),
                explicit_use_cache: Some(false),
            },
        )
        .await
        .unwrap();
        let denied_body = String::from_utf8(
            axum::body::to_bytes(sse_denied.into_response().into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            !denied_body.contains("stream-exec-laptop") && !denied_body.contains("stream.bob"),
            "unauthorized /api/search/stream must not leak resolved identity fields: {denied_body}"
        );
        assert!(
            denied_body.contains("RESOLVE_IDENTITY_UNAVAILABLE"),
            "unauthorized /api/search/stream must emit RESOLVE_IDENTITY_UNAVAILABLE: {denied_body}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
