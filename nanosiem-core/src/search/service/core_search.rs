// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;
use crate::auth::ScopeSet;

/// The asset view is a single synthetic row carrying the real event total in
/// `_asset_pagination.total_count`. Lift it so `SearchResponse.total_count`
/// (and therefore the footer "N hits") reflects the true count instead of the
/// placeholder `1` / the initial-scan count (NAN-1601). Returns `None` when the
/// results aren't an asset view.
fn asset_view_total_count(results: &[serde_json::Value]) -> Option<u64> {
    results
        .first()
        .and_then(|r| r.get("_asset_pagination"))
        .and_then(|p| p.get("total_count"))
        .and_then(|v| v.as_u64())
}

/// NAN-1691 interim safety: any prevalence FILTER that still falls to the in-memory
/// fetch-then-filter path (aggregation-before-prevalence, first_seen conditions, or a
/// non-ClickHouse backend) is hard-capped to this many pre-filter rows. Far below what
/// fits in the 2Gi search pod, so a missed pushdown degrades to approximate results
/// instead of OOM-killing the shared pod. The primary path (use_prevalence_join) pushes
/// the filter into SQL and never hits this.
const IN_MEMORY_PREVALENCE_FETCH_CAP: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SqlLimitPlan {
    generator_limit: Option<usize>,
    execution_limit: usize,
    execution_offset: usize,
    page_after_post_processing: bool,
}

/// Separate an SQL query's input/result-shape limit from its returned-page
/// limit. Raw rows and SQL aggregations are paginated by the executor; other
/// paths keep their internal fetch cap in generated SQL.
fn sql_limit_plan(
    is_raw_event_query: bool,
    sql_has_aggregation: bool,
    sql_aggregation_has_rust_suffix: bool,
    aggregation_deferred_to_rust: bool,
    internal_limit: usize,
    page_limit: usize,
    request_offset: usize,
) -> SqlLimitPlan {
    if sql_has_aggregation && sql_aggregation_has_rust_suffix {
        SqlLimitPlan {
            generator_limit: Some(AGGREGATE_OUTPUT_CAP),
            execution_limit: AGGREGATE_OUTPUT_CAP,
            execution_offset: 0,
            page_after_post_processing: true,
        }
    } else if sql_has_aggregation {
        SqlLimitPlan {
            generator_limit: Some(AGGREGATE_OUTPUT_CAP),
            execution_limit: page_limit,
            execution_offset: request_offset,
            page_after_post_processing: false,
        }
    } else if is_raw_event_query {
        SqlLimitPlan {
            generator_limit: None,
            execution_limit: internal_limit,
            execution_offset: request_offset,
            page_after_post_processing: false,
        }
    } else if aggregation_deferred_to_rust {
        SqlLimitPlan {
            generator_limit: Some(internal_limit),
            execution_limit: internal_limit,
            execution_offset: 0,
            page_after_post_processing: true,
        }
    } else {
        SqlLimitPlan {
            generator_limit: Some(internal_limit),
            execution_limit: internal_limit,
            execution_offset: request_offset,
            page_after_post_processing: false,
        }
    }
}

/// Whether one of the Rust-only pipeline stages occurs after an aggregation.
/// Stripping that suffix leaves a real SQL aggregation whose complete bounded
/// output must reach Rust before request pagination is applied.
fn has_rust_only_suffix_after_aggregation(query: &Query) -> bool {
    match query {
        Query::Search(_) => false,
        Query::Piped { source, command } => {
            // NAN-5751: `lookup` too: `stats … | lookup … | where …` must
            // not page the SQL aggregation before the Rust lookup filters it.
            let is_rust_only = matches!(
                command,
                Command::Prevalence { .. }
                    | Command::Lookup { .. }
                    | Command::InputLookup { .. }
                    | Command::Lateral { .. }
                    | Command::Ai { .. }
            );
            (is_rust_only && query_has_aggregation(source))
                || has_rust_only_suffix_after_aggregation(source)
        }
    }
}

/// Apply request pagination after a Rust-side aggregation/transform has seen
/// its complete fetched input. The returned count describes the full
/// post-processed result, before this page is sliced.
fn paginate_post_processed_results(
    mut results: Vec<serde_json::Value>,
    offset: usize,
    limit: usize,
    preserve_display_metadata: bool,
) -> (Vec<serde_json::Value>, u64) {
    let metadata = preserve_display_metadata
        .then(|| {
            results
                .iter()
                .position(|row| row.get("_display_type").is_some())
                .map(|index| results.remove(index))
        })
        .flatten();
    let total_count = u64::try_from(results.len()).unwrap_or(u64::MAX);
    let mut page: Vec<_> = results.into_iter().skip(offset).take(limit).collect();
    if let Some(metadata) = metadata {
        page.insert(0, metadata);
    }
    (page, total_count)
}

impl SearchService {
    /// Kill an evaluator-owned set of exact ClickHouse query IDs in one
    /// cluster-aware round trip. Autonomous replay owns every ID up front, so
    /// timeout/error cleanup does not depend on local request tracking.
    ///
    /// Public for the detection engine only: pass IDs the caller itself issued.
    #[doc(hidden)]
    pub async fn cancel_exact_queries(
        &self,
        query_ids: &[String],
    ) -> Result<bool, SearchError> {
        if let Some(ref external) = self.external_executor {
            let res = external.cancel_queries(query_ids).await;
            for query_id in query_ids {
                self.query_tracker.unregister(query_id);
            }
            return res;
        }
        let Some(executor) = &self.ch_executor else {
            for query_id in query_ids {
                self.query_tracker.unregister(query_id);
            }
            tracing::warn!(
                "Exact query cancellation is unavailable for the PostgreSQL search backend"
            );
            return Ok(false);
        };
        // NAN-5723: replay kill sets grow with windows x companions; keep
        // each `KILL QUERY ... IN (...)` well inside `max_query_size`.
        const KILL_BATCH: usize = 256;
        let mut result = Ok(false);
        for batch in query_ids.chunks(KILL_BATCH) {
            match executor.cancel_queries(batch).await {
                Ok(killed) => {
                    if let Ok(any) = result.as_mut() {
                        *any |= killed;
                    }
                }
                Err(e) => {
                    if result.is_ok() {
                        result = Err(e);
                    }
                }
            }
        }
        for query_id in query_ids {
            self.query_tracker.unregister(query_id);
        }
        result
    }

    /// Cancel a running query by its request ID
    ///
    /// Stateless cancellation: the frontend request_id IS used as the ClickHouse
    /// query_id (see search() below), so we can issue KILL QUERY directly without
    /// needing to look up the mapping on the correct instance.
    ///
    /// NAN-1728 (H2): `KILL QUERY` is in fact **node-local** — it only kills
    /// queries initiated on the connected ClickHouse node, NOT global to the
    /// cluster as this comment previously (incorrectly) claimed. On a clustered
    /// deployment the cancel connection is load-balanced and can land on a
    /// different node than the search's initiator, so a node-local kill would
    /// no-op and the query would run on unstopped. `cancel_queries` therefore
    /// fans the kill out with `KILL QUERY ON CLUSTER` (and reads
    /// `clusterAllReplicas(system.processes)`) when clustered; on single-node it
    /// emits the exact pre-cluster node-local SQL.
    ///
    /// The local QueryTracker is still maintained for metrics/debugging but is not
    /// required for correctness.
    pub async fn cancel_query(&self, request_id: &str) -> Result<bool, SearchError> {
        if let Some(ref external) = self.external_executor {
            let cancelled = external.cancel_queries(&all_query_ids(request_id)).await?;
            self.query_tracker.unregister(request_id);
            return Ok(cancelled);
        }
        // Only ClickHouse supports query cancellation
        let ch_executor = match &self.ch_executor {
            Some(executor) => executor,
            None => {
                tracing::warn!("Query cancellation not supported for PostgreSQL backend");
                return Ok(false);
            }
        };

        // Issue KILL QUERY directly using the request_id as query_id.
        // This works regardless of which instance started the query.
        //
        // NAN-1428: one search fans out to the data query plus companion
        // queries (count / histogram / field-stats) carrying derived ids —
        // the companions are ~90% of the fan-out's I/O, so cancel must kill
        // all of them, not just the data query. Exact derived ids, never
        // LIKE patterns (client ids can contain %/_).
        let cancelled = ch_executor
            .cancel_queries(&all_query_ids(request_id))
            .await?;

        // Clean up local tracker if this instance happened to be tracking it
        self.query_tracker.unregister(request_id);

        if cancelled {
            tracing::info!("Cancelled query via KILL QUERY: request_id={}", request_id);
        } else {
            tracing::debug!(
                "No running query found for request_id: {} (may have already completed)",
                request_id
            );
        }

        Ok(cancelled)
    }

    // =========================================================================
    // Async Search Job Methods
    // =========================================================================

    /// Execute a search asynchronously, returning a job ID immediately
    ///
    /// The search runs in the background. Use get_job_status() to poll for
    /// completion and retrieve results.
    ///
    /// `scope` (NAN-1799): the caller's source-scope deny-set, enforced inside
    /// [`SearchService::search`]. REQUIRED — pass [`ScopeSet::unrestricted`]
    /// only for SYSTEM callers.
    pub async fn search_async(
        &self,
        request: SearchRequest,
        scope: &ScopeSet,
    ) -> Result<String, SearchError> {
        // Create job in store
        // NAN-2096: the execution scope is stamped on the job in the creating
        // write, so the poll path can re-decide visibility against the caller's
        // CURRENT scope instead of trusting submission-time authorization.
        let job_id = self
            .job_store
            .create(request.clone(), scope)
            .await
            .ok_or_else(|| {
                SearchError::SqlValidationError(
                    "Maximum concurrent async jobs limit reached. Try again later.".to_string(),
                )
            })?;

        // Generate ClickHouse query_id for this job
        let query_id = uuid::Uuid::now_v7().to_string();
        self.job_store.set_query_id(&job_id, query_id.clone()).await;

        // Clone what we need for the spawned task
        let mut service = self.clone();
        service.timechart_presentation = true;
        let job_id_clone = job_id.clone();
        let scope = scope.clone();

        // Modify request to use our query_id for progress tracking
        let mut request_with_id = request;
        request_with_id.request_id = Some(query_id);

        // Spawn background task to execute the search
        tokio::spawn(super::super::request_actor::inherit(crate::search::admission::without_wait_budget(async move {
            tracing::info!("Async job {} starting search execution", job_id_clone);

            // Execute the search (reuse existing search logic)
            let result = service.search(request_with_id, &scope).await;

            // Update job with result
            match result {
                Ok(response) => {
                    tracing::info!(
                        "Async job {} completed: {} results, {} histogram buckets",
                        job_id_clone,
                        response.results.len(),
                        response.histogram.as_ref().map(|h| h.len()).unwrap_or(0)
                    );
                    service.job_store.complete(&job_id_clone, response).await;
                }
                Err(e) => {
                    // NAN-5817: WARN for a query error, ERROR for an internal one.
                    crate::search::log_search_failure!(e, job_id = %job_id_clone, "Async search job failed");
                    // NAN-5161: the job error is shown to its owner; mask it
                    // like the batch path does.
                    service
                        .job_store
                        .fail(&job_id_clone, crate::search::client_error_message(&e))
                        .await;
                }
            }
        })));

        tracing::info!("Started async search job: {}", job_id);
        Ok(job_id)
    }

    /// Execute a search asynchronously with admission control.
    ///
    /// Creates a job in Queued state, then spawns a background task that:
    /// 1. Acquires an admission permit (may wait in queue)
    /// 2. Transitions job to Running
    /// 3. Executes the search with per-priority CH settings
    /// 4. Completes or fails the job
    /// 5. Drops the permit (freeing the slot for the next queued search)
    pub async fn search_async_with_admission(
        &self,
        request: SearchRequest,
        user_id: uuid::Uuid,
        priority: super::admission::QueryPriority,
        scope: &ScopeSet,
    ) -> Result<String, SearchError> {
        // Create job in Queued state. NAN-2096: stamp the execution scope in the
        // same write (see `search_async`).
        let job_id = self
            .job_store
            .create_queued(request.clone(), user_id, priority, scope)
            .await
            .ok_or_else(|| {
                SearchError::SqlValidationError(
                    "Maximum concurrent async jobs limit reached. Try again later.".to_string(),
                )
            })?;

        // Generate ClickHouse query_id for this job
        let query_id = uuid::Uuid::now_v7().to_string();
        self.job_store.set_query_id(&job_id, query_id.clone()).await;

        let mut service = self.clone();
        service.timechart_presentation = true;
        // Set per-query ClickHouse settings based on priority
        service.active_ch_settings = Some(service.ch_settings_for_priority(priority));
        let job_id_clone = job_id.clone();
        let scope = scope.clone();

        let mut request_with_id = request;
        request_with_id.request_id = Some(query_id);

        tokio::spawn(super::super::request_actor::inherit(crate::search::admission::without_wait_budget(async move {
            // Step 1: Acquire admission permit
            let admission_started = Instant::now();
            let _permit = if let Some(ref controller) = service.admission_controller {
                match controller.acquire(&job_id_clone, user_id, priority).await {
                    Ok(permit) => Some(permit),
                    Err(e) => {
                        tracing::warn!("Job {} admission denied: {}", job_id_clone, e);
                        service.job_store.fail(&job_id_clone, e.to_string()).await;
                        return;
                    }
                }
            } else {
                None
            };

            // Step 2: Transition to Running
            service.job_store.start(&job_id_clone).await;
            tracing::info!(
                "Async job {} starting search execution (priority={})",
                job_id_clone,
                priority
            );

            // Step 3: Execute search
            let queue_wait_ms = admission_started.elapsed().as_millis() as u64;
            // NAN-5277: the requesting user, for the per-user `| ai` cap.
            let result = super::super::request_actor::with_request_actor(
                user_id,
                service.search(request_with_id, &scope),
            )
            .await
            .map(|mut response| {
                response.queue_wait_ms = Some(queue_wait_ms);
                response
            });

            // Step 4: Complete or fail
            match result {
                Ok(response) => {
                    let result_count = response.results.len();
                    tracing::info!(
                        "Async job {} completed: {} results",
                        job_id_clone,
                        result_count,
                    );
                    service.job_store.complete(&job_id_clone, response).await;
                }
                Err(e) => {
                    // NAN-5817: WARN for a query error, ERROR for an internal one.
                    crate::search::log_search_failure!(e, job_id = %job_id_clone, "Async search job failed");
                    // NAN-5161: masked like the batch path (see above).
                    service
                        .job_store
                        .fail(&job_id_clone, crate::search::client_error_message(&e))
                        .await;
                }
            }
            // Step 5: _permit drops here, freeing the admission slot
        })));

        tracing::info!(
            "Created admission-controlled async search job: {} (user={}, priority={})",
            job_id,
            user_id,
            priority
        );
        Ok(job_id)
    }

    /// Execute a search synchronously, gated by the admission controller.
    ///
    /// NAN-701: Sibling of `search_async_with_admission` for callers that
    /// need the response inline (search handler sync path, dashboard panel
    /// queries) instead of a job_id to poll. Acquires an admission permit
    /// (waiting in queue if needed), runs `search`, and releases the permit
    /// on return via RAII drop.
    ///
    /// When `admission_controller` is `None` (e.g. tests, single-tenant
    /// deployments), behaves identically to `search`.
    pub async fn search_with_admission(
        &self,
        request: SearchRequest,
        user_id: uuid::Uuid,
        priority: super::admission::QueryPriority,
        scope: &ScopeSet,
    ) -> Result<SearchResponse, SearchError> {
        let admission_started = Instant::now();
        // NAN-709: lower-priority requests yield briefly before claiming a
        // slot. Without this, the initial admit burst when a dashboard fires
        // all panels simultaneously is a network-timing race — 1-2 Analytics
        // panels can sneak into the per-user cap alongside Interactive ones.
        // The delay (a few hundred ms, see `admit_delay`) gives Interactive
        // requests a deterministic head start so cheap panels render first.
        // Detection/NRT priorities bypass admission entirely and never reach
        // here.
        if let Some(delay) = priority.admit_delay_for_backend(self.has_external_executor()) {
            tokio::time::sleep(delay).await;
        }

        // No controller wired up → no gating, run directly. Preserves the
        // pre-NAN-701 behavior for code paths that haven't been migrated.
        let Some(controller) = self.admission_controller.clone() else {
            let mut service = self.clone();
            service.timechart_presentation = true;
            // NAN-5277: the requesting user, for the per-user `| ai` cap.
            let mut response = super::super::request_actor::with_request_actor(
                user_id,
                service.search(request, scope),
            )
            .await?;
            response.queue_wait_ms = Some(0);
            return Ok(response);
        };

        let job_id = uuid::Uuid::now_v7().to_string();
        let _permit = controller
            .acquire(&job_id, user_id, priority)
            .await
            .map_err(|e| SearchError::AdmissionDenied(e.to_string()))?;

        let mut service = self.clone();
        service.timechart_presentation = true;
        service.active_ch_settings = Some(service.ch_settings_for_priority(priority));
        // _permit drops at end of scope, freeing the slot.
        let queue_wait_ms = admission_started.elapsed().as_millis() as u64;
        // NAN-5277: the requesting user, for the per-user `| ai` cap.
        let mut response = super::super::request_actor::with_request_actor(
            user_id,
            service.search(request, scope),
        )
        .await?;
        response.queue_wait_ms = Some(queue_wait_ms);
        Ok(response)
    }

    /// Execute one durable background-job attempt (NAN-4915).
    ///
    /// Runs OUTSIDE the interactive admission controller on purpose (S6): the
    /// background worker pool owns its own concurrency bound, so background
    /// work never occupies an interactive slot. `settings` carries the
    /// background tier's ClickHouse limits (lower scheduler priority, the job
    /// time limit). The caller owns `request.request_id` — the attempt's stable
    /// ClickHouse query id — so it can KILL the attempt from any replica.
    pub(crate) async fn search_background_attempt(
        &self,
        request: SearchRequest,
        scope: &ScopeSet,
        settings: super::admission::ClickHouseQuerySettings,
        limits: crate::search::SearchExecutionLimits,
    ) -> Result<SearchResponse, SearchError> {
        // Codex P1-3: the byte guard (ClickHouse max_result_bytes + the
        // client-side streaming guard) bounds what one attempt can pull into
        // the search pod's heap; overflow surfaces as query_too_large.
        let mut service = self.clone().with_execution_limits(limits);
        service.timechart_presentation = true;
        service.allow_deep_scan = request.deep_scan.unwrap_or(false);
        let mut settings = settings;
        if let Some(ceiling) = service.query_memory_ceiling_bytes {
            settings.max_memory_usage_bytes = settings
                .max_memory_usage_bytes
                .map(|budget| budget.min(ceiling));
        } else {
            // No deployment ceiling: leave the ClickHouse user profile in
            // control, exactly like `to_ch_settings_with_memory_ceiling(None)`.
            settings.max_memory_usage_bytes = None;
        }
        service.active_ch_settings = Some(settings);
        service.search(request, scope).await
    }

    /// Get the status of an async search job
    ///
    /// Returns job status, progress (if running), results (if completed),
    /// or error (if failed). When queued, includes queue position and estimated wait.
    pub async fn get_job_status(
        &self,
        job_id: &str,
    ) -> Option<super::jobs::SearchJobStatusResponse> {
        // Get basic status from store
        let mut status = self.job_store.get_status(job_id).await?;

        tracing::debug!("Job {} status: {:?}", job_id, status.status);

        // If job is queued, populate queue position and estimated wait
        if status.status == super::jobs::SearchJobStatus::Queued {
            if let Some(ref controller) = self.admission_controller {
                if let Some(position) = controller.queue_position(job_id).await {
                    status.queue_position = Some(position);
                    // Estimate wait: ~5 seconds per position (rough heuristic)
                    status.estimated_wait_seconds = Some(position * 5);
                    self.job_store.set_queue_position(job_id, position).await;
                }
            }
        }

        // If job is running, fetch progress from ClickHouse
        if status.status == super::jobs::SearchJobStatus::Running {
            if let Some(query_id) = self.job_store.get_query_id(job_id).await {
                tracing::debug!("Fetching progress for query_id: {}", query_id);
                if let Some(progress) = self.get_query_progress(&query_id).await {
                    tracing::debug!(
                        "Got progress: {}% ({} of {} rows)",
                        progress.percent,
                        progress.rows_scanned,
                        progress.rows_total
                    );
                    status.progress = Some(progress);
                } else {
                    tracing::debug!("No progress found for query_id: {}", query_id);
                }
            } else {
                tracing::debug!("No query_id found for job: {}", job_id);
            }
        }

        Some(status)
    }

    /// Cancel an async search job
    ///
    /// Returns Ok(true) if the job was found and cancelled.
    /// Works for both queued and running jobs.
    /// Stateless: issues KILL QUERY directly using the job's query_id,
    /// so it works from any instance in an active/active deployment.
    pub async fn cancel_job(&self, job_id: &str) -> Result<bool, SearchError> {
        // Get the job to check status and get query_id
        let job = match self.job_store.get(job_id).await {
            Some(j) => j,
            None => return Ok(false),
        };

        // Cancel queued jobs by removing from admission queue
        if job.status == super::jobs::SearchJobStatus::Queued {
            if let Some(ref controller) = self.admission_controller {
                controller.cancel_queued(job_id).await;
            }
            self.job_store.cancel(job_id).await;
            tracing::info!("Cancelled queued search job: {}", job_id);
            return Ok(true);
        }

        // Only cancel if still running
        if job.status != super::jobs::SearchJobStatus::Running {
            return Ok(false);
        }

        // Kill the backend query — works from any instance.
        // NAN-1428: include the derived companion ids (count/hist/fstats).
        if let Some(ref external) = self.external_executor {
            let _ = external.cancel_queries(&all_query_ids(&job.query_id)).await;
        } else if let Some(ref executor) = self.ch_executor {
            let _ = executor.cancel_queries(&all_query_ids(&job.query_id)).await;
        }

        // Mark as cancelled in the (potentially Redis-backed) store
        self.job_store.cancel(job_id).await;

        tracing::info!("Cancelled async search job: {}", job_id);
        Ok(true)
    }

    /// Get query progress from ClickHouse system.processes
    pub(crate) async fn get_query_progress(
        &self,
        query_id: &str,
    ) -> Option<super::jobs::SearchJobProgress> {
        if self.external_executor.is_some() {
            return None;
        }
        let ch_executor = self.ch_executor.as_ref()?;

        match ch_executor.get_query_progress(query_id).await {
            Ok(progress) => progress,
            Err(e) => {
                tracing::debug!("Failed to get query progress: {}", e);
                None
            }
        }
    }

    /// Execute a piped query and return structured results
    ///
    /// `scope` (NAN-1799): the caller's source-scope deny-set (audit gate
    /// already unioned in by the handler). Enforced structurally on the query
    /// text BEFORE SQL generation and before any companion (histogram /
    /// count / field-stats / view builder) sees the query, so every derived
    /// scan carries the same exclusion. An empty deny-set leaves the query
    /// byte-identical (zero-restricted-sources back-compat).
    #[instrument(skip(self, scope), fields(query = %request.query))]
    pub async fn search(
        &self,
        request: SearchRequest,
        scope: &ScopeSet,
    ) -> Result<SearchResponse, SearchError> {
        // The profile the search resolves fields against (a leading
        // `dataset=` in the text selects it, as in `search_unrefined`).
        let dataset = crate::search::query_processing::resolve_dataset_selector(
            &request.query,
            request.dataset.as_deref(),
        )
        .map_or_else(|_| request.dataset.clone(), |(_, dataset)| dataset);
        let profile = self.dataset_profile(dataset.as_deref());
        self.search_unrefined(request, scope)
            .await
            .map_err(|e| super::suggest_native_field(e, profile.as_ref()))
    }

    async fn search_unrefined(
        &self,
        mut request: SearchRequest,
        scope: &ScopeSet,
    ) -> Result<SearchResponse, SearchError> {
        let start_time = Instant::now();
        // NAN-5612: a leading `dataset=<name>` in the text selects the dataset
        // (dashboard panels, saved searches, AI queries carry only text).
        let (selected_query, selected_dataset) =
            crate::search::query_processing::resolve_dataset_selector(&request.query, request.dataset.as_deref())?;
        request.query = selected_query;
        request.dataset = selected_dataset;

        // Read query safety limits (hot-reloadable from DB settings)
        let query_limits = self.query_limits.read().await.clone();

        // Generate query_id for cancellation support
        // Use request_id if provided (from frontend), otherwise generate a new UUID
        let query_id = request
            .request_id
            .clone()
            .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());

        // Register with tracker for cancellation support (if request_id was provided)
        // Note: We don't unregister on error - stale entries are harmless since cancel_query
        // checks ClickHouse directly if the query is still running
        if request.request_id.is_some() {
            self.query_tracker
                .register(request.request_id.clone().unwrap(), query_id.clone());
        }

        // Validate time range
        request.time_range.validate()?;

        // Extract time modifiers (earliest=-24h, latest=now, etc.) and clean the query
        let (cleaned_query, earliest_bound, latest_bound) = extract_time_bounds(&request.query)?;

        // Pluggable external executor fast-path (e.g., stateless NanoOcsfBackend):
        // enforce dataset permission, time-bound validation, and AI command policy
        // before handing the normalized request and caller ScopeSet directly to the
        // external backend without touching ClickHouse.
        if let Some(ref external_executor) = self.external_executor {
            let req_id_for_cleanup = request.request_id.clone();
            let result = async {
                super::check_dataset_access(scope, request.dataset.as_deref(), &cleaned_query)?;
                let adjusted_time_range =
                    super::apply_time_bounds(&request.time_range, earliest_bound, latest_bound)?;
                let normalized_query = if cleaned_query.trim().is_empty() {
                    "*".to_string()
                } else {
                    cleaned_query
                };
                match parse_query(&normalized_query) {
                    Ok(parsed) => {
                        crate::search::ai_command_policy::enforce(
                            &request.query,
                            &parsed,
                            query_limits.ai_allowed_commands(),
                            "search",
                        )?;
                    }
                    Err(e)
                        if crate::search::ai_command_policy::current_search_origin()
                            == crate::search::ai_command_policy::SearchOrigin::Ai =>
                    {
                        return Err(convert_parse_error(e));
                    }
                    Err(_) => {}
                }
                request.query = normalized_query;
                request.time_range = adjusted_time_range;
                if !self.allow_deep_scan {
                    request.deep_scan = None;
                }
                if let Some(limits) = self.active_execution_limits {
                    let cap = usize::try_from(limits.max_result_rows).unwrap_or(usize::MAX);
                    request.limit = Some(request.limit.map_or(cap, |l| l.min(cap)));
                }
                external_executor.execute_search(request, scope).await
            }
            .await;
            if let Some(ref req_id) = req_id_for_cleanup {
                self.query_tracker.unregister(req_id);
            }
            return result;
        }

        // NAN-6510: deep_scan ONLY activates on durable background search jobs
        // (`self.allow_deep_scan` is set exclusively in `search_background_attempt`).
        let deep_scan =
            super::deep_scan::deep_scan_active(request.deep_scan, self.allow_deep_scan);

        // NAN-1799: inject the caller's source-scope exclusion into the query
        // TEXT before anything downstream touches it — the parse below, SQL
        // generation, the histogram companion, the prevalence-join path and
        // the cloud view builder all derive from `cleaned_query`, so a single
        // injection here gates every scan this search fans out to. Empty
        // deny-set returns the text unchanged (byte-identical).
        // NAN-5612: the dataset permission check rides the same gate.
        let cleaned_query = crate::search::query_processing::enforce_viewer_scope(
            &cleaned_query,
            request.dataset.as_deref(),
            scope,
        )?;

        // Adjust time range based on modifiers (NAN-4288: one side each; an
        // empty result is a 400, not an inverted window).
        let adjusted_time_range =
            super::apply_time_bounds(&request.time_range, earliest_bound, latest_bound)?;

        // Parse the cleaned query
        let mut query = match parse_query(&cleaned_query) {
            Ok(q) => q,
            Err(e) => return Err(convert_parse_error(e)),
        };
        // NAN-5437: an AI-written search may not use a command that reaches
        // outside nano or writes. Checked before anything below runs.
        crate::search::ai_command_policy::enforce(
            &request.query,
            &query,
            query_limits.ai_allowed_commands(),
            "search",
        )?;
        // NAN-3385: resolve `timechart bins=N` against the effective window so
        // every later reader (histogram, presentation wrapper) sees the real span.
        crate::query::resolve_timechart_bins(
            &mut query,
            &crate::query::TimeRange { start: adjusted_time_range.start, end: adjusted_time_range.end },
        );

        // NAN-1581 Phase 6: pre-resolve `ioc in lookup("table")` sources to
        // concrete indicator values BEFORE SQL generation. This is backend-
        // agnostic (works whether lookups are PG- or CH-backed) and keeps the
        // SQL generator unaware of lookup tables — once substituted, the existing
        // OCSF/UDM-aware observable matchset handles column resolution. An unknown
        // lookup errors here (clear 400); an empty lookup yields a never-match
        // term plus a warning surfaced in the response below.
        // A `… | retro` query short-circuits to a marker below and resolves its
        // lookup/feed sources inside `build_retro_view` (which re-parses the raw
        // query). Skip pre-resolution here so the retro marker keeps the lookup
        // source visible and we don't resolve twice.
        let is_retro_query =
            matches!(get_semantic_terminal_command(&query), Some(Command::Retro { .. }));
        let mut ioc_lookup_warnings: Vec<String> = Vec::new();
        if !is_retro_query && ioc_lookup_resolve::query_has_ioc_lookup(&query) {
            ioc_lookup_resolve::resolve_ioc_lookup_sources(
                &mut query,
                self.lookup_service.as_ref(),
                &mut ioc_lookup_warnings,
            )
            .await?;
        }

        // NAN-1354: input-side field-name validation (defense-in-depth behind
        // codegen escaping). Reject malformed / typo'd field references early.
        // NAN-1557: validate against the active DATASET's profile — spans/metrics
        // carry their own field universe (`duration_ns`/`span_name`/`span_kind`/
        // `value`/… are real columns there), so a legitimate span/metric field is
        // not 400'd as a typo against the UDM/logs schema. Logs keep the tenant
        // profile (unchanged).
        // NAN-1559: this per-query profile also scopes the field-stats companion's
        // column enumeration below — the companion wraps the DATASET's base SQL
        // (`otel_spans`/`otel_metrics`), so it must enumerate that dataset's
        // columns, not `self.active_profile`'s UDM/logs set (else ClickHouse 47:
        // `Unknown expression identifier 'action'`).
        let query_profile = self.dataset_profile(request.dataset.as_deref());
        validate_query_field_names(&query, query_profile.as_ref())?;

        // NAN-806: a bare `… | stats count by x` runs aggregation over the full
        // event set but the executor's outer `LIMIT N` would trim the GROUP BY
        // result in ClickHouse hash-bucket order — analysts would see a random
        // slice of groups instead of the largest ones. Inject an implicit
        // `| sort -<first-numeric-agg>` after the trailing stats/chart so the
        // outer LIMIT keeps the actual top-N.
        let (query, auto_sort_decision) = apply_auto_sort(query);

        // Determine the display type once, up front — it gates the histogram
        // companion below (NAN-1429) and is reported in the response.
        let display_type = determine_display_type(&query);

        // Validate the dataset selector up front: reject unknown dataset names
        // instead of silently falling back to `Logs`.
        let request_dataset = crate::query::Dataset::parse_optional(request.dataset.as_deref())
            .map_err(|e| SearchError::SqlValidationError(e.to_string()))?;

        // Pre-execution guardrail against unbounded memory (OOM). NAN-5635:
        // cost-based — spillable shapes run, and eventstats/streamstats,
        // dedup, transaction and anomaly on an unfiltered search run when a
        // row estimate over this window fits the install's memory budget.
        self.admit_oom_risks(
            &query,
            &adjusted_time_range,
            request_dataset,
            &query_id,
            scope,
        )
        .await
        .map_err(SearchError::SqlValidationError)?;

        // NAN-4944 / NAN-3106: a terminal timechart is a complete bounded
        // analyst presentation, not the storage-shaped long-form aggregation.
        // Fetch the full bounded series set, rank/fold OTHER, pivot, and apply
        // `cont` before caller pagination can truncate it. Internal callers
        // deliberately retain canonical long rows.
        if self.timechart_presentation {
            if let Query::Piped {
                source,
                command:
                    Command::Timechart {
                        span,
                        aggregations,
                        split_by,
                        limit,
                        useother,
                        cont,
                        ..
                    },
            } = &query
            {
                let mut chart_request = request.clone();
                chart_request.time_range = adjusted_time_range.clone();
                return self
                    .complete_timechart(
                        chart_request,
                        source,
                        *span,
                        aggregations,
                        split_by,
                        *limit,
                        *useother,
                        *cont,
                        scope,
                    )
                    .await;
            }
        }

        // ── Command-page short-circuit (NAN-1560) ─────────────────────────
        // `| service|trace|metric|services` are PAGE directives, not data
        // transforms. The entity is carried in the AST itself, so we emit a
        // synthetic single-row marker and let the frontend reuse the curated
        // ServiceDetail / TraceWaterfall / MetricsExplorer / ServicesTab
        // components. NO ClickHouse scan, NO count companion, NO histogram, NO
        // field stats — mirrors the asset fast-path early-return below.
        //
        // Placement is load-bearing: this MUST sit after the OOM guard but
        // BEFORE any extraction / limit / count fan-out, or these pages
        // silently scan logs (the count companion is NOT display-type-gated).
        if is_command_page_marker(display_type) {
            let mut retro_warnings: Option<Vec<QueryWarningOutput>> = None;
            let mut retro_truncated = false;
            let mut retro_total: u64 = 1;
            let mut marker = match get_semantic_terminal_command(&query) {
                Some(Command::Services) => serde_json::json!({
                    "_display_type": "services",
                }),
                Some(Command::Service { name }) => serde_json::json!({
                    "_display_type": "service",
                    "_service": name,
                }),
                Some(Command::Trace { trace_id }) => serde_json::json!({
                    "_display_type": "trace",
                    "_trace_id": trace_id,
                }),
                Some(Command::Metric { name, service }) => serde_json::json!({
                    "_display_type": "metric",
                    "_metric": name,
                    // Empty string ⇒ unscoped explorer (frontend treats "" as None).
                    "_metric_service": service.clone().unwrap_or_default(),
                }),
                // NAN-1580: `ioc=… | retro` — the marker carries the parsed retro
                // request so the frontend fetches the rollup from the companion
                // `/api/search/retro` endpoint. NO log scan here (the heavy
                // aggregation is the companion's job — mirrors the cloud/asset
                // marker pattern).
                Some(Command::Retro { .. }) => match super::retro::extract_retro_plan(&query) {
                    Some(plan) => super::retro::build_retro_marker(&plan),
                    // `retro` without a feeding `ioc` term — surface guidance.
                    None => {
                        return Err(SearchError::SqlValidationError(
                            "`retro` needs a leading `ioc` term — e.g. \
                             `ioc=\"1.2.3.4\" | retro` or `ioc in threatfox(\"apt29\") | \
                             retro by asset`."
                                .to_string(),
                        ));
                    }
                },
                // determine_display_type guarantees one of the above; defensive.
                _ => serde_json::json!({ "_display_type": "events" }),
            };

            // NAN-6510: on opt-in async deep_scan jobs for `| retro`, compute the full
            // RetroResponse with lifted ceilings and embed `_retro_response` onto the
            // marker row so RetroView hydrates seamlessly without re-hitting the capped
            // interactive `/api/search/retro` route.
            if deep_scan && display_type == DisplayType::Retro {
                let axis = marker
                    .get("_retro_axis")
                    .and_then(|v| v.as_str())
                    .unwrap_or("indicator")
                    .to_string();
                let retro_req = crate::search::RetroRequest {
                    query: cleaned_query.clone(),
                    time_range: adjusted_time_range.clone(),
                    axis,
                    offset: Some(0),
                    limit: Some(500),
                    sort: None,
                };
                let retro_resp = self
                    .build_retro_view_with_caps(retro_req, scope, true)
                    .await?;
                retro_warnings = retro_resp.warnings.clone();
                retro_truncated = retro_resp.partial.unwrap_or(false)
                    || retro_resp.rows_truncated.unwrap_or(false)
                    || retro_resp.indicators_truncated.unwrap_or(false)
                    || crate::search::compute_truncated_from_warnings(retro_warnings.as_deref());
                retro_total = retro_resp
                    .indicator
                    .as_ref()
                    .map(|i| i.hits)
                    .or(retro_resp.total_indicators)
                    .or_else(|| retro_resp.pivot_rows.as_ref().map(|r| r.len() as u64))
                    .unwrap_or(1)
                    .max(1);
                if let Ok(val) = serde_json::to_value(&retro_resp) {
                    if let Some(obj) = marker.as_object_mut() {
                        obj.insert("_retro_response".to_string(), val);
                    }
                }
            }

            let execution_time_ms = start_time.elapsed().as_millis() as u64;
            if let Some(ref req_id) = request.request_id {
                self.query_tracker.unregister(req_id);
            }
            return Ok(SearchResponse {
                results: vec![marker],
                total_count: retro_total,
                execution_time_ms,
                server_wall_ms: None,
                queue_wait_ms: None,
                fields: Vec::new(),
                generated_sql: None,
                histogram: None,
                warnings: retro_warnings,
                cost_score: None,
                display_type: Some(display_type),
                column_order: None,
                truncated: retro_truncated,
                deep_scan: deep_scan.then_some(true),
            });
        }

        // Extract lookup commands for post-processing
        let lookup_commands = extract_lookup_commands(&query);

        // NAN-1389: pre-validate lookup table existence so a typo'd or missing
        // `| lookup <table>` surfaces as an actionable 400 naming the table
        // (and listing the available ones) instead of a masked failure.
        if !lookup_commands.is_empty() {
            validate_lookup_tables(&lookup_commands, self.lookup_service.as_ref()).await?;
        }

        // Extract inputlookup commands for URL-based enrichment
        let inputlookup_commands = extract_inputlookup_commands(&query);

        // NAN-4933: `| lookup` is a Nano-side execution boundary like
        // inputlookup — the commands after it must see the enrichment, so the
        // query is cut there and the suffix replays after the lookups.
        let lookup_boundary =
            crate::search::query_processing::lookup_boundary_plan(&query)
                .map_err(SearchError::SqlValidationError)?;

        // Extract commands that come after inputlookup (need post-processing)
        let post_inputlookup_commands = if lookup_boundary {
            crate::search::query_processing::extract_post_enrichment_commands(&query)
        } else {
            extract_post_inputlookup_commands(&query)
        };
        let has_inputlookup = !inputlookup_commands.is_empty();
        // NAN-5634: a missing internal table (`| inputlookup <name>`) is a
        // clean 400 BEFORE anything scans, like `| lookup` (NAN-1389). It used
        // to surface only after the full event fetch below.
        if let Some(inputlookup_service) = self.inputlookup_service.as_ref() {
            for cmd in inputlookup_commands.iter().filter(|cmd| cmd.key_field.is_none()) {
                inputlookup_service
                    .ensure_internal_table(&cmd.url.template)
                    .await
                    .map_err(|e| SearchError::SqlValidationError(e.to_string()))?;
            }
        }
        // NAN-5634: the first inputlookup in data-source mode (no `key=`)
        // REPLACES the rows with the table's / feed's rows, so the event fetch
        // in front of it is thrown away. Skip it: `| inputlookup t | stats …`
        // scanned up to the full result limit of events for nothing.
        // Only with an inputlookup service wired: without one the enrichment
        // step hands the events back unchanged, so they must still be fetched.
        let inputlookup_replaces_rows = self.inputlookup_service.is_some()
            && inputlookup_commands
                .first()
                .is_some_and(|cmd| cmd.key_field.is_none());

        // Extract prevalence commands for post-processing
        let prevalence_commands = extract_prevalence_commands(&query);

        // P2 (audit): validate EVERY prevalence command's window up front —
        // before the JOIN-vs-fallback dispatch and the prevalence-service check
        // below. The JOIN path only reads the first command's window and the
        // fallback early-returns when no service is wired, so a later command's
        // `window=1h` (e.g. `… | prevalence enrich=true | prevalence host_count < 5
        // window=1h`) would otherwise slip past one of those paths. Rejecting
        // here makes the `window=1h` contract path-independent (1h isn't
        // meaningful — the prevalence dicts refresh every 5–10min).
        for cmd in &prevalence_commands {
            ast_to_prevalence_time_window(cmd.time_window.as_ref())?;
        }

        // Extract commands that come after prevalence enrichment
        let post_prevalence = extract_post_prevalence_commands(&query);

        // Check if we can use JOIN-based prevalence filtering (ClickHouse only)
        // This is more efficient than post-processing for large datasets.
        //
        // NAN-701: Previously also required `has_prevalence_field_filter` —
        // i.e. the JOIN path only engaged when the user had a `WHERE` on a
        // prevalence field like `host_count`. Pure-enrich queries (sort by
        // host_count + head, no WHERE) silently fell through to the slow
        // post-processing path. With dict-based enrichment now handling both
        // paths, JOIN is strictly cheaper for any `enrich=true` query, so the
        // field-filter gate is dropped.
        let is_clickhouse = self.backend == SearchBackend::ClickHouse;
        let has_prevalence_svc = self.prevalence_service.is_some();
        let has_prevalence_cmds = !prevalence_commands.is_empty();
        let has_enrich = prevalence_commands.iter().any(|cmd| cmd.enrich);
        // NAN-2219: prevalence rows are DERIVED ARTIFACTS, so this reads the
        // scope's per-source RBAC half, not its row-filter half. The log rows
        // this query returns are still filtered by the full row-filter deny set
        // (injected into the query TEXT above), audit gate included — only the
        // `_prevalence` host-counts attached to them come from the artifact
        // half. Reading the row-filter half here made every caller without
        // `audit:view` take the source-attributed residual path over tables
        // migration 170 never backfilled, so `| prevalence` reported every
        // artifact as rare and first-seen-now.
        let prevalence_scope = crate::auth::ArtifactScope::from_scope(scope);

        // Check if there's aggregation (stats, timechart, etc.) before prevalence
        // If so, we can't use JOIN-based prevalence because the result structure is different
        let has_aggregation_before = has_aggregation_before_prevalence(&query);

        // Check if post-prevalence commands are safe for JOIN optimization.
        // Only simple commands (where, sort, head, tail, table, fields, dedup, rename) are safe.
        // Complex commands (stats, eval, rex, lookup, etc.) create new fields that won't exist
        // in the JOIN query, causing "identifier cannot be resolved" errors.
        let safe_post_commands =
            has_only_simple_post_prevalence_commands(&post_prevalence.commands);

        tracing::debug!(
            "Prevalence JOIN check: clickhouse={}, prevalence_svc={}, prevalence_cmds={}, enrich={}, has_aggregation_before={}, safe_post_commands={}",
            is_clickhouse, has_prevalence_svc, has_prevalence_cmds, has_enrich, has_aggregation_before, safe_post_commands
        );
        tracing::debug!(
            "Post-prevalence commands count: {}",
            post_prevalence.commands.len()
        );
        tracing::debug!("Post-prevalence commands: {:?}", post_prevalence.commands);
        tracing::debug!("Prevalence commands: {:?}", prevalence_commands);

        // NAN-1694: ONE shared routing decision — the execute path and the explain
        // path both call `prevalence_join_applies` so "Inspect SQL" can never render a
        // shape that no longer executes. (Empty prevalence_commands returns false, so
        // this subsumes the old `has_prevalence_cmds` term.)
        let use_prevalence_join = crate::search::query_processing::command_extraction::prevalence_join_applies(
            &query,
            &prevalence_commands,
            &post_prevalence.commands,
            is_clickhouse,
            has_prevalence_svc,
        )
            // The dictionary-backed JOIN has no source dimension. Restricted
            // viewers must take the residual path, whose source-attributed
            // repository query filters contributors before aggregation.
            && prevalence_scope.is_unrestricted()
            // NAN-1798 P2: the pushdown builds its base scan from the tenant
            // LOGS generator, sync and without the per-request risk config —
            // on a `dataset=risk` request it would scan raw logs instead of
            // the derived grain, and a `[dataset=risk …]` bracket would render
            // with default decay/cleared values. Any risk-touching query takes
            // the post-processing prevalence path instead (correct results;
            // only the pushdown optimization is skipped). The explain path
            // applies the SAME condition so "Inspect SQL" matches execution.
            && !super::touches_risk_dataset(request.dataset.as_deref(), &request.query)
            // NAN-5612: likewise for the derived signals source (the pushdown's
            // base scan is the tenant logs generator).
            && !super::touches_signals_dataset(request.dataset.as_deref(), &request.query);

        // NAN-1798 P2: prevalence is a logs-artifact concept (hash/domain/ip
        // host-counts). The derived risk grain has no artifact columns, so the
        // post-processing fallback would silently pass every entity through
        // the filter and decorate nothing — reject loudly instead.
        if !prevalence_commands.is_empty()
            && request_dataset == crate::query::Dataset::Signals
        {
            // NAN-5612: the detections grain has no artifact columns either.
            return Err(SearchError::PrevalenceError(
                "prevalence operates on log artifacts (hashes, domains, IPs) and is not supported \
                 on dataset=signals. Search the matched events instead."
                    .to_string(),
            ));
        }
        if !prevalence_commands.is_empty()
            && request_dataset == crate::query::Dataset::Risk
        {
            return Err(SearchError::PrevalenceError(
                "prevalence operates on log artifacts (hashes, domains, IPs) and is not                  supported on dataset=risk. Query the findings stream instead, e.g.                  `source_type=findings | prevalence ...`"
                    .to_string(),
            ));
        }

        // Check if this is a tree visualization query BEFORE setting limit
        // Tree queries need ALL events to properly build parent-child relationships
        let tree_command = extract_tree_command(&query);
        let is_tree_query = tree_command.is_some();

        // Check if this is an asset view query
        // Asset queries need events to build identity resolution and activity aggregation
        let asset_command = extract_asset_command(&query);
        let is_asset_query = asset_command.is_some();

        // Check if this is a baseline query (NAN-1868). Like asset, the initial
        // fetch is a throwaway (entity detection); build_baseline_view re-queries.
        let baseline_command = extract_baseline_command(&query);
        let is_baseline_query = baseline_command.is_some();

        // Check if this is a cloud investigation query
        // Cloud queries re-query ClickHouse for facets, resources, and paginated events
        let cloud_command = extract_cloud_command(&query);
        let is_cloud_query = cloud_command.is_some();
        if is_cloud_query {
            super::cloud_view_is_last(&query)?;
        }

        // Check if this is a funnel query — captured early so post-processing
        // can convert the `_droppers_<field>` sample arrays emitted by
        // generate_funnel_sql into top-K dropper attribution.
        let funnel_command = extract_funnel_command(&query);

        // Check if this is a lateral movement query
        let lateral_command = extract_lateral_command(&query);
        let post_lateral_commands = extract_post_lateral_commands(&query);
        let is_lateral_query = lateral_command.is_some();

        // Check if this is an AI pipe query
        // AI queries send results to an LLM for inline classification
        let ai_command = extract_ai_command(&query);
        let post_ai_commands = extract_post_ai_commands(&query);
        let has_ai = ai_command.is_some();

        // Check if query has aggregations (stats, timechart, top, rare, etc.)
        // Aggregations need all data to produce correct results
        let is_aggregation_query = query_has_aggregation(&query);

        // Check if query has prevalence filtering commands - these need all data for proper filtering
        // Enrich-only prevalence (no conditions) just decorates existing results, so normal limits apply
        let has_prevalence_filtering = prevalence_commands
            .iter()
            .any(|cmd| !cmd.conditions.is_empty());

        // Apply limit and offset
        // For queries that transform/aggregate data, use higher limits since they need more events.
        // Only simple event listing queries should use pagination limits.
        // - Tree: needs events for parent-child relationship building (but cap at 10k for performance)
        // - Asset: needs events for identity resolution and activity aggregation (cap at 100k)
        // - Stats/Timechart/Top/Rare: needs all events for accurate counts
        // - Prevalence: needs all events to properly filter by prevalence scores
        let page_limit = request
            .limit
            .unwrap_or(self.config.default_limit)
            .min(self.config.max_limit);
        let limit = if is_tree_query {
            // Tree visualizations cap at 10k events - more than this makes the tree unusable anyway
            // and causes performance issues with tree building algorithm
            10_000
        } else if is_asset_query || is_cloud_query || is_lateral_query || is_baseline_query {
            // Asset/cloud/lateral initial fetch is only used for identifier detection (first 10 rows).
            // build_*_view re-queries ClickHouse for the actual data.
            10
        } else if is_aggregation_query {
            // This is an input-fetch cap only when aggregation is deferred to
            // Rust post-processing. SQL aggregations replace it with
            // `page_limit` below, after `query_for_sql` is known.
            1_000_000
        } else if has_prevalence_filtering && !use_prevalence_join {
            // NAN-1691: residual in-memory prevalence filter (aggregation-before,
            // first_seen conditions, or non-ClickHouse backend). Filtering happens in
            // Rust AFTER the fetch, so a small limit truncates the candidate set — but
            // 1M full-width rows OOM the 2Gi pod. Fetch a bounded superset and flag the
            // result approximate downstream.
            IN_MEMORY_PREVALENCE_FETCH_CAP
        } else if has_prevalence_filtering {
            // NAN-1691: filter pushed into SQL (use_prevalence_join) — the JOIN wrapper
            // returns only the already-rare set and the executor paginates it. Use the
            // normal page limit, honoring the user's `| head N` / request.limit, instead
            // of materializing 1M rows.
            page_limit
        } else {
            page_limit
        };
        let offset = request.offset.unwrap_or(0);

        // For raw event queries, cap offset so users can't page past max_limit.
        // Aggregation queries are uncapped since they process all events and return
        // a manageable number of grouped rows.
        let is_raw_event_query = !is_aggregation_query
            && !is_tree_query
            && !is_asset_query
            && !is_baseline_query
            && !is_cloud_query
            && !is_lateral_query
            && !has_prevalence_filtering;
        let offset = if is_raw_event_query && offset >= self.config.max_limit {
            self.config.max_limit.saturating_sub(limit)
        } else {
            offset
        };

        let time_range = TimeRange::new(adjusted_time_range.start, adjusted_time_range.end);

        // NAN-2022: asset/cloud/baseline cap their search window (heavy per-window
        // aggregation). Rather than hard-reject an over-wide range with a 400 mid-hunt,
        // clamp end-anchored to the cap (keep the most recent slice) and surface a
        // warning naming the window actually analyzed. The clamped range flows into the
        // initial fetch and the view builders below, so their internal caps never trip.
        // The explain path is untouched (no execution guard there); non-capped queries
        // fall through byte-identically.
        let (time_range, window_clamp_warning) = if is_asset_query {
            let max_h = super::deep_scan::asset_view_max_hours(deep_scan);
            super::window_clamp::clamp_with_warning_mode(
                &time_range,
                chrono::Duration::hours(max_h),
                "asset",
                &format!("{}h", max_h),
                deep_scan,
            )
        } else if is_cloud_query {
            let max_h = super::deep_scan::cloud_view_max_hours(deep_scan);
            super::window_clamp::clamp_with_warning_mode(
                &time_range,
                chrono::Duration::hours(max_h),
                "cloud",
                &format!("{}h", max_h),
                deep_scan,
            )
        } else if is_baseline_query {
            let max_d = super::deep_scan::baseline_current_max_days(deep_scan);
            super::window_clamp::clamp_with_warning_mode(
                &time_range,
                chrono::Duration::days(max_d),
                "baseline",
                &format!("{}d", max_d),
                deep_scan,
            )
        } else {
            (time_range, None)
        };

        // Fast path: if this is an asset query and the identifier is directly in the search
        // expression (e.g. `src_host="workstation03" | asset`), skip the initial SQL query
        // entirely and call build_asset_view directly with the pre-extracted identifier.
        if let Some(ref asset_info) = asset_command {
            if let Some(pre_id) = extract_asset_identifier_from_query(&query, asset_info) {
                tracing::info!(
                    "Asset fast path: extracted identifier {}={} from query AST, skipping initial search",
                    pre_id.0, pre_id.1
                );
                let results = self
                    .build_asset_view(Vec::new(), asset_info, &time_range, Some(pre_id), scope)
                    .await?;
                let execution_time_ms = start_time.elapsed().as_millis() as u64;
                let column_order = get_column_order(&query);

                if let Some(ref req_id) = request.request_id {
                    self.query_tracker.unregister(req_id);
                }

                // Asset view is a single result containing nested _asset_pagination with the real count
                let total_count = asset_view_total_count(&results).unwrap_or(1);
                let warnings = window_clamp_warning.map(|w| vec![w]);
                let truncated = crate::search::compute_truncated_from_warnings(warnings.as_deref());
                return Ok(SearchResponse {
                    results,
                    total_count,
                    execution_time_ms,
                    server_wall_ms: None,
                    queue_wait_ms: None,
                    fields: Vec::new(),
                    generated_sql: None,
                    histogram: None,
                    // NAN-2022: surface the window-clamp warning on the asset fast path too.
                    warnings,
                    cost_score: None,
                    display_type: Some(display_type),
                    column_order,
                    truncated,
                    deep_scan: deep_scan.then_some(true),
                });
            }
        }

        // Use JOIN-based approach for prevalence filtering when possible
        if use_prevalence_join {
            tracing::debug!("Using JOIN-based prevalence filtering for efficiency");
            return self
                .search_with_prevalence_join(
                    &query,
                    &prevalence_commands,
                    &post_prevalence.commands,
                    &lookup_commands,
                    &inputlookup_commands,
                    &post_inputlookup_commands,
                    &time_range,
                    &request,
                    &cleaned_query,
                    &adjusted_time_range,
                    limit,
                    offset,
                    start_time,
                    &auto_sort_decision,
                    scope,
                )
                .await;
        }

        // Strip commands that need post-processing from the query for SQL generation
        // This includes: post-prevalence commands and inputlookup + post-inputlookup commands
        let query_for_sql = {
            let mut q = query.clone();

            // Strip prevalence and post-prevalence commands from SQL generation
            // Prevalence is handled entirely in Rust post-processing (enrichment/filtering),
            // so the SQL generator's no-op `SELECT * FROM source` wrapper is unnecessary
            if has_prevalence_cmds {
                tracing::debug!("Stripping prevalence command and {} post-prevalence commands for post-processing",
                    post_prevalence.commands.len());
                q = strip_prevalence_and_after(&q);
            }

            // Strip inputlookup and post-inputlookup commands if any
            if has_inputlookup {
                tracing::debug!(
                    "Found {} inputlookup commands and {} post-inputlookup commands",
                    inputlookup_commands.len(),
                    post_inputlookup_commands.len()
                );
                q = strip_inputlookup_and_after(&q);
            }
            if lookup_boundary {
                q = crate::search::query_processing::strip_enrichment_and_after(&q);
            }

            // Strip lateral and post-lateral commands if any (movement tracing happens in post-processing)
            if is_lateral_query {
                q = strip_lateral_and_after(&q);
            }

            // Strip ai and post-ai commands if any (LLM enrichment happens in post-processing)
            if has_ai {
                q = strip_ai_and_after(&q);
            }

            q
        };

        // NAN-1848: the rows ClickHouse returns are grouped buckets keyed by the
        // `by` fields, so the executor must not prune those keys when empty — an
        // empty bucket would arrive as a bare `{"count": N}` that reads as a grand
        // total, and a grouping field that exists nowhere yields exactly one such
        // bucket. Decided from `query_for_sql`, NOT the original query: when
        // prevalence/inputlookup/lateral/AI post-processing strips the aggregation
        // out of the SQL, ClickHouse really does return raw events, and those must
        // keep their pruning or a 1M-row fetch arrives with every empty UDM column.
        let grouped_output = query_produces_grouped_rows(&query_for_sql);
        // NAN-2344: a caller limit on a SQL aggregation pages the rows/groups
        // the aggregation PRODUCES; it must never become a LIMIT on the SQL
        // feeding that aggregation. Aggregations stripped for Rust-side
        // processing retain the large input fetch above.
        let sql_has_aggregation = query_has_aggregation(&query_for_sql);
        let sql_aggregation_has_rust_suffix =
            sql_has_aggregation && has_rust_only_suffix_after_aggregation(&query);
        let aggregation_deferred_to_rust = is_aggregation_query && !sql_has_aggregation;
        let sql_limit_plan = sql_limit_plan(
            is_raw_event_query,
            sql_has_aggregation,
            sql_aggregation_has_rust_suffix,
            aggregation_deferred_to_rust,
            limit,
            page_limit,
            offset,
        );

        // `request_dataset` was validated up front (above). Shared by the
        // SQL-gen block, the histogram spawn, and the field-stats gate below.

        // NAN-1798 P2: resolve the cached decay-factor + cleared-boundary config
        // whenever this request can reach the derived risk dataset — either
        // directly (`dataset=risk`) or through a `[dataset=risk …]` subsearch
        // bracket (cheap textual pre-filter; a false positive only attaches an
        // unused, output-neutral config). Resolved OUTSIDE the sync SQL-gen
        // block; served from the provider's 60s cache on the hot path. This is
        // what makes `dataset=risk` scores equal the Risk page / leaderboard:
        // the generator inlines the SAME values the enterprise repository binds.
        let risk_config = if super::touches_risk_dataset(request.dataset.as_deref(), &request.query)
        {
            Some(self.risk_query_config.resolve_for_scope(scope).await)
        } else {
            None
        };

        // Generate SQL
        let (sql, bounded_count_sql) = {
            use crate::query::QueryOptions;
            let options = QueryOptions {
                use_cache: request.use_cache,
                table_view: request.table_view,
                // Raw event queries are paginated by the executor, which
                // injects LIMIT/OFFSET itself. Baking the page-size limit into
                // the SQL here made that injection a silent no-op (page N
                // re-served page 1's rows) and capped the count companion's
                // total_count at the page size (NAN-1410). SQL aggregation
                // pagination is likewise executor-owned: its outer wrapper
                // applies request.limit only after GROUP BY/window processing.
                // Tree/asset/prevalence and Rust-side transformations retain
                // their explicit input caps.
                limit: sql_limit_plan.generator_limit,
                unordered: false,
                omit_settings: false,
            };
            // Apply current query safety limits to the SQL generator.
            // NAN-2009 (F20/F21) / NAN-5793 review: resolve_identity's ASOF
            // join to identity_observations is a SEPARATE dataset the nPL-text
            // gate (enforce_source_scope) does not cover; the generator carries
            // the caller's deny-set so its build side is filtered.
            let mut ch_gen = self
                .sql_generator(crate::query::GeneratorScope::viewer(scope))
                .with_max_group_array_size(query_limits.max_group_array_size as usize)
                .with_max_mvexpand_rows(query_limits.max_mvexpand_rows as usize);
            // NAN-1798 P2: attach the resolved risk config BEFORE any dataset
            // swap so both a `dataset=risk` request and a `[dataset=risk …]`
            // subsearch clone build the derived base source from the real
            // per-request decay/cleared values. Output-neutral for every
            // non-risk generation path.
            if let Some(cfg) = risk_config.clone() {
                ch_gen = ch_gen.with_risk_config(cfg);
            }
            // NAN-1534: retarget to the spans/metrics OTLP table for this request.
            // `Dataset::Logs` is left UNTOUCHED so the generator keeps the
            // tenant-aware logs table resolved by `with_table` (UDM `logs` /
            // OCSF `ocsf_logs` / tenant-prefixed) — applying `with_dataset(Logs)`
            // would clobber that back to the literal `"logs"`.
            let dataset = request_dataset;
            if dataset != crate::query::Dataset::Logs {
                ch_gen = ch_gen.with_dataset(dataset);
            }
            // NAN-1555 resolution routing: a wide-window metric AGGREGATE over only
            // the rollup's keys reads the pre-aggregated `otel_metrics_1m/_1h`
            // (migration 144) instead of scanning raw points. Conservative — any
            // tag/value/keyword predicate, multi-stage pipe, or narrow window keeps
            // the query on raw `otel_metrics` (always correct). See
            // [`metrics_routing`](super::metrics_routing).
            if dataset == crate::query::Dataset::Metrics {
                if let Some(grain) =
                    super::metrics_routing::metrics_rollup_grain(&query_for_sql, &time_range)
                {
                    ch_gen = ch_gen.with_metrics_rollup(grain);
                }
            }
            let sql = ch_gen
                .generate_with_options(&query_for_sql, &time_range, &options)
                .map_err(|e| SearchError::SqlGenError(e.to_string()))?;

            // NAN-1635 (finding 2.3): the count companion's total is clamped
            // at max_limit below, so when the WHERE carries per-row filters the
            // count scan can stop at max_limit+1 matches instead of scanning
            // the full match set (Saturn: 9.5x read_rows / 8.5x read_bytes on
            // a broad keyword). Filter-free counts stay unbounded — ClickHouse
            // serves them from part metadata and the bounded form measured
            // 12.8x MORE expensive there, so the bound is conditional. The
            // count input is REGENERATED with `unordered` rather than
            // string-stripped (NAN-1160): a trailing ORDER BY under the count's
            // inner LIMIT is a semantic top-N that defeats early termination.
            let bounded_count_sql = if is_raw_event_query
                && query_has_per_row_filters(&query_for_sql)
            {
                ch_gen
                    .generate_with_options(
                        &query_for_sql,
                        &time_range,
                        &QueryOptions {
                            unordered: true,
                            ..options
                        },
                    )
                    .ok()
            } else {
                None
            };
            (sql, bounded_count_sql)
        };

        debug!("Generated SQL (backend={:?}): {}", self.backend, sql);

        // One past the consumer clamp (`total_count.min(max_limit)` below), so
        // "exactly max_limit" and "more than max_limit" stay distinguishable.
        let bounded_count = bounded_count_sql.as_deref().map(|count_sql| {
            crate::search::execution::clickhouse_executor::BoundedCountInput {
                sql: count_sql,
                limit: self.config.max_limit.saturating_add(1),
            }
        });

        // Start histogram query in parallel with data execution — it only needs
        // the base search expression and time range, independent of data results.
        //
        // NAN-1429: skip it entirely when the UI never renders the timeline for
        // this display type (timechart/ranked_bar/flow/tree/asset/cloud/lateral)
        // — for those, the companion's full-window scan was computed and then
        // discarded (an exact 2x window read for `| timechart`).
        //
        // NAN-1428: the companion carries the derived `{query_id}-hist` id (and
        // the resolved per-priority settings via the cloned service) so cancel
        // kills it together with the data query.
        //
        // NAN-1645 (finding 3.5): page flips (offset > 0) skip the spawn — the
        // histogram is page-invariant, so re-aggregating the full window on
        // every page was pure repeat work. The frontend freezes the page-1
        // timeline across flips; `histogram: None` in the response leaves it
        // untouched (same shape `skip_histogram` already produces).
        // NAN-1798 P2: the risk dataset has no meaningful time axis at entity
        // grain (fixed trailing 24h/7d windows; one row per entity), so the
        // timeline companion is skipped entirely — mirroring the marker-page
        // special-casing. `histogram: None` leaves the frontend timeline
        // untouched, same shape `skip_histogram` produces.
        let histogram_handle = if !request.skip_histogram
            && request_dataset != crate::query::Dataset::Risk
            && crate::search::execution::clickhouse_executor::is_first_page(offset)
            && !is_tree_query
            && !is_asset_query
            && !is_baseline_query
            && display_type_renders_timeline(display_type)
            // NAN-5634: the rows come from the inputlookup, not the events.
            && !inputlookup_replaces_rows
        {
            let search_service = self.clone();
            let histogram_query = cleaned_query.clone();
            let histogram_time_range = adjusted_time_range.clone();
            let hist_qid = crate::search::companion_query_id::CompanionQuery::Hist.query_id(&query_id);
            let hist_deny = scope.deny_set().clone();
            // NAN-1557: the timeline reads the same dataset as the results.
            let histogram_dataset = request_dataset;
            Some(tokio::spawn(super::super::request_actor::inherit(async move {
                match search_service
                    .generate_histogram(
                        &histogram_query,
                        &histogram_time_range,
                        Some(&hist_qid),
                        histogram_dataset,
                        &hist_deny,
                    )
                    .await
                {
                    Ok(h) => Some(h),
                    Err(e) => {
                        tracing::warn!("Parallel histogram query failed: {}", e);
                        None
                    }
                }
            })))
        } else {
            None
        };

        // Execute the query based on backend
        // For ClickHouse non-aggregation queries, also run field stats query in parallel
        //
        // NAN-1395: the companion aggregates topK/uniq over the BASE table's
        // column inventory, which is only resolvable while the pipeline output
        // is still wide (`SELECT *`-shaped: filters/sort/head/eval/...).
        // Transformative pipelines (funnel/sequence/table/chart/...) project a
        // new column set containing none of the base columns — the companion
        // was a guaranteed Code 47 + a wasted CH round-trip before falling
        // back. Statically non-wide (or unmodeled → Unknown) output shapes go
        // straight to the client-side fallback, which computes exact stats
        // over the (small) transformed result set the response already carries.
        // NAN-1798 P2: skip the server-side companion for the risk dataset —
        // its base source is a derived subquery with no `system.columns`
        // inventory to enumerate; the client-side fallback computes exact
        // stats over the (entity-cardinality) result set instead.
        let should_run_server_field_stats = self.backend == SearchBackend::ClickHouse
            && !is_aggregation_query
            && !is_tree_query
            && !is_asset_query
            && !is_baseline_query
            && !request.skip_field_stats
            && request_dataset != crate::query::Dataset::Risk
            // NAN-5612: the signals base source is a derived union with no
            // `system.columns` inventory either; the client-side fallback
            // computes exact stats over the result set.
            && request_dataset != crate::query::Dataset::Signals
            && self
                .sql_generator(crate::query::GeneratorScope::viewer(scope))
                .pipeline_output_is_wide(&query_for_sql);

        // NAN-5634: a `join` whose main pipeline hands on raw event rows is not
        // an aggregation, even though the subsearch's `stats count()` puts
        // `count(` in the SQL text. Sniffed as one, the executor wrapped the
        // whole joined result in `count(*) OVER ()`, which holds every wide
        // row in memory (2.56 GiB at 1M rows); as raw rows it pages with a
        // separate count companion like any event search.
        let aggregation_override =
            super::join_returns_raw_rows(&query_for_sql).then_some(false);
        let (mut results, mut total_count, server_field_stats) = if inputlookup_replaces_rows {
            (Vec::new(), 0, None)
        } else {
            if should_run_server_field_stats {
                let ch_executor = self.ch_executor.as_ref().ok_or_else(|| {
                        SearchError::DatabaseError(sqlx::Error::Configuration(
                            "ClickHouse client not configured".into(),
                        ))
                    })?;

                    // Get column list dynamically (run in parallel with data query)
                    // for the per-query DATASET's table (UDM `logs` / OCSF
                    // `ocsf_logs` / `otel_spans` / `otel_metrics`), so OCSF
                    // deployments enumerate OCSF columns rather than a hardcoded
                    // `logs` (NAN-1241) and spans/metrics searches enumerate their
                    // own columns rather than the UDM set (NAN-1559 — the companion
                    // wraps the dataset's base SQL, so a UDM column list against an
                    // `otel_spans` base 47'd `Unknown expression identifier`). The
                    // profile's materialized re-add list scopes the inventory to
                    // columns that actually resolve inside the companion's CTE wrap
                    // (NAN-1397: excludes bookkeeping like `event_bytes`).
                    //
                    // NAN-1559: use `logs_table_for(id)` (the physical READ table)
                    // rather than `logs_table_key` here — the latter intentionally
                    // collapses Spans/Metrics → "logs" because it is the generator's
                    // `table_names` REGISTRY key (the dataset FROM is applied
                    // separately via `with_dataset`). For `system.columns`
                    // enumeration we need the actual local table name. Byte-identical
                    // for UDM (`logs`) / OCSF (`ocsf_logs`).
                    let logs_table = crate::schema::logs_table_for(query_profile.id());
                    let columns =
                        ch_executor.get_table_columns(logs_table, query_profile.materialized_columns(), query_profile.default_view_renames()).await.unwrap_or_else(|e| {
                        // NAN-1559: dataset-correct fallback — a UDM list here over an
                        // `otel_spans`/`otel_metrics` base would re-trigger CH 47.
                        warn!("Failed to get table columns, using dataset defaults: {}", e);
                        Self::field_stats_fallback_columns(request.dataset.as_deref())
                    });

                    // Run data query and field stats query in parallel.
                    // NAN-1428: the companion carries the derived
                    // `{query_id}-fstats` id and the resolved per-priority
                    // settings so it is cancellable and admission-bounded.
                    // NAN-1506: bound the inline companion scan too (same cap as
                    // the standalone /field-stats path) — see FIELD_STATS_ROW_CAP.
                    // NAN-5485: raw_data is counted, not aggregated (as the
                    // standalone path).
                    let (columns, presence_only) =
                        Self::split_presence_only_columns(query_profile.as_ref(), columns);
                    let field_stats_sql = ClickHouseExecutor::build_field_stats_sql_with_presence(
                        &sql,
                        None,
                        &columns,
                        Some(FIELD_STATS_ROW_CAP),
                        &presence_only,
                    );
                    debug!("Generated field stats SQL: {}", field_stats_sql);
                    let fstats_qid = crate::search::companion_query_id::CompanionQuery::Fstats.query_id(&query_id);

                    let (data_result, field_stats_result) = tokio::join!(
                        self.execute_clickhouse_sql_shaped(
                            &sql,
                            sql_limit_plan.execution_limit,
                            sql_limit_plan.execution_offset,
                            Some(&query_id),
                            bounded_count,
                            self.active_execution_limits.as_ref(),
                            grouped_output,
                            aggregation_override,
                        ),
                        ch_executor.execute_field_stats_query_with_presence(
                            &field_stats_sql,
                            &columns,
                            &presence_only,
                            Some(&fstats_qid),
                            self.active_ch_settings.as_ref()
                        )
                    );

                    let (results, total_count) = data_result?;
                    let field_stats = match field_stats_result.map(|(fields, _rows)| fields) {
                        Ok(stats) => {
                            debug!("Server field stats returned {} fields", stats.len());
                            Some(stats)
                        }
                        Err(e) => {
                            // Graceful degradation: log warning and fall back to client-side stats
                            warn!(
                                "Field stats query failed, falling back to client-side: {}",
                                e
                            );
                            None
                        }
                    };

                    (results, total_count, field_stats)
                } else {
                    let (results, total_count) = self
                        .execute_clickhouse_sql_shaped(
                            &sql,
                            sql_limit_plan.execution_limit,
                            sql_limit_plan.execution_offset,
                            Some(&query_id),
                            bounded_count,
                            self.active_execution_limits.as_ref(),
                            grouped_output,
                            aggregation_override,
                        )
                        .await?;
                (results, total_count, None)
            }
        };

        tracing::debug!(
            "Initial SQL query returned {} results (total_count={})",
            results.len(),
            total_count
        );

        // Collect runtime warnings from post-processing (e.g. group cap reached).
        // These get the `POST_PROCESSING_TRUNCATED` warning code at merge time —
        // the auto-sort warning has its own code and is emitted separately at
        // the merge point below to keep the labelling honest.
        let mut runtime_warnings: Vec<String> = Vec::new();
        let mut lateral_truncation_warning: Option<QueryWarningOutput> = None;

        // NAN-1581 Phase 6: surface any empty-`ioc in lookup(...)` warnings raised
        // during pre-resolution (a 0-row lookup yields a never-match term).
        runtime_warnings.extend(ioc_lookup_warnings.drain(..));

        // Enrichment degradation warnings (e.g. a subset of inputlookup fetches
        // failed) get their own `ENRICHMENT_DEGRADED` code — they are not
        // truncation events (NAN-1389).
        let mut enrichment_warnings: Vec<String> = Vec::new();

        // Strip internal lookup fields used for SQL JOINs (these are implementation details)
        strip_internal_lookup_fields(&mut results);

        // Apply lookup enrichment if there are lookup commands
        if !lookup_commands.is_empty() {
            results =
                apply_lookup_enrichment(results, &lookup_commands, self.lookup_service.as_ref())
                    .await?;
        }

        // Apply inputlookup enrichment if there are inputlookup commands
        if !inputlookup_commands.is_empty() {
            tracing::debug!(
                "Applying {} inputlookup commands (service configured: {})",
                inputlookup_commands.len(),
                self.inputlookup_service.is_some()
            );
            results = apply_inputlookup_enrichment(
                results,
                &inputlookup_commands,
                self.inputlookup_service.as_ref(),
                &mut enrichment_warnings,
            )
            .await?;
            tracing::debug!("After inputlookup enrichment: {} results", results.len());
        }

        // Apply post-inputlookup commands (like table, where on inputlookup_* fields)
        if !post_inputlookup_commands.is_empty() {
            tracing::debug!(
                "Applying {} post-inputlookup commands to {} results",
                post_inputlookup_commands.len(),
                results.len()
            );
            let pp = apply_post_prevalence_commands_with_limit(
                results,
                &post_inputlookup_commands,
                query_limits.max_post_processing_groups as usize,
            )?;
            results = pp.results;
            runtime_warnings.extend(pp.warnings);
            tracing::debug!("After post-inputlookup commands: {} results", results.len());
        }
        // No event fetch ran (NAN-5634): the total is what the inputlookup
        // and the commands after it produced.
        if inputlookup_replaces_rows {
            total_count = results.len() as u64;
        }

        // NAN-1691: warn when the residual in-memory prevalence filter truncated its input.
        if has_prevalence_filtering
            && !use_prevalence_join
            && results.len() >= IN_MEMORY_PREVALENCE_FETCH_CAP
        {
            runtime_warnings.push(format!(
                "Prevalence filter applied to the first {} events only; results are approximate. \
                 Narrow the search or time range for exact rarity filtering.",
                IN_MEMORY_PREVALENCE_FETCH_CAP
            ));
        }

        // Apply prevalence filtering and enrichment if there are prevalence commands
        if !prevalence_commands.is_empty() {
            tracing::debug!("Applying {} prevalence commands", prevalence_commands.len());
            results = self
                .apply_prevalence_processing(results, &prevalence_commands, &prevalence_scope, &query_id)
                .await?;
            tracing::debug!("After prevalence processing: {} results", results.len());
        }

        // Apply post-prevalence commands (like where clauses on enriched fields)
        if !post_prevalence.commands.is_empty() {
            tracing::debug!(
                "Applying {} post-prevalence commands to {} results",
                post_prevalence.commands.len(),
                results.len()
            );
            let pp = apply_post_prevalence_commands_with_limit(
                results,
                &post_prevalence.commands,
                query_limits.max_post_processing_groups as usize,
            )?;
            results = pp.results;
            runtime_warnings.extend(pp.warnings);
            tracing::debug!("After post-prevalence commands: {} results", results.len());
        }

        // NAN-366: Strip the nested `_prevalence` object from enriched results (legacy path).
        // Top-level flat fields (host_count, first_seen, ...) already expose the same data.
        if !prevalence_commands.is_empty() {
            for row in &mut results {
                if let Some(obj) = row.as_object_mut() {
                    obj.remove("_prevalence");
                }
            }
        }

        // Build tree visualization if this is a tree query (tree_command extracted earlier)
        if let Some(ref tree_info) = tree_command {
            tracing::debug!(
                "Building tree structure with config: parent={}, child={}, label={}",
                tree_info.parent_field,
                tree_info.child_field,
                tree_info.label_field
            );
            results = self.build_tree_visualization(results, tree_info).await?;
            tracing::debug!("After tree building: {} top-level results", results.len());
        }

        // Build funnel view if this is a funnel query. Converts the raw
        // `_droppers_<field>` arrays emitted by the SQL layer into a compact
        // `dropper_top_attrs` JSON structure per stage row.
        if let Some(ref funnel_info) = funnel_command {
            tracing::debug!(
                "Building funnel view: group_by={:?}, step_count={}",
                funnel_info.group_by,
                funnel_info.step_count
            );
            results = self.build_funnel_view(results, funnel_info);
            tracing::debug!("After funnel view building: {} stage rows", results.len());
        }

        // Build asset view if this is an asset query (asset_command extracted earlier)
        if let Some(ref asset_info) = asset_command {
            tracing::debug!(
                "Building asset view with config: identifier_field={:?}, sections={:?}",
                asset_info.identifier_field,
                asset_info.sections
            );
            results = self
                .build_asset_view(results, asset_info, &time_range, None, scope)
                .await?;
            tracing::debug!("After asset view building: {} results", results.len());
        }

        // Build baseline view if this is a baseline query (NAN-1868). The entity
        // is explicit (`host=…`) or inferred from the leading filter
        // (`src_host="X" | baseline`); the initial `results` fetch is discarded.
        if let Some(ref baseline_info) = baseline_command {
            let entity = crate::search::query_processing::resolve_baseline_entity(
                &query,
                baseline_info,
            )
            .ok_or_else(|| {
                SearchError::SqlValidationError(
                    "| baseline could not determine the entity — add host=/user=/ip=\"…\" or a \
                     host / ip / user equality filter (src_host, device.hostname, src_endpoint.ip, \
                     user.name, actor.user.name, …) to the search."
                        .to_string(),
                )
            })?;
            results = self
                .build_baseline_view(baseline_info, entity, &time_range, scope)
                .await?;
            tracing::debug!("After baseline view building: {} results", results.len());
        }

        // Build cloud investigation view if this is a cloud query
        if let Some(ref cloud_info) = cloud_command {
            tracing::debug!(
                "Building cloud view with config: group_by={:?}, show_mfa={}",
                cloud_info.group_by,
                cloud_info.show_mfa
            );
            results = self
                .build_cloud_view(results, cloud_info, &time_range, &cleaned_query, scope)
                .await?;
            tracing::debug!("After cloud view building: {} results", results.len());
        }

        // Build lateral movement view if this is a lateral query
        if let Some(ref lateral_info) = lateral_command {
            tracing::debug!(
                "Building lateral movement view: seed_type={:?}, max_hops={}",
                lateral_info.seed_type,
                lateral_info.max_hops
            );
            // NAN-3077: only a terminal `| lateral` may defer to the
            // progressive stream; post-lateral commands need the full edges.
            let defer = crate::search::streaming::DEFER_LATERAL_VIEW
                .try_with(|defer| *defer)
                .unwrap_or(false)
                && post_lateral_commands.is_empty();
            // NAN-4928 review P1: lateral runs many hop queries inside one
            // request on /api/search and /api/search/stream; it reads under
            // a view-memory ledger (an enclosing product view keeps its own).
            results = crate::search::view_memory::scoped_if_absent(
                "lateral",
                crate::search::streaming::DEFER_LATERAL_VIEW.scope(
                    defer,
                    self.build_lateral_view(results, lateral_info, &time_range, scope),
                ),
            )
            .await?;
            tracing::debug!("After lateral view building: {} results", results.len());

            // NAN-6510: propagate lateral edge/hop truncation as a structured warning so
            // the interactive banner (and deep-scan safety ceiling badge) render consistently.
            if results
                .first()
                .and_then(|r| r.get("_lateral_truncated"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                let max_events = super::deep_scan::lateral_max_events_per_hop(deep_scan);
                let max_edges = super::deep_scan::lateral_max_edges(deep_scan);
                let message = if deep_scan {
                    format!(
                        "Lateral movement full scan reached the safety ceiling ({max_events} rows/hop or {max_edges} edges); deeper hops may be incomplete"
                    )
                } else {
                    format!(
                        "Lateral movement expansion hit interactive scan/edge limits ({max_events} rows/hop or {max_edges} edges); graph may be incomplete"
                    )
                };
                lateral_truncation_warning = Some(QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "LATERAL_SCAN_TRUNCATED".to_string(),
                    message,
                    suggestion: Some(
                        "Narrow the time window, reduce `max_hops`, or restrict `method=`"
                            .to_string(),
                    ),
                    impact: Some("Lateral movement graph was truncated".to_string()),
                });
            }

            // Apply post-lateral commands (e.g., | where method_detail="rdp" | stats count by dest_host)
            // Preserve the metadata row (first row with _display_type) — only filter edge rows.
            if !post_lateral_commands.is_empty() {
                tracing::debug!(
                    "Applying {} post-lateral commands",
                    post_lateral_commands.len()
                );
                let metadata_row = results
                    .iter()
                    .position(|r| r.get("_display_type").is_some())
                    .map(|i| results.remove(i));
                let pp = apply_post_prevalence_commands_with_limit(
                    results,
                    &post_lateral_commands,
                    query_limits.max_post_processing_groups as usize,
                )?;
                results = pp.results;
                runtime_warnings.extend(pp.warnings);
                if let Some(meta) = metadata_row {
                    results.insert(0, meta);
                }
            }
        }

        // AI pipe enrichment: send results to LLM for inline classification.
        // The `ai_client` is always present — open-core builds wire
        // `NoopAiClient`, which tags overflow / disabled rows with
        // `ai_verdict = "SKIPPED"` so the table shape is preserved.
        if let Some(ref ai_info) = ai_command {
            tracing::debug!(
                "Running AI pipe enrichment: prompt={}, max_rows={}",
                ai_info.prompt,
                ai_info.max_rows
            );
            // NAN-5277: bounded — a wall-clock timeout plus process and per-user
            // concurrency caps, so a slow or failing model cannot hold this
            // request's admission slot (or a background worker) for minutes.
            // Always returns the rows (SKIPPED / ERROR tagged on failure).
            results = super::ai_pipe_guard::guard()
                .enrich(
                    self.ai_client.as_ref(),
                    std::mem::take(&mut results),
                    &ai_info.prompt,
                    ai_info.max_rows,
                    crate::search::request_actor::current_request_actor(),
                )
                .await;
            tracing::debug!("AI pipe enrichment complete: {} results", results.len());
            // Apply post-ai commands (e.g., | where ai_verdict="TP")
            if !post_ai_commands.is_empty() {
                tracing::debug!("Applying {} post-ai commands", post_ai_commands.len());
                let pp = apply_post_prevalence_commands_with_limit(
                    results,
                    &post_ai_commands,
                    query_limits.max_post_processing_groups as usize,
                )?;
                results = pp.results;
                runtime_warnings.extend(pp.warnings);
            }
        }

        // NAN-2344: when an aggregation was stripped from SQL (prevalence,
        // inputlookup, lateral, or AI post-processing), the SQL fetch started
        // at offset 0 and supplied the capped input set to Rust. Page only now,
        // after every Rust command (including explicit sort/head) has run, and
        // report the number of completed groups before request pagination.
        let total_count = if sql_limit_plan.page_after_post_processing {
            let (paged_results, grouped_total_count) =
                paginate_post_processed_results(results, offset, page_limit, is_lateral_query);
            results = paged_results;
            grouped_total_count
        } else {
            total_count
        };

        // Calculate field statistics (after enrichment so lookup fields are included)
        // Skip for tree/asset/cloud queries (visualization is the data) or if explicitly requested
        // Prefer server-side stats (computed across ALL matching events) over client-side stats (from sampled results)
        let fields = if request.skip_field_stats
            || is_tree_query
            || is_asset_query
            || is_baseline_query
            || is_cloud_query
            || is_lateral_query
        {
            Vec::new()
        } else if let Some(stats) = server_field_stats {
            // Use server-side field stats (topK across all matching events)
            debug!("Using server-side field stats ({} fields)", stats.len());
            stats
        } else {
            // Fall back to client-side stats from sampled results
            debug!(
                "Using client-side field stats from {} results",
                results.len()
            );
            let mut stats = FieldStatistics::new();
            for row in &results {
                stats.process_row(row);
            }
            stats.get_field_info(self.config.top_values_count)
        };

        // Collect histogram from the parallel task spawned before data execution.
        // The histogram runs the base filter independently — no dependency on data results.
        let histogram = if let Some(handle) = histogram_handle {
            handle.await.ok().flatten()
        } else {
            None
        };

        // Analyze query cost and generate warnings (query cost analysis)
        let cost_analysis = analyze_query_cost(&query);

        // Optionally block queries that trigger Error-severity cost warnings
        if query_limits.block_on_cost_errors && cost_analysis.has_errors() {
            let error_messages: Vec<String> = cost_analysis
                .warnings
                .iter()
                .filter(|w| w.severity == WarningSeverity::Error)
                .map(|w| {
                    let mut msg = format!("[{}] {}", w.code, w.message);
                    if let Some(ref suggestion) = w.suggestion {
                        msg.push_str(&format!(" — {}", suggestion));
                    }
                    msg
                })
                .collect();
            return Err(SearchError::SqlValidationError(format!(
                "Query blocked by cost analysis: {}",
                error_messages.join("; ")
            )));
        }

        // Merge cost analysis warnings with runtime post-processing warnings
        let mut all_warnings: Vec<QueryWarningOutput> = cost_analysis
            .warnings
            .iter()
            .map(|w| QueryWarningOutput {
                severity: match w.severity {
                    WarningSeverity::Info => "info".to_string(),
                    WarningSeverity::Warning => "warning".to_string(),
                    WarningSeverity::Error => "error".to_string(),
                },
                code: w.code.clone(),
                message: w.message.clone(),
                suggestion: w.suggestion.clone(),
                impact: w.impact.clone(),
            })
            .collect();

        // NAN-806: surface the implicit auto-sort decision with its own code
        // so the UI can label it correctly (it isn't a truncation event).
        if let Some(w) = crate::search::query_processing::auto_sort_warning(&auto_sort_decision) {
            all_warnings.push(w);
        }

        // NAN-5285 (F9): on OCSF, say that a displayed `action` is the activity.
        if let Some(w) = crate::search::query_processing::ocsf_action_column_note(
            &query,
            self.active_profile.id() == crate::schema::SchemaId::Ocsf,
        ) {
            all_warnings.push(w);
        }

        // Add runtime warnings (e.g. stats group cap reached)
        for msg in &runtime_warnings {
            all_warnings.push(QueryWarningOutput {
                severity: "warning".to_string(),
                code: "POST_PROCESSING_TRUNCATED".to_string(),
                message: msg.clone(),
                suggestion: Some("Add filters or reduce the time range to lower cardinality".to_string()),
                impact: Some("Some results may be missing from the output".to_string()),
            });
        }

        // Add enrichment degradation warnings (e.g. partial inputlookup fetch
        // failures) with their own code so the UI doesn't label them as
        // truncation (NAN-1389)
        for msg in &enrichment_warnings {
            all_warnings.push(QueryWarningOutput {
                severity: "warning".to_string(),
                code: "ENRICHMENT_DEGRADED".to_string(),
                message: msg.clone(),
                suggestion: Some(
                    "Verify the inputlookup URL is reachable and returns the expected format"
                        .to_string(),
                ),
                impact: Some("Some rows are missing enrichment fields".to_string()),
            });
        }

        // NAN-1388 (G14): under OCSF, `ext.foo` predicates are strip-and-remapped
        // to the OCSF spill location `unmapped.foo` (OcsfProfile::resolve) so
        // UDM-era saved searches keep working. UDM `ext` and OCSF `unmapped` key
        // layouts are not guaranteed to coincide though — when a remapped
        // predicate produced an empty result set, say so honestly instead of
        // leaving a silent zero. Info severity: the remap itself is correct
        // behavior, the note just explains the empty result.
        if results.is_empty() && self.active_profile.id() == crate::schema::SchemaId::Ocsf {
            let ext_fields = collect_ext_prefixed_predicate_fields(&query);
            if !ext_fields.is_empty() {
                let remapped: Vec<String> = ext_fields
                    .iter()
                    .map(|f| format!("{f} → unmapped.{}", &f["ext.".len()..]))
                    .collect();
                all_warnings.push(QueryWarningOutput {
                    severity: "info".to_string(),
                    code: "OCSF_EXT_REMAPPED".to_string(),
                    message: format!(
                        "No rows matched. UDM-style ext.* fields were remapped to the OCSF \
                         unmapped.* spill location: {}",
                        remapped.join(", ")
                    ),
                    suggestion: Some(
                        "OCSF stores unconverted source fields under unmapped.*; the key may \
                         have a different name there than under UDM ext.*"
                            .to_string(),
                    ),
                    impact: None,
                });
            }
        }

        let (mut warnings, cost_score) = if all_warnings.is_empty() {
            (None, None)
        } else {
            (Some(all_warnings), Some(cost_analysis.estimated_cost))
        };

        // NAN-2022: attach the window-clamp warning (if the range was clamped). Kept
        // separate from the tuple above so it never spuriously sets `cost_score`, which
        // reflects cost analysis only.
        if let Some(w) = window_clamp_warning {
            warnings.get_or_insert_with(Vec::new).push(w);
        }
        if let Some(w) = lateral_truncation_warning {
            warnings.get_or_insert_with(Vec::new).push(w);
        }

        let execution_time_ms = start_time.elapsed().as_millis() as u64;

        // Extract column order from table command if present
        let column_order = get_column_order(&query);

        // Unregister from tracker now that query is complete
        if let Some(ref req_id) = request.request_id {
            self.query_tracker.unregister(req_id);
        }

        // Cap reported total_count at max_limit for raw event queries so the
        // frontend knows pagination stops there. Aggregation queries report the
        // real count since their output is already grouped/reduced.
        let capped_total = if is_raw_event_query {
            total_count.min(self.config.max_limit as u64)
        } else {
            total_count
        };
        // NAN-1601: for an asset view, report the real event total from the
        // marker's _asset_pagination, not the initial-scan count.
        let capped_total = asset_view_total_count(&results).unwrap_or(capped_total);
        let engine_cap_hit = is_raw_event_query && total_count > self.config.max_limit as u64;
        let unpaginated_short = request.offset.unwrap_or(0) == 0
            && request.limit.is_none()
            && (results.len() as u64) < capped_total;
        let truncated = crate::search::compute_truncated_from_warnings(warnings.as_deref())
            || engine_cap_hit
            || unpaginated_short;

        Ok(SearchResponse {
            results,
            total_count: capped_total,
            execution_time_ms,
            server_wall_ms: None,
            queue_wait_ms: None,
            fields,
            generated_sql: if request.include_sql.unwrap_or(false) {
                // NAN-5043: never echo the caller's deny list.
                Some(crate::search::display_sql::DisplaySql::for_scope(sql, scope))
            } else {
                None
            },
            histogram,
            warnings,
            cost_score,
            display_type: Some(display_type),
            column_order,
            truncated,
            deep_scan: deep_scan.then_some(true),
        })
    }
}

/// Collect `ext.`-prefixed field names referenced by predicates in the query —
/// base search terms and `| where` conditions (NAN-1388 / G14).
///
/// Best-effort by design: it feeds the `OCSF_EXT_REMAPPED` empty-result note
/// only, so it deliberately covers the surfaces where an analyst types a
/// filtering predicate (the demo trap is `ext.error_code=0`). Non-predicate
/// references (`| stats by ext.foo`, `| table ext.foo`) project empty values
/// rather than filtering to zero rows, so they are out of scope here. BTreeSet
/// keeps the note's field list deterministic.
fn collect_ext_prefixed_predicate_fields(query: &Query) -> std::collections::BTreeSet<String> {
    fn from_expr(expr: &crate::query::SearchExpr, out: &mut std::collections::BTreeSet<String>) {
        use crate::query::SearchExpr as E;
        match expr {
            E::FieldFilter { field, .. }
            | E::FieldFunctionFilter { field, .. }
            | E::InList { field, .. } => {
                if field.starts_with("ext.") {
                    out.insert(field.clone());
                }
            }
            E::And(left, right) | E::Or(left, right) => {
                from_expr(left, out);
                from_expr(right, out);
            }
            E::Not(inner) | E::Group(inner) => from_expr(inner, out),
            _ => {}
        }
    }
    fn walk(query: &Query, out: &mut std::collections::BTreeSet<String>) {
        match query {
            Query::Search(expr) => from_expr(expr, out),
            Query::Piped { source, command } => {
                walk(source, out);
                if let Command::Where { condition } = command {
                    from_expr(condition, out);
                }
            }
        }
    }
    let mut out = std::collections::BTreeSet::new();
    walk(query, &mut out);
    out
}

#[cfg(test)]
mod ext_remap_note_tests {
    use super::*;
    use crate::query::parse_query;

    /// NAN-2344: a stats request with `limit=60` keeps the independent 1M
    /// aggregate-output guard and pages only its completed output.
    #[test]
    fn aggregation_limit_plan_pages_output_not_input() {
        let plan = sql_limit_plan(false, true, false, false, 1_000_000, 60, 120);
        assert_eq!(
            plan,
            SqlLimitPlan {
                generator_limit: Some(AGGREGATE_OUTPUT_CAP),
                execution_limit: 60,
                execution_offset: 120,
                page_after_post_processing: false,
            }
        );

        // Raw pagination remains executor-owned.
        assert_eq!(
            sql_limit_plan(true, false, false, false, 60, 60, 120),
            SqlLimitPlan {
                generator_limit: None,
                execution_limit: 60,
                execution_offset: 120,
                page_after_post_processing: false,
            }
        );
    }

    /// An aggregation stripped from SQL must fetch raw input from offset zero,
    /// retain its internal safety cap, and defer request pagination until Rust
    /// has completed grouping/sorting/head semantics.
    #[test]
    fn deferred_aggregation_limit_plan_pages_after_rust_processing() {
        assert_eq!(
            sql_limit_plan(false, false, false, true, 1_000_000, 60, 120),
            SqlLimitPlan {
                generator_limit: Some(1_000_000),
                execution_limit: 1_000_000,
                execution_offset: 0,
                page_after_post_processing: true,
            }
        );
    }

    #[test]
    fn sql_aggregation_before_rust_suffix_fetches_cap_then_pages_in_rust() {
        assert_eq!(
            sql_limit_plan(false, true, true, false, 10, 60, 120),
            SqlLimitPlan {
                generator_limit: Some(AGGREGATE_OUTPUT_CAP),
                execution_limit: AGGREGATE_OUTPUT_CAP,
                execution_offset: 0,
                page_after_post_processing: true,
            }
        );

        for query in [
            "* | stats count by dest_ip | prevalence enrich=true",
            r#"* | stats count by dest_ip | inputlookup url="https://example.com/{dest_ip}" key=dest_ip"#,
            "* | stats count by src_host | lateral entity=src_host",
            r#"* | stats count by dest_ip | ai prompt="classify""#,
            // NAN-5751: a lookup after the aggregation filters it in Rust.
            r#"* | stats count by dest_ip | lookup assets dest_ip AS ip OUTPUT tier | where tier="critical""#,
        ] {
            let parsed = parse_query(query)
                .unwrap_or_else(|error| panic!("test query must parse ({query}): {error}"));
            assert!(
                has_rust_only_suffix_after_aggregation(&parsed),
                "missed Rust-only suffix after SQL aggregation: {query}"
            );
        }

        let suffix_before_aggregation =
            parse_query("* | prevalence enrich=true | stats count by dest_ip").unwrap();
        assert!(
            !has_rust_only_suffix_after_aggregation(&suffix_before_aggregation),
            "a Rust stage before aggregation must use deferred-aggregation planning"
        );
    }

    #[test]
    fn post_processed_pagination_reports_pre_page_group_count() {
        let rows: Vec<serde_json::Value> = (0..100)
            .map(|i| serde_json::json!({ "group": i }))
            .collect();
        let (page, total_count) = paginate_post_processed_results(rows, 60, 25, false);

        assert_eq!(total_count, 100);
        assert_eq!(page.len(), 25);
        assert_eq!(page.first().unwrap().get("group").unwrap(), 60);
        assert_eq!(page.last().unwrap().get("group").unwrap(), 84);

        let rows: Vec<serde_json::Value> =
            (0..3).map(|i| serde_json::json!({ "group": i })).collect();
        let (page, total_count) = paginate_post_processed_results(rows, 10, 60, false);
        assert!(page.is_empty());
        assert_eq!(total_count, 3);
    }

    #[test]
    fn lateral_metadata_is_outside_data_pagination() {
        let rows = vec![
            serde_json::json!({ "_display_type": "lateral" }),
            serde_json::json!({ "edge": 0 }),
            serde_json::json!({ "edge": 1 }),
            serde_json::json!({ "edge": 2 }),
        ];
        let (page, total_count) = paginate_post_processed_results(rows, 1, 1, true);

        assert_eq!(total_count, 3, "metadata is not a data row");
        assert_eq!(page.len(), 2, "metadata does not consume request.limit");
        assert_eq!(
            page[0].get("_display_type").and_then(|v| v.as_str()),
            Some("lateral")
        );
        assert_eq!(page[1].get("edge").and_then(|v| v.as_i64()), Some(1));

        let rows = vec![
            serde_json::json!({ "_display_type": "lateral" }),
            serde_json::json!({ "edge": 0 }),
        ];
        let (page, total_count) = paginate_post_processed_results(rows, 10, 10, true);
        assert_eq!(total_count, 1);
        assert_eq!(
            page,
            vec![serde_json::json!({ "_display_type": "lateral" })]
        );
    }

    /// NAN-1388: the OCSF empty-result note collects `ext.*` predicate fields
    /// from base search terms and `| where` stages — and nothing else.
    #[test]
    fn collects_ext_predicates_from_search_and_where() {
        let q = parse_query(
            r#"ext.error_code=5 AND NOT ext.cache_status="hit" | where ext.threat_tier!="low" | stats count by ext.category"#,
        )
        .unwrap();
        let fields = collect_ext_prefixed_predicate_fields(&q);
        let got: Vec<&str> = fields.iter().map(|s| s.as_str()).collect();
        // stats-by ext.category is a projection, not a predicate — excluded.
        assert_eq!(
            got,
            vec!["ext.cache_status", "ext.error_code", "ext.threat_tier"],
        );
    }

    #[test]
    fn ignores_non_ext_fields() {
        let q = parse_query(r#"src_ip="10.0.0.1" | where unmapped.foo="x""#).unwrap();
        assert!(collect_ext_prefixed_predicate_fields(&q).is_empty());
    }
}
