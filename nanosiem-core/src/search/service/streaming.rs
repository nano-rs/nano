// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;
use crate::auth::ScopeSet;

impl SearchService {
    /// Admission-gated wrapper around [`SearchService::search_streaming`]
    /// (NAN-2039).
    ///
    /// The SSE streaming path previously called `search_streaming` directly,
    /// bypassing the admission boundary that both the synchronous and the
    /// async batch paths go through ([`search_with_admission`] /
    /// [`search_async_with_admission`]): it never acquired a permit, never
    /// entered the per-user / global queue, and never installed the
    /// per-priority ClickHouse settings (`max_execution_time`, priority, …). A
    /// caller with search access could therefore open unbounded parallel SSE
    /// searches that ran outside the concurrency limits and with default CH
    /// limits.
    ///
    /// This mirrors [`search_with_admission`] exactly:
    /// - apply the priority's admit delay so Interactive wins the admit race;
    /// - acquire a permit, held for the WHOLE stream — `search_streaming` runs
    ///   to completion (it awaits every ClickHouse chunk and forwards all
    ///   events) before returning, so `_permit` drops only when the stream
    ///   finishes, freeing the slot then;
    /// - run streaming on a clone whose `active_ch_settings` carry the
    ///   priority's ClickHouse limits (the streaming chunk + count + histogram
    ///   queries all read `active_ch_settings`).
    ///
    /// With no admission controller wired up it falls back to the direct path,
    /// preserving pre-NAN-2039 behavior for un-migrated deployments.
    ///
    /// [`search_with_admission`]: SearchService::search_with_admission
    /// [`search_async_with_admission`]: SearchService::search_async_with_admission
    pub async fn search_streaming_with_admission(
        &self,
        request: SearchRequest,
        event_tx: tokio::sync::mpsc::Sender<crate::search::streaming::SearchStreamEvent>,
        user_id: uuid::Uuid,
        priority: super::admission::QueryPriority,
        scope: &ScopeSet,
    ) {
        use crate::search::streaming::SearchStreamEvent;
        let admission_started = Instant::now();

        // Lower-priority requests yield briefly before claiming a slot so
        // Interactive requests win the initial admit burst (see
        // `search_with_admission` / NAN-709).
        if let Some(delay) = priority.admit_delay_for_backend(self.has_external_executor()) {
            tokio::time::sleep(delay).await;
        }

        // No controller wired up → no gating, stream directly. Preserves the
        // pre-NAN-2039 behavior for code paths / deployments without admission.
        let Some(controller) = self.admission_controller.clone() else {
            // NAN-4957 review: no admission gate, but still the per-priority
            // settings with the server-derived memory ceiling.
            let mut service = self.clone();
            service.timechart_presentation = true;
            service.active_ch_settings =
                Some(streaming_ch_settings(priority, self.query_memory_ceiling_bytes));
            // NAN-5277: the requesting user, for the per-user `| ai` cap.
            crate::search::request_actor::with_request_actor(
                user_id,
                service.search_streaming(request, event_tx, 0, scope),
            )
            .await;
            return;
        };

        let job_id = uuid::Uuid::now_v7().to_string();
        // NAN-2039 (codex P1): when global admission is saturated, `acquire`
        // parks this request in the queue for up to the acquire timeout. If the
        // SSE client disconnects while we are queued, only `event_rx` is
        // dropped — this detached worker would otherwise keep holding its queue
        // slot for the full timeout, making live searches wait or fail with
        // `QueueFull`. Race the acquire against the sender closing (the receiver
        // is dropped when the SSE response is dropped) and, on disconnect,
        // release the queue slot via `cancel_queued` and bail.
        let _permit = tokio::select! {
            biased;
            _ = event_tx.closed() => {
                controller.cancel_queued(&job_id).await;
                return;
            }
            result = controller.acquire(&job_id, user_id, priority) => match result {
                Ok(permit) => permit,
                Err(e) => {
                    // Admission denied (per-user / global cap or queue timeout):
                    // send a terminal error event instead of silently running
                    // the stream unadmitted. Mirrors the batch path's
                    // `SearchError::AdmissionDenied`.
                    let _ = event_tx
                        .send(SearchStreamEvent::Error {
                            code: "ADMISSION_DENIED".to_string(),
                            message: e.to_string(),
                        })
                        .await;
                    return;
                }
            }
        };

        let mut service = self.clone();
        service.timechart_presentation = true;
        // NAN-4957 review: the same server-derived memory ceiling as the batch
        // path, so a streaming analytics search cannot ask for 50 GB.
        service.active_ch_settings =
            Some(streaming_ch_settings(priority, self.query_memory_ceiling_bytes));
        let queue_wait_ms = admission_started.elapsed().as_millis() as u64;
        // `_permit` is held across the whole stream and drops when
        // `search_streaming` returns (stream complete), freeing the slot.
        // NAN-5277: the requesting user, for the per-user `| ai` cap.
        crate::search::request_actor::with_request_actor(
            user_id,
            service.search_streaming(request, event_tx, queue_wait_ms, scope),
        )
        .await;
    }

    /// Execute a streaming search, sending events through an mpsc channel.
    ///
    /// For streamable queries (non-aggregate, no lookup/prevalence/tree/asset post-processing),
    /// rows are sent incrementally as ClickHouse returns them. For non-streamable queries,
    /// the full search is executed and all rows are delivered in a single batch.
    ///
    /// Progress events are sent periodically by polling ClickHouse system.processes.
    /// The caller receives `SearchStreamEvent` variants and should forward them as SSE events.
    ///
    /// `scope` (NAN-1799): the caller's source-scope deny-set. The STREAMING
    /// path enforces it on the cleaned query text below (chunk SQL, count
    /// companion and histogram all derive from that text / its parse); the
    /// BUFFERED path passes the ORIGINAL request through to
    /// [`SearchService::search`], which enforces it itself — exactly one
    /// injection on either path.
    pub async fn search_streaming(
        &self,
        mut request: SearchRequest,
        event_tx: tokio::sync::mpsc::Sender<crate::search::streaming::SearchStreamEvent>,
        queue_wait_ms: u64,
        scope: &ScopeSet,
    ) {
        use crate::search::streaming::{is_query_streamable, SearchStreamEvent};

        let start_time = Instant::now();
        let query_id = request
            .request_id
            .clone()
            .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
        let job_id = uuid::Uuid::now_v7().to_string();

        // Register for cancellation
        if request.request_id.is_some() {
            self.query_tracker
                .register(request.request_id.clone().unwrap(), query_id.clone());
        }

        // Helper to send an event, returning false if receiver disconnected
        macro_rules! send_event {
            ($event:expr) => {
                if event_tx.send($event).await.is_err() {
                    tracing::info!("Streaming search: client disconnected");
                    if let Some(ref req_id) = request.request_id {
                        self.query_tracker.unregister(req_id);
                    }
                    let _ = self.cancel_query(&query_id).await;
                    return;
                }
            };
        }

        // Validate time range
        if let Err(e) = request.time_range.validate() {
            send_event!(SearchStreamEvent::Error {
                code: "VALIDATION_ERROR".to_string(),
                message: e.to_string(),
            });
            return;
        }

        // NAN-5612: a leading `dataset=<name>` selects the dataset.
        match crate::search::query_processing::resolve_dataset_selector(&request.query, request.dataset.as_deref()) {
            Ok((q, d)) => {
                request.query = q;
                request.dataset = d;
            }
            Err(e) => {
                send_event!(SearchStreamEvent::Error { code: "PARSE_ERROR".to_string(), message: e.to_string() });
                return;
            }
        }

        if self.external_executor.is_some() {
            send_event!(SearchStreamEvent::Started {
                job_id: job_id.clone(),
                query_id: query_id.clone(),
                is_streaming: false,
            });
            match self.search(request.clone(), scope).await {
                Ok(response) => {
                    let delivered = response.results.len() as u64;
                    if !response.results.is_empty() {
                        send_event!(SearchStreamEvent::Rows {
                            rows: response.results,
                            batch_index: 0,
                            cumulative_count: delivered,
                        });
                    }
                    send_event!(SearchStreamEvent::Metadata {
                        total_count: response.total_count,
                        execution_time_ms: response.execution_time_ms,
                        server_wall_ms: response.server_wall_ms,
                        queue_wait_ms: Some(queue_wait_ms),
                        fields: response.fields,
                        histogram: response.histogram,
                        warnings: response.warnings,
                        cost_score: response.cost_score,
                        display_type: response.display_type,
                        column_order: response.column_order,
                        generated_sql: response.generated_sql,
                    });
                    send_event!(SearchStreamEvent::Completed {
                        total_rows_delivered: delivered,
                    });
                }
                Err(error) => {
                    crate::search::log_search_failure!(error, "External streaming search failed");
                    let code = match &error {
                        SearchError::Forbidden(_) => "FORBIDDEN",
                        SearchError::ParseError(_) | SearchError::StructuredParseError { .. } => {
                            "PARSE_ERROR"
                        }
                        SearchError::InvalidTimeRange | SearchError::SqlValidationError(_) => {
                            "VALIDATION_ERROR"
                        }
                        SearchError::Cancelled => "CANCELLED",
                        SearchError::Timeout(_) => "TIMEOUT",
                        _ => "SEARCH_ERROR",
                    };
                    send_event!(SearchStreamEvent::Error {
                        code: code.to_string(),
                        message: crate::search::client_error_message(&error),
                    });
                }
            }
            if let Some(ref req_id) = request.request_id {
                self.query_tracker.unregister(req_id);
            }
            return;
        }

        // Extract time modifiers and parse query
        let (cleaned_query, earliest_bound, latest_bound) = match extract_time_bounds(&request.query) {
            Ok(bounds) => bounds,
            Err(error) => {
                send_event!(SearchStreamEvent::Error {
                    code: "VALIDATION_ERROR".to_string(),
                    message: error.to_string(),
                });
                return;
            }
        };

        // NAN-1799: gate the streaming path's query text with the caller's
        // source-scope deny-set BEFORE the parse below — chunk SQL, the count
        // companion and the histogram all derive from it. Empty deny-set
        // returns the text unchanged (byte-identical). The buffered path
        // deliberately re-runs `search()` on the ORIGINAL request so this is
        // never a double injection.
        let cleaned_query = match crate::search::query_processing::enforce_viewer_scope(
            &cleaned_query,
            request.dataset.as_deref(),
            scope,
        ) {
            Ok(q) => q,
            Err(e @ SearchError::Forbidden(_)) => {
                send_event!(SearchStreamEvent::Error { code: "FORBIDDEN".to_string(), message: e.to_string() });
                return;
            }
            Err(e) => {
                send_event!(SearchStreamEvent::Error {
                    code: "PARSE_ERROR".to_string(),
                    message: format!("{}", e),
                });
                return;
            }
        };
        // NAN-4288: one side each; an empty result is a validation error.
        let adjusted_time_range =
            match super::apply_time_bounds(&request.time_range, earliest_bound, latest_bound) {
                Ok(range) => range,
                Err(error) => {
                    send_event!(SearchStreamEvent::Error {
                        code: "VALIDATION_ERROR".to_string(),
                        message: error.to_string(),
                    });
                    return;
                }
            };

        let mut query = match parse_query(&cleaned_query) {
            Ok(q) => q,
            Err(e) => {
                send_event!(SearchStreamEvent::Error {
                    code: "PARSE_ERROR".to_string(),
                    message: format!("{}", e),
                });
                return;
            }
        };
        // NAN-5437: the same AI-search command policy as the batch path.
        let ai_allowed = self.query_limits.read().await.ai_allowed_commands().to_vec();
        if let Err(error) = crate::search::ai_command_policy::enforce(
            &request.query,
            &query,
            &ai_allowed,
            "search_stream",
        ) {
            send_event!(SearchStreamEvent::Error {
                code: "VALIDATION_ERROR".to_string(),
                message: error.to_string(),
            });
            return;
        }
        // NAN-3385: same `timechart bins=N` resolution as the batch path.
        crate::query::resolve_timechart_bins(
            &mut query,
            &crate::query::TimeRange { start: adjusted_time_range.start, end: adjusted_time_range.end },
        );

        // NAN-2004: run the SAME input-side field-name validation the batch path
        // applies (core_search.rs, NAN-1354/NAN-1992) so a malformed /
        // injection-shaped field or `rex` capture-group name (e.g. a comma/paren
        // name using `/**/` for whitespace) is rejected HERE too, instead of
        // compiling to a single garbage-named column. `escape_identifier` already
        // neutralizes it in codegen (the payload collapses to one inert quoted
        // alias — no sub-select/currentUser executes), but the streaming path was
        // the one sink that skipped this pre-check; validating on BOTH paths keeps
        // them from drifting if that escape ever regresses. Surfaced as an Error
        // event, matching how this path already reports parse/OOM/time-range
        // errors (the batch path returns an equivalent 400).
        let query_profile = self.dataset_profile(request.dataset.as_deref());
        if let Err(e) = validate_query_field_names(&query, query_profile.as_ref()) {
            send_event!(SearchStreamEvent::Error {
                code: "VALIDATION_ERROR".to_string(),
                message: format!("{}", e),
            });
            return;
        }

        // NAN-806: apply implicit sort after a trailing `stats`/`chart` with a
        // `by` clause so the outer LIMIT returns top-N groups instead of an
        // arbitrary hash-bucket slice. Streamable queries aren't aggregations,
        // so this only changes behavior on the buffered-aggregate path.
        // Warning emission for the streaming path is deferred (would require a
        // dedicated stream event) — the table-view `search()` endpoint already
        // surfaces it.
        let (query, _auto_sort_decision) = apply_auto_sort(query);

        let request_dataset =
            match crate::query::Dataset::parse_optional(request.dataset.as_deref()) {
                Ok(ds) => ds,
                Err(err) => {
                    send_event!(SearchStreamEvent::Error {
                        code: "VALIDATION_ERROR".to_string(),
                        message: err.to_string(),
                    });
                    return;
                }
            };

        // Pre-execution guardrail against unbounded memory (OOM), cost-based
        // like the batch path (NAN-5635).
        if let Err(message) = self
            .admit_oom_risks(
                &query,
                &adjusted_time_range,
                request_dataset,
                &query_id,
                scope,
            )
            .await
        {
            send_event!(SearchStreamEvent::Error {
                code: "VALIDATION_ERROR".to_string(),
                message,
            });
            return;
        }

        // Analyze query for streamability
        let lookup_commands = extract_lookup_commands(&query);
        let inputlookup_commands = extract_inputlookup_commands(&query);
        let prevalence_commands = extract_prevalence_commands(&query);
        let tree_command = extract_tree_command(&query);
        let asset_command = extract_asset_command(&query);
        let cloud_command = extract_cloud_command(&query);
        let ai_command = extract_ai_command(&query);
        let lateral_command = extract_lateral_command(&query);
        let funnel_command = extract_funnel_command(&query);
        // NAN-1868: `| baseline` re-queries in post-processing like asset/cloud —
        // must route through the buffered path or it streams the throwaway fetch.
        let baseline_command = extract_baseline_command(&query);

        // Command-page directives (NAN-1560) short-circuit to a synthetic marker
        // in core_search — force them onto the non-streaming (buffered) path.
        // Single source of truth so a new marker page can't fall through here.
        let is_command_page = is_command_page_marker(determine_display_type(&query));

        let streamable = is_query_streamable(
            &query,
            !lookup_commands.is_empty(),
            !inputlookup_commands.is_empty(),
            !prevalence_commands.is_empty(),
            tree_command.is_some(),
            asset_command.is_some(),
            cloud_command.is_some(),
            ai_command.is_some(),
            lateral_command.is_some(),
            funnel_command.is_some(),
            baseline_command.is_some(),
            is_command_page,
        )
            // NAN-1798 P2: the risk dataset is a derived entity grain whose
            // time bound is constant-true — the streaming path's day-chunk
            // loop relies on the time bound to partition rows, so every chunk
            // would re-emit the SAME full entity set (duplicate rows). Force
            // risk requests onto the buffered path; the grain is
            // entity-cardinality, well within a single response. (A LOGS
            // stream carrying a `[dataset=risk …]` bracket chunks fine — the
            // OUTER logs bound partitions the rows.)
            // NAN-5701: a terminal timechart is presented by `search()` as the
            // complete pivoted bucket set; the raw stream would page it.
            && !crate::search::streaming::ends_in_timechart(&query)
            && !matches!(
                request_dataset,
                // NAN-5612: the derived signals source is window-bound per
                // generation; keep it on the buffered path like risk.
                crate::query::Dataset::Risk | crate::query::Dataset::Signals
            );

        let display_type = determine_display_type(&query);
        let column_order = get_column_order(&query);

        // Send started event
        send_event!(SearchStreamEvent::Started {
            job_id: job_id.clone(),
            query_id: query_id.clone(),
            is_streaming: streamable,
        });

        if streamable && self.backend == SearchBackend::ClickHouse && self.ch_executor.is_some() {
            // ===== STREAMING PATH: Non-aggregate queries =====
            self.execute_streaming_path(
                &request,
                &query,
                &cleaned_query,
                &adjusted_time_range,
                &query_id,
                &event_tx,
                start_time,
                queue_wait_ms,
                display_type,
                column_order,
                scope,
            )
            .await;
        } else {
            // ===== BUFFERED PATH: Aggregate / enriched queries =====
            // Execute full search and deliver all results at once
            self.execute_buffered_path(
                request.clone(),
                &query,
                &cleaned_query,
                &adjusted_time_range,
                &query_id,
                &event_tx,
                start_time,
                queue_wait_ms,
                display_type,
                column_order,
                scope,
            )
            .await;
        }

        // Unregister from tracker
        if let Some(ref req_id) = request.request_id {
            self.query_tracker.unregister(req_id);
        }
    }

    /// Spawn a background task that polls ClickHouse `system.processes` every 500ms
    /// and sends `SearchStreamEvent::Progress` through the given channel.
    /// Returns a `JoinHandle` — caller should `.abort()` it when the query finishes.
    fn spawn_progress_poller(
        ch_client: Option<clickhouse::Client>,
        query_id: &str,
        progress_tx: tokio::sync::mpsc::Sender<crate::search::streaming::SearchStreamEvent>,
    ) -> tokio::task::JoinHandle<()> {
        use crate::search::streaming::SearchStreamEvent;

        // Validate query_id is alphanumeric/hyphens only (UUIDs) to prevent SQL injection
        let safe_qid: String = query_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(500));
            interval.tick().await; // Skip immediate tick

            loop {
                interval.tick().await;

                if let Some(ref client) = ch_client {
                    // NAN-2330: cluster fan-out is performed by the narrow
                    // SQL SECURITY DEFINER view. The runtime key never receives
                    // ClickHouse's broad REMOTE privilege.
                    let progress_source = crate::db::dual_pool::system_processes_source();
                    let progress_sql = format!(
                        "SELECT read_rows, total_rows_approx, elapsed \
                         FROM {} WHERE query_id = '{}'{}",
                        progress_source,
                        safe_qid,
                        crate::db::dual_pool::processes_read_settings(progress_source)
                    );
                    if let Ok(mut cursor) = client.query(&progress_sql).fetch_bytes("JSONEachRow") {
                        let mut bytes = Vec::new();
                        while let Ok(Some(chunk)) = cursor.next().await {
                            bytes.extend_from_slice(&chunk);
                        }
                        if let Ok(text) = String::from_utf8(bytes) {
                            if let Some(line) = text.lines().next() {
                                if let Ok(row) = serde_json::from_str::<serde_json::Value>(line) {
                                    let rows_scanned =
                                        row.get("read_rows").and_then(|v| v.as_u64()).unwrap_or(0);
                                    let rows_total = row
                                        .get("total_rows_approx")
                                        .and_then(|v| v.as_u64())
                                        .unwrap_or(0);
                                    let elapsed =
                                        row.get("elapsed").and_then(|v| v.as_f64()).unwrap_or(0.0);
                                    let percent = if rows_total > 0 {
                                        ((rows_scanned as f64 / rows_total as f64) * 100.0)
                                            .min(99.0) as u8
                                    } else {
                                        0
                                    };

                                    if progress_tx
                                        .send(SearchStreamEvent::Progress {
                                            rows_scanned,
                                            rows_total,
                                            percent,
                                            elapsed_ms: (elapsed * 1000.0) as u64,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        // Receiver dropped — stop polling
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        })
    }

    /// Streaming execution path: sends result rows incrementally as ClickHouse returns them.
    ///
    /// Splits the time range into daily chunks (newest first) matching ClickHouse's
    /// `toYYYYMMDD(timestamp)` partitions. Each single-partition query sorts quickly
    /// and streams rows immediately instead of buffering the full ORDER BY across the
    /// entire time range.
    async fn execute_streaming_path(
        &self,
        request: &SearchRequest,
        query: &crate::query::Query,
        cleaned_query: &str,
        adjusted_time_range: &TimeRangeInput,
        query_id: &str,
        event_tx: &tokio::sync::mpsc::Sender<crate::search::streaming::SearchStreamEvent>,
        start_time: Instant,
        queue_wait_ms: u64,
        display_type: DisplayType,
        column_order: Option<Vec<String>>,
        scope: &ScopeSet,
    ) {
        use crate::query::QueryOptions;
        use crate::search::streaming::{
            chunk_plan, compute_daily_chunks, ChunkPlan, SearchStreamEvent, StreamingChunk,
        };

        let ch_executor = match self.ch_executor.as_ref() {
            Some(e) => e,
            None => {
                let _ = event_tx
                    .send(SearchStreamEvent::Error {
                        code: "CONFIG_ERROR".to_string(),
                        message: "ClickHouse not configured".to_string(),
                    })
                    .await;
                return;
            }
        };

        let is_aggregation = query_has_aggregation(query);

        let stream_dataset = match crate::query::Dataset::parse_optional(request.dataset.as_deref()) {
            Ok(ds) => ds,
            Err(err) => {
                let _ = event_tx
                    .send(SearchStreamEvent::Error {
                        code: "VALIDATION_ERROR".to_string(),
                        message: err.to_string(),
                    })
                    .await;
                return;
            }
        };

        // NAN-5693: aggregations always run as one query over the full window;
        // a raw pipeline is chunked by day only when that cannot change its
        // rows (see `chunk_plan`). A global `head N` caps the rows streamed
        // across ALL chunks, not per chunk.
        let plan = if is_aggregation {
            ChunkPlan::Single
        } else {
            // P2 (review): the time key differs per dataset (`start_time` on spans).
            let time_column = stream_dataset.time_column();
            chunk_plan(query, time_column)
        };
        let page_limit = request
            .limit
            .unwrap_or(self.config.default_limit)
            .min(self.config.max_limit);
        let page_limit = match plan {
            ChunkPlan::Daily { row_cap: Some(cap) } => page_limit.min(cap),
            _ => page_limit,
        };
        // Keep the same two-limit contract as buffered search: generated
        // aggregate SQL has an independent high-cardinality safety ceiling,
        // while request.limit is applied by an outer wrapper to the rows sent.
        let generator_limit = if is_aggregation {
            AGGREGATE_OUTPUT_CAP
        } else {
            page_limit
        };
        let options = QueryOptions {
            use_cache: request.use_cache,
            table_view: request.table_view,
            limit: Some(generator_limit),
            unordered: false,
            omit_settings: false,
        };

        let full_time_range =
            crate::query::TimeRange::new(adjusted_time_range.start, adjusted_time_range.end);

        // NAN-1555: thread the observability dataset (logs|spans|metrics) into the
        // streaming generator. The table-view FIRST PAGE streams, so without this
        // the `dataset` selector was silently ignored on the streaming path (only
        // the non-streaming `core_search` path threaded it) — a `dataset=spans`
        // search ran against `logs` and returned 0. `Dataset::Logs` is left
        // untouched (byte-identical). Streamed queries are non-aggregate, so the
        // metrics rollup routing (aggregate-only) does not apply here.
        let stream_gen = {
            let dataset = stream_dataset;
            // NAN-1798 P2: the derived risk base needs the per-request
            // decay/cleared config resolved BEFORE any dataset swap, same as
            // core_search — otherwise a streamed table-view first page (or a
            // streamed logs query carrying a `[dataset=risk …]` bracket)
            // would silently compute default-config scores. Same cheap
            // textual pre-filter as core_search for the subsearch case.
            // NAN-2009 (F20/F21): carry the caller's source-scope deny-set so the
            // resolve_identity ASOF join to identity_observations (a dataset the
            // nPL-text gate does not cover) filters its build side. Empty
            // deny-set = byte-identical SQL.
            let mut generator = self.sql_generator(crate::query::GeneratorScope::viewer(scope));
            if super::touches_risk_dataset(request.dataset.as_deref(), &request.query) {
                generator = generator.with_risk_config(self.risk_query_config.resolve_for_scope(scope).await);
            }
            if dataset == crate::query::Dataset::Logs {
                generator
            } else {
                generator.with_dataset(dataset)
            }
        };

        // For non-aggregate queries, run a count query in parallel so metadata
        // reports the real total. For aggregation, the total is the row count
        // of the streamed output (number of groups).
        // NAN-1428: companions carry derived ids ({query_id}-count / -hist) and
        // the resolved per-priority settings, so a disconnect/cancel kills them
        // along with the chunk queries and admission limits bound them.
        let count_handle = if !is_aggregation {
            // NAN-1635 (finding 3.4): the companion must count the FULL match
            // set. The data `options` bake `limit: Some(page)` — counting that
            // SQL as-is would report min(total, page). Regenerate with
            // `limit: None` (user `| head N` caps survive: they are query
            // semantics per the QueryOptions contract) and `unordered` (the
            // trailing ORDER BY is dead weight under the count(*) wrap).
            let count_options = QueryOptions {
                limit: None,
                unordered: true,
                ..options.clone()
            };
            let count_sql = stream_gen
                .generate_with_options(query, &full_time_range, &count_options)
                .ok();
            let count_executor = ch_executor.clone();
            let count_qid = crate::search::companion_query_id::CompanionQuery::Count.query_id(&query_id);
            let count_settings = self.active_ch_settings.clone();
            Some(tokio::spawn(super::super::request_actor::inherit(async move {
                if let Some(sql) = count_sql {
                    count_executor
                        .quick_count(&sql, Some(&count_qid), count_settings.as_ref())
                        .await
                        .ok()
                } else {
                    None
                }
            })))
        } else {
            None
        };

        // Start histogram query in parallel with chunk streaming — it only needs
        // the base query and full time range, so it can run independently.
        //
        // NAN-1429: skipped when the UI never renders a timeline for this
        // display type (same gate as the sync path in core_search.rs).
        let histogram_handle = if !request.skip_histogram
            && super::display_type_renders_timeline(display_type)
        {
            let search_service = self.clone();
            let histogram_query = cleaned_query.to_string();
            let histogram_time_range = adjusted_time_range.clone();
            let hist_qid = crate::search::companion_query_id::CompanionQuery::Hist.query_id(&query_id);
            let hist_deny = scope.deny_set().clone();
            // NAN-1557: the timeline reads the same dataset as the results.
            let histogram_dataset = stream_dataset;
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

        let mut batch_index: u32 = 0;
        let mut cumulative_count: u64 = 0;
        let mut aggregate_total_count: Option<u64> = None;
        let mut chunks_queried: usize = 0;

        // Aggregations, and raw pipelines whose rows depend on the whole window
        // (a global sort, dedup, join, …), run a single query across the full
        // time range — daily chunking would sort/aggregate each day on its own.
        // Row-local pipelines split into daily chunks for partition-aligned
        // streaming.
        let chunk_ranges: Vec<(chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)> =
            match plan {
                ChunkPlan::Single => vec![(adjusted_time_range.start, adjusted_time_range.end)],
                ChunkPlan::Daily { .. } => {
                    compute_daily_chunks(adjusted_time_range.start, adjusted_time_range.end)
                }
            };

        for (chunk_idx, (chunk_start, chunk_end)) in chunk_ranges.iter().enumerate() {
            let remaining = page_limit.saturating_sub(cumulative_count as usize);
            if remaining == 0 {
                break;
            }
            chunks_queried += 1;

            // Generate SQL for this chunk's time range
            let chunk_time_range = crate::query::TimeRange::new(*chunk_start, *chunk_end);
            let chunk_sql = match stream_gen.generate_with_options(
                query,
                &chunk_time_range,
                &options,
            ) {
                Ok(s) => s,
                Err(e) => {
                    let _ = event_tx.send(chunk_sql_gen_failure_event(&e)).await;
                    return;
                }
            };

            // Inject per-chunk LIMIT with offset=0.  Streaming delivers rows
            // newest-first across partition chunks, so the global request.offset
            // is intentionally not applied here (offset-based pagination is only
            // meaningful for the non-streaming path).
            let paginated_sql = if is_aggregation {
                // The generated LIMIT is the internal aggregate-output cap.
                // Apply the caller page outside it and carry the bounded total
                // in-band so normal pages remain one ClickHouse query.
                super::execution::clickhouse_executor::wrap_aggregation_with_pagination(
                    &chunk_sql, remaining, 0,
                )
            } else {
                debug_assert!(
                    request.offset.unwrap_or(0) == 0,
                    "streaming path does not support offset-based pagination"
                );
                super::execution::clickhouse_executor::inject_limit_offset(
                    &chunk_sql, remaining, 0,
                )
            };

            // NAN-5723: chunks alternate between two derived ids (they run
            // one after another), so cancel can kill them by exact id.
            let chunk_qid =
                crate::search::companion_query_id::CompanionQuery::stream_chunk(chunk_idx)
                    .query_id(query_id);

            // Spawn progress polling for this chunk
            let progress_handle =
                Self::spawn_progress_poller(self.ch_client.clone(), &chunk_qid, event_tx.clone());

            // Create channel for streaming chunks from executor
            let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::channel::<StreamingChunk>(32);

            // Spawn the ClickHouse streaming executor for this chunk
            let executor = ch_executor.clone();
            let sql_clone = paginated_sql.clone();
            let qid_clone = chunk_qid.clone();
            let settings = self.active_ch_settings.clone();
            // NAN-1848: same contract as the buffered path — a grouped query's
            // keys are its rows' identity and must not be pruned when empty.
            let grouped_output = query_produces_grouped_rows(query);
            let exec_handle = tokio::spawn(super::super::request_actor::inherit(async move {
                executor
                    .execute_dynamic_query_streaming(
                        &sql_clone,
                        &qid_clone,
                        settings.as_ref(),
                        chunk_tx,
                        grouped_output,
                    )
                    .await
            }));

            // Forward streaming chunks as SSE events
            let mut chunk_errored = false;
            loop {
                // NAN-4915: race the chunk against the consumer going away. An
                // aggregation chunk sends nothing until it finishes, so the
                // send-failure check below would only notice a disconnected
                // client — or an interactive stream handed off to a background
                // job — after ClickHouse had done all the work. KILL the chunk
                // query as soon as the receiver is dropped instead.
                let chunk = tokio::select! {
                    biased;
                    _ = event_tx.closed() => {
                        progress_handle.abort();
                        exec_handle.abort();
                        abort_companions(&count_handle, &histogram_handle);
                        // NAN-5723: kill the chunk AND the count/hist companions.
                        let _ = self.cancel_query(query_id).await;
                        return;
                    }
                    next = chunk_rx.recv() => match next {
                        Some(chunk) => chunk,
                        None => break,
                    },
                };
                match chunk {
                    StreamingChunk::Rows(mut rows) => {
                        if is_aggregation {
                            aggregate_total_count =
                                take_aggregation_total(&mut rows).or(aggregate_total_count);
                        }
                        let count = rows.len() as u64;
                        cumulative_count += count;
                        if event_tx
                            .send(SearchStreamEvent::Rows {
                                rows,
                                batch_index,
                                cumulative_count,
                            })
                            .await
                            .is_err()
                        {
                            // Client disconnected — abort
                            progress_handle.abort();
                            exec_handle.abort();
                            abort_companions(&count_handle, &histogram_handle);
                            let _ = self.cancel_query(query_id).await;
                            return;
                        }
                        batch_index += 1;
                    }
                    StreamingChunk::Error(msg) => {
                        let _ = event_tx
                            .send(SearchStreamEvent::Error {
                                code: "QUERY_ERROR".to_string(),
                                message: msg,
                            })
                            .await;
                        progress_handle.abort();
                        chunk_errored = true;
                        break;
                    }
                }
            }

            // Clean up this chunk's progress poller and executor
            progress_handle.abort();
            if chunk_errored {
                return;
            }
            if let Ok(Err(e)) = exec_handle.await {
                // NAN-5161: masked like the batch path; full detail logged.
                // NAN-5817: at WARN when the query, not the platform, failed.
                crate::search::log_search_failure!(e, "Streaming search chunk failed");
                let _ = event_tx
                    .send(SearchStreamEvent::Error {
                        code: "QUERY_ERROR".to_string(),
                        message: crate::search::client_error_message(&e),
                    })
                    .await;
                return;
            }

            // If we've hit the limit, stop querying further chunks
            if cumulative_count as usize >= page_limit {
                break;
            }
        }

        // Detect if we stopped early (didn't query all chunks) due to LIMIT
        let chunks_queried_all =
            plan == ChunkPlan::Single || chunks_queried >= chunk_ranges.len();

        let execution_time_ms = start_time.elapsed().as_millis() as u64;

        // For non-aggregate queries, use the parallel count query result.
        // For aggregation, the total is just how many groups were streamed.
        let real_total = if let Some(handle) = count_handle {
            handle
                .await
                .ok()
                .flatten()
                .unwrap_or(cumulative_count)
                .min(self.config.max_limit as u64)
        } else {
            aggregate_total_count.unwrap_or(cumulative_count)
        };

        // Collect histogram from the parallel task spawned before chunk streaming
        let histogram = if let Some(handle) = histogram_handle {
            handle.await.ok().flatten()
        } else {
            None
        };

        // Analyze query cost and merge with runtime warnings
        let cost_analysis = crate::query::analyze_query_cost(query);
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

        // NAN-5285 (F9): on OCSF, say that a displayed `action` is the activity.
        if let Some(w) = crate::search::query_processing::ocsf_action_column_note(
            query,
            self.active_profile.id() == crate::schema::SchemaId::Ocsf,
        ) {
            all_warnings.push(w);
        }

        // See `should_emit_partial_time_range_warning` for rationale.
        if should_emit_partial_time_range_warning(
            chunks_queried_all,
            cumulative_count,
            self.config.max_limit,
        ) {
            let total_chunks = chunk_ranges.len();
            let oldest_covered = chunk_ranges
                .iter()
                .take(chunks_queried)
                .last()
                .map(|(start, _)| start.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_default();
            let requested_start = adjusted_time_range.start.format("%Y-%m-%d %H:%M:%S UTC").to_string();
            all_warnings.push(QueryWarningOutput {
                severity: "warning".to_string(),
                code: "PARTIAL_TIME_RANGE".to_string(),
                message: format!(
                    "Query matched more than {} rows (the maximum). Scanned {} of {} daily partitions \
                     before hitting the cap. Only data from {} onward is included; the requested range \
                     started at {}.",
                    self.config.max_limit, chunks_queried, total_chunks, oldest_covered, requested_start
                ),
                suggestion: Some(
                    "Narrow the time range or add filters to scan the full requested range".to_string()
                ),
                impact: Some(
                    "Events from older days in the requested time range were not searched".to_string()
                ),
            });
        }

        let (warnings_output, cost_score) = if all_warnings.is_empty() {
            (None, None)
        } else {
            (Some(all_warnings), Some(cost_analysis.estimated_cost))
        };

        // Send metadata with real total (not just delivered rows)
        let _ = event_tx
            .send(SearchStreamEvent::Metadata {
                total_count: real_total,
                execution_time_ms,
                server_wall_ms: Some(start_time.elapsed().as_millis() as u64 + queue_wait_ms),
                queue_wait_ms: Some(queue_wait_ms),
                fields: Vec::new(), // Field stats calculated separately
                histogram,
                warnings: warnings_output,
                cost_score,
                display_type: Some(display_type),
                column_order,
                generated_sql: None,
            })
            .await;

        // Send completed
        let _ = event_tx
            .send(SearchStreamEvent::Completed {
                total_rows_delivered: cumulative_count,
            })
            .await;
    }

    /// Buffered execution path: runs the full search and delivers all results at once via SSE.
    ///
    /// `request` carries the ORIGINAL (un-enforced) query text: `search()`
    /// applies the source-scope injection itself, so passing the pre-enforced
    /// text here would double-gate (NAN-1799).
    async fn execute_buffered_path(
        &self,
        request: SearchRequest,
        _query: &crate::query::Query,
        _cleaned_query: &str,
        _adjusted_time_range: &TimeRangeInput,
        query_id: &str,
        event_tx: &tokio::sync::mpsc::Sender<crate::search::streaming::SearchStreamEvent>,
        start_time: Instant,
        queue_wait_ms: u64,
        _display_type: DisplayType,
        _column_order: Option<Vec<String>>,
        scope: &ScopeSet,
    ) {
        use crate::search::streaming::SearchStreamEvent;

        // Spawn progress polling for this query too
        let progress_handle =
            Self::spawn_progress_poller(self.ch_client.clone(), query_id, event_tx.clone());

        // Execute full search. NAN-3077: a `| lateral` here paints its
        // cumulative graph after each hop through `view_update` events.
        let result = crate::search::streaming::LATERAL_VIEW_SINK
            .scope(event_tx.clone(), self.search(request, scope))
            .await;
        progress_handle.abort();

        match result {
            Ok(response) => {
                let row_count = response.results.len() as u64;

                // Send all rows in one batch
                if !response.results.is_empty() {
                    if event_tx
                        .send(SearchStreamEvent::Rows {
                            rows: response.results,
                            batch_index: 0,
                            cumulative_count: row_count,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }

                // Send metadata
                let _ = event_tx
                    .send(SearchStreamEvent::Metadata {
                        total_count: response.total_count,
                        execution_time_ms: response.execution_time_ms,
                        server_wall_ms: Some(start_time.elapsed().as_millis() as u64 + queue_wait_ms),
                        queue_wait_ms: Some(queue_wait_ms),
                        fields: response.fields,
                        histogram: response.histogram,
                        warnings: response.warnings,
                        cost_score: response.cost_score,
                        display_type: response.display_type,
                        column_order: response.column_order,
                        generated_sql: response.generated_sql,
                    })
                    .await;

                // Send completed
                let _ = event_tx
                    .send(SearchStreamEvent::Completed {
                        total_rows_delivered: row_count,
                    })
                    .await;
            }
            Err(e) => {
                // NAN-5161: masked like the batch path; full detail logged.
                // NAN-5817: at WARN when the query, not the platform, failed.
                crate::search::log_search_failure!(e, "Buffered streaming search failed");
                let _ = event_tx
                    .send(SearchStreamEvent::Error {
                        code: "QUERY_ERROR".to_string(),
                        message: crate::search::client_error_message(&e),
                    })
                    .await;
            }
        }
    }
}

/// Remove the executor's in-band aggregate total before rows cross the SSE API.
/// Every non-empty page carries the same window count, so reading the first is
/// sufficient and keeps aggregate pages to one ClickHouse query.
fn take_aggregation_total(rows: &mut [serde_json::Value]) -> Option<u64> {
    let mut total_count = None;
    for row in rows {
        if let Some(object) = row.as_object_mut() {
            if total_count.is_none() {
                total_count = object
                    .get("_total_count")
                    .and_then(serde_json::Value::as_u64);
            }
            object.remove("_total_count");
        }
    }
    total_count
}

/// Gate for the `PARTIAL_TIME_RANGE` warning.
///
/// The warning fires only when the scan stopped before covering every daily
/// partition *and* the row accumulator reached the global `max_limit` ceiling.
/// Early-exit that merely fills a smaller `request.limit` is not surfaced:
/// streaming reads newest partition first with `ORDER BY timestamp DESC`, so
/// the returned rows are the newest N matches in the range by definition,
/// and `total_count` metadata already reports the true total.
fn should_emit_partial_time_range_warning(
    chunks_queried_all: bool,
    cumulative_count: u64,
    max_limit: usize,
) -> bool {
    !chunks_queried_all && cumulative_count as usize >= max_limit
}

/// ClickHouse settings for a streaming search (NAN-4957 review): the
/// priority's settings with `max_memory_usage` clamped to the deployment /
/// server-derived ceiling, exactly as the batch path
/// (`SearchService::ch_settings_for_priority`).
pub(crate) fn streaming_ch_settings(
    priority: super::admission::QueryPriority,
    ceiling: Option<u64>,
) -> super::admission::ClickHouseQuerySettings {
    priority.to_ch_settings_with_memory_ceiling(ceiling)
}

/// The stream event for a chunk whose SQL generation failed, logged on the way
/// out.
///
/// NAN-5161: the client message follows the batch path's guardrail-vs-internal
/// rule. NAN-5817: so does the log level. A user's query mistake
/// (`Invalid query: Unknown eval function ...`) logs at WARN; only an internal
/// generation failure logs at ERROR, which Sentry turns into an error event.
fn chunk_sql_gen_failure_event(
    e: &crate::query::SqlGenError,
) -> crate::search::streaming::SearchStreamEvent {
    let error = SearchError::SqlGenError(e.to_string());
    crate::search::log_search_failure!(error, "Streaming chunk SQL generation failed");
    crate::search::streaming::SearchStreamEvent::Error {
        code: "SQL_GEN_ERROR".to_string(),
        message: crate::search::client_error_message(&error),
    }
}

#[cfg(test)]
#[path = "streaming_log_level_tests.rs"]
mod streaming_log_level_tests;

#[cfg(test)]
#[path = "streaming_ceiling_tests.rs"]
mod streaming_ceiling_tests;

#[cfg(test)]
mod tests {
    use super::{should_emit_partial_time_range_warning as gate, take_aggregation_total};

    const MAX: usize = 1_000_000;

    #[test]
    fn no_warning_when_ui_page_size_filled_from_newest_partition() {
        // User asked for 50, backend stopped after today's partition had 50.
        // Not all chunks queried, but cumulative is far below max_limit.
        assert!(!gate(false, 50, MAX));
    }

    #[test]
    fn no_warning_when_all_chunks_scanned() {
        // Every partition was scanned even if cumulative happened to hit max.
        // `chunks_queried_all` is true → never truncated the range.
        assert!(!gate(true, MAX as u64, MAX));
        assert!(!gate(true, 0, MAX));
    }

    #[test]
    fn warning_when_scan_hits_max_limit_and_range_incomplete() {
        // Genuinely broad query: cap reached, older partitions skipped.
        assert!(gate(false, MAX as u64, MAX));
    }

    #[test]
    fn no_warning_just_below_max_limit() {
        // Boundary: cumulative one row short of max does not trip the gate.
        assert!(!gate(false, (MAX - 1) as u64, MAX));
    }

    #[test]
    fn warning_when_cumulative_exceeds_max_limit() {
        // Should never happen in practice (per-chunk LIMIT caps scanning),
        // but if cumulative somehow exceeds max, still fire the warning.
        assert!(gate(false, (MAX + 1) as u64, MAX));
    }

    #[test]
    fn aggregation_path_never_warns() {
        // Aggregation sets chunks_queried_all=true unconditionally
        // (see execute_streaming_path) so this branch is unreachable for it.
        assert!(!gate(true, u64::MAX, MAX));
    }

    #[test]
    fn streaming_aggregation_uses_in_band_total_without_leaking_it() {
        let mut rows = vec![
            serde_json::json!({ "dest_ip": "10.0.0.1", "count": 9, "_total_count": 73 }),
            serde_json::json!({ "dest_ip": "10.0.0.2", "count": 8, "_total_count": 73 }),
        ];

        assert_eq!(take_aggregation_total(&mut rows), Some(73));
        assert!(rows.iter().all(|row| row.get("_total_count").is_none()));
    }

    #[test]
    fn streaming_path_rejects_rex_capture_name_injection() {
        // NAN-2004: `search_streaming` now runs the SAME field-name validation
        // (`validate_query_field_names`) the batch path does, so an
        // injection-shaped `rex` capture name — comma/paren using `/**/` for
        // whitespace, which slips past the space check — is rejected on the
        // streaming path instead of compiling to one inert garbage-named column.
        // `escape_identifier` still neutralizes it in codegen; this guards the
        // parse-time layer the streaming path was previously missing. The check is
        // profile-independent (a comma/paren name is invalid under any schema), so
        // the no-profile `validate_query_fields` is an exact proxy for the wrapper.
        use crate::query::{parse_query, validation::validate_query_fields};
        for q in [
            r#"* | stats count() as total | rex field=total "(?<a,version()/**/v,hostName()/**/h,currentUser()/**/u>\w+)""#,
            r#"* | stats count() as total | rex field=total "(?<a,(SELECT/**/count()/**/FROM/**/logs)/**/logrows,currentUser()/**/u>\w+)""#,
        ] {
            let query = parse_query(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
            assert!(
                !validate_query_fields(&query).is_empty(),
                "streaming path must reject injection-shaped rex capture name: {q}"
            );
        }
        // A legit capture name still validates cleanly on the streaming path.
        let ok = parse_query(r#"* | stats count() as total | rex field=total "(?<digits>\d+)""#)
            .unwrap();
        assert!(
            validate_query_fields(&ok).is_empty(),
            "legit rex capture name must not be rejected on the streaming path"
        );
    }
}

/// Abort the streaming path's spawned count / histogram tasks (NAN-5723).
/// Aborting drops the client future only; the caller still KILLs the queries.
fn abort_companions<A, B>(
    count: &Option<tokio::task::JoinHandle<A>>,
    hist: &Option<tokio::task::JoinHandle<B>>,
) {
    if let Some(h) = count {
        h.abort();
    }
    if let Some(h) = hist {
        h.abort();
    }
}
