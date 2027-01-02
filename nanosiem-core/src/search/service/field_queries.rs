// SPDX-License-Identifier: AGPL-3.0-or-later

use super::lateral::source_scope_bound_predicate;
use super::*;
use crate::auth::ScopeSet;
use crate::search::companion_query_id::CompanionQuery;
use crate::query::escape_identifier;
use crate::sql_hygiene::escape_sql_string;
use std::collections::BTreeSet;
// `MATERIALIZED_COLUMNS` is only referenced by the unit tests below (the UDM
// materialized set passed to `build_fetch_log_sql`); production callers pass the
// active profile's columns. Scoped to test builds to avoid an unused-import warning.
#[cfg(test)]
use crate::query::MATERIALIZED_COLUMNS;

impl SearchService {
    /// Get field statistics for a query, gated by the admission controller
    /// (NAN-1427).
    ///
    /// The field-stats companion is the heaviest query a search fans out to
    /// (measured 8.4x the data query's read bytes for the full ~90-column
    /// set), and the `/api/search/field-stats` endpoint fires after every
    /// Search-page search — previously with no admission permit, no query_id,
    /// and no per-priority settings. This wrapper:
    ///
    /// 1. Acquires an admission permit (N analysts no longer means N
    ///    concurrent unbounded all-column scans),
    /// 2. Applies the priority's `ClickHouseQuerySettings`,
    /// 3. Runs the stats query under the derived `{request_id}-fstats` id so
    ///    `DELETE /api/search/{request_id}` cancels it (NAN-1428).
    pub async fn get_field_stats_with_admission(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        requested_columns: Option<&[String]>,
        request_id: Option<&str>,
        user_id: uuid::Uuid,
        priority: super::admission::QueryPriority,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<FieldStatsOutcome, SearchError> {
        let derived_qid = request_id.map(|r| crate::search::companion_query_id::CompanionQuery::Fstats.query_id(r));

        // No controller wired up → no gating, run directly (tests,
        // single-tenant deployments) — mirrors `search_with_admission`.
        let Some(controller) = self.admission_controller.clone() else {
            return self
                .get_field_stats_for_query(
                    query,
                    time_range,
                    requested_columns,
                    derived_qid.as_deref(),
                    dataset,
                    scope,
                )
                .await;
        };

        let job_id = uuid::Uuid::now_v7().to_string();
        // NAN-3299: field stats are a companion of the rows search, so they
        // admit in the auxiliary lane: capped below the per-user limit and
        // queued behind rows searches, never starving the run's own rows.
        let _permit = controller
            .acquire_in_lane(
                &job_id,
                user_id,
                priority,
                super::super::admission::AdmissionLane::Auxiliary,
            )
            .await
            .map_err(|e| SearchError::AdmissionDenied(e.to_string()))?;

        let mut service = self.clone();
        service.active_ch_settings = Some(service.ch_settings_for_priority(priority));
        // _permit drops at end of scope, freeing the slot.
        service
            .get_field_stats_for_query(
                query,
                time_range,
                requested_columns,
                derived_qid.as_deref(),
                dataset,
                scope,
            )
            .await
    }

    /// NAN-5485: split the profile's verbatim-original-event column (OCSF
    /// `raw_data`) out of a field-stats column set. It is counted, not
    /// aggregated: unique per event, its topK(100) was 100 arbitrary raw events
    /// and ~80% of the stats query's bytes. The panel still lists it (with its
    /// count) and loads its values on expand. Every other column is kept: no
    /// column is ever dropped for being "probably empty".
    pub(crate) fn split_presence_only_columns(
        profile: &dyn crate::schema::SchemaProfile,
        mut columns: Vec<String>,
    ) -> (Vec<String>, Vec<String>) {
        let mut presence_only = Vec::new();
        if profile.id() == crate::schema::SchemaId::Ocsf {
            if let Some(i) = columns.iter().position(|c| c == "raw_data") {
                presence_only.push(columns.remove(i));
            }
        }
        (columns, presence_only)
    }

    /// Get field statistics for a query (async, separate from main search)
    ///
    /// This endpoint is designed to be called separately from the main search,
    /// allowing the UI to display search results immediately while field stats
    /// load in the background. Uses topK + uniq for efficient cardinality.
    ///
    /// `requested_columns` (NAN-1427) restricts the stat'd column set: the
    /// companion's read bytes scale with the number of columns aggregated
    /// (topK+uniq per column), so computing stats over only the columns the
    /// caller actually renders is the effective I/O lever (measured 50x on
    /// the audit dataset). Requested names are intersected with the live
    /// table inventory — unknown names are dropped, and an empty intersection
    /// falls back to the full inventory so a stale client column list cannot
    /// blank the field panel. `None` keeps today's full-inventory behavior.
    pub async fn get_field_stats_for_query(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        requested_columns: Option<&[String]>,
        query_id: Option<&str>,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<FieldStatsOutcome, SearchError> {
        if let Some(ref external_executor) = self.external_executor {
            let (query, dataset_owned) =
                crate::search::query_processing::resolve_dataset_selector(query, dataset)?;
            let dataset = dataset_owned.as_deref();
            super::check_dataset_access(scope, dataset, &query)?;
            let (query, time_range) =
                super::apply_query_time_bounds_at(&query, time_range, chrono::Utc::now())?;
            return external_executor
                .get_field_stats(&query, &time_range, requested_columns, dataset, scope)
                .await;
        }

        // Only supported for ClickHouse backend
        if self.backend != SearchBackend::ClickHouse {
            return Ok(FieldStatsOutcome::default());
        }

        let ch_executor = self.ch_executor.as_ref().ok_or_else(|| {
            SearchError::DatabaseError(sqlx::Error::Configuration(
                "ClickHouse client not configured".into(),
            ))
        })?;

        // NAN-5485: in-query `earliest=` / `latest=` set the window exactly as
        // they do for the rows search (`parse_query` drops the tokens, so the
        // stats would otherwise cover the picker's window, not the results').
        // NAN-5612: a leading `dataset=<name>` selects the dataset.
        let (query, dataset_owned) = crate::search::query_processing::resolve_dataset_selector(query, dataset)?;
        let dataset = dataset_owned.as_deref();
        let (query, time_range) = super::apply_query_time_bounds_at(&query, time_range, chrono::Utc::now())?;
        let time_range = &time_range;

        // NAN-1799: inject the caller's source-scope exclusion before the
        // parse — the companion aggregates over the base search's WHERE, so
        // an ungated text here would leak denied sources' values into the
        // field panel. Empty deny-set → text unchanged. NAN-5612: plus the
        // dataset permission check.
        let query = crate::search::query_processing::enforce_viewer_scope(&query, dataset, scope)?;

        // Parse and validate the query
        let parsed_query = parse_query(&query).map_err(|e| convert_parse_error(e))?;

        // Extract just the base search expression (strip pipeline commands)
        let base_query = extract_base_search(&parsed_query);

        // Build time range
        let tr = TimeRange::new(time_range.start, time_range.end);

        // Generate base SQL for the query, retargeted to the per-query dataset's
        // OTLP table (NAN-1559) — without this the spans/metrics base SQL was
        // generated against `logs` and the companion enumerated UDM columns,
        // producing ClickHouse 47 `Unknown expression identifier`. Logs unchanged.
        let base_sql = self
            .dataset_generator(dataset, &query, scope)
            .await
            .generate(&base_query, &tr)
            .map_err(|e| SearchError::SqlGenError(e.to_string()))?;

        // Enumerate the columns of the per-query DATASET's table, not a hardcoded
        // `logs`. `system.columns` reflects the underlying local MergeTree, so
        // pass the bare local table name (UDM `logs` / OCSF `ocsf_logs` /
        // `otel_spans` / `otel_metrics`) — never the `_distributed` read alias
        // (NAN-1241/NAN-1559).
        let profile = self.dataset_profile(dataset);
        // NAN-1798 P2: the risk dataset's base is a DERIVED subquery — there is
        // no physical table to introspect, and enumerating the underlying
        // `logs` inventory would wrap UDM columns around the 15-column entity
        // grain (guaranteed CH 47 per column). Its column universe IS the
        // derived projection.
        // NAN-5612: the signals dataset is a derived union too (`detection_path` is
        // not a column of any table).
        let columns = if matches!(profile.id(), crate::schema::SchemaId::Risk | crate::schema::SchemaId::Signals) {
            Self::field_stats_fallback_columns(dataset)
        } else {
            // Enumerate the columns of the per-query DATASET's table, not a
            // hardcoded `logs`. `system.columns` reflects the underlying local
            // MergeTree, so pass the bare local table name (UDM `logs` / OCSF
            // `ocsf_logs` / `otel_spans` / `otel_metrics`) — never the
            // `_distributed` read alias (NAN-1241/NAN-1559). The profile's
            // materialized re-add list scopes the inventory to columns
            // resolvable inside a CTE wrap and keeps internal bookkeeping
            // (e.g. OCSF `event_bytes`) out of the field panel (NAN-1397).
            let logs_table = crate::schema::logs_table_for(profile.id());
            ch_executor
                .get_table_columns(
                    logs_table,
                    profile.materialized_columns(),
                    profile.default_view_renames(),
                )
                .await
                .unwrap_or_else(|e| {
                    // NAN-1559: dataset-correct fallback — a UDM list here over an
                    // `otel_spans`/`otel_metrics` base would re-trigger CH 47.
                    warn!(
                        "Failed to get table columns for field stats, using dataset defaults: {}",
                        e
                    );
                    Self::field_stats_fallback_columns(dataset)
                })
        };

        // NAN-1427: reduce the column set to what the caller requested
        // (intersected with the live inventory). Falls back to the full
        // inventory when nothing is requested or nothing intersects.
        let inventory_len = columns.len();
        let columns = select_field_stats_columns(columns, requested_columns);
        if columns.len() < inventory_len {
            info!(
                "Field stats column set reduced to {} of {} inventory columns",
                columns.len(),
                inventory_len
            );
        }

        // Build and execute field stats SQL (topK + uniq for each column).
        // NAN-1506: bound the scan to FIELD_STATS_ROW_CAP rows. topK/uniq over
        // many columns is a full-window scan otherwise (12.6s for 20 cols / 24h /
        // 22M rows on Saturn; timeout for the full inventory). Tight windows
        // (≤ cap matching rows) stay exact; large windows become a fast
        // PK-order sample. Per-field drill-in stays exact + unbounded.
        //
        // NAN-1591: a requested column can exist in the local-table inventory yet
        // be unresolvable in the query's actual target — an ALIAS column
        // (computed, not on the Distributed wrapper) or a column that drifted off
        // the wrapper (span_id/tags/trace_id before a cluster re-sync). The field
        // panel is best-effort, so a single bad column must NOT 400 the whole
        // request: drop the offender ClickHouse names and retry, rather than
        // failing every other column's stats. Bounded by the column count.
        let (mut columns, mut presence_only) = Self::split_presence_only_columns(profile.as_ref(), columns);
        if columns.is_empty() && presence_only.is_empty() {
            return Err(SearchError::SqlGenError(
                "field stats: no column of this dataset can be aggregated".to_string(),
            ));
        }
        let mut dropped_columns = false;
        loop {
            let field_stats_sql = ClickHouseExecutor::build_field_stats_sql_with_presence(
                &base_sql,
                None,
                &columns,
                Some(FIELD_STATS_ROW_CAP),
                &presence_only,
            );
            info!(
                "Executing async field stats query for {} columns",
                columns.len()
            );
            match ch_executor
                .execute_field_stats_query_with_presence(
                    &field_stats_sql,
                    &columns,
                    &presence_only,
                    query_id,
                    self.active_ch_settings.as_ref(),
                )
                .await
            {
                Ok((fields, rows)) => {
                    info!("Async field stats returned {} fields with data", fields.len());
                    return Ok(FieldStatsOutcome {
                        fields,
                        rows_examined: rows,
                        row_cap: Some(FIELD_STATS_ROW_CAP as u64),
                        columns_dropped: dropped_columns,
                    });
                }
                Err(SearchError::FieldNotFound { field, .. })
                    if columns.iter().chain(presence_only.iter()).any(|c| c == &field) =>
                {
                    presence_only.retain(|c| c != &field);
                    dropped_columns = true;
                    warn!(
                        "Field-stats: column '{}' not resolvable in the query target \
                         (alias/schema drift); dropping it and retrying",
                        field
                    );
                    columns.retain(|c| c != &field);
                    if columns.is_empty() && presence_only.is_empty() {
                        return Err(SearchError::SqlGenError(
                            "field stats: no column of this search could be aggregated".to_string(),
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Get top values for a single field (on-demand, Kibana-style).
    /// This is much more efficient than querying all fields at once.
    #[instrument(skip(self, scope), fields(field = %field, query = %query))]
    pub async fn get_field_values(
        &self,
        field: &str,
        query: &str,
        time_range: &TimeRangeInput,
        limit: usize,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<Vec<FieldValueInfo>, SearchError> {
        if let Some(ref external_executor) = self.external_executor {
            let (query, dataset_owned) =
                crate::search::query_processing::resolve_dataset_selector(query, dataset)?;
            let dataset = dataset_owned.as_deref();
            super::check_dataset_access(scope, dataset, &query)?;
            let (query, time_range) =
                super::apply_query_time_bounds_at(&query, time_range, chrono::Utc::now())?;
            return external_executor
                .get_field_values(field, &query, &time_range, limit, dataset, scope)
                .await;
        }

        // Only supported for ClickHouse backend
        if self.backend != SearchBackend::ClickHouse {
            return Ok(Vec::new());
        }

        let ch_executor = self.ch_executor.as_ref().ok_or_else(|| {
            SearchError::DatabaseError(sqlx::Error::Configuration(
                "ClickHouse client not configured".into(),
            ))
        })?;

        // NAN-1799: gate the drill-in the same way as the search it belongs
        // to — inject the scope exclusion into the text before the parse.
        // NAN-5612: a leading `dataset=` selects the dataset; plus the dataset
        // permission check.
        let (query, dataset_owned) = crate::search::query_processing::resolve_dataset_selector(query, dataset)?;
        let dataset = dataset_owned.as_deref();
        let query = crate::search::query_processing::enforce_viewer_scope(&query, dataset, scope)?;

        // Parse and validate the query
        let parsed_query = parse_query(&query).map_err(|e| convert_parse_error(e))?;

        // Extract just the base search expression, stripping ALL pipeline commands.
        // Stats/table/fields/eval all restrict or reshape columns, making field-values
        // fail with UNKNOWN_IDENTIFIER. The base search has the key filters already.
        let field_values_query = extract_base_search(&parsed_query);

        // Build time range
        let tr = TimeRange::new(time_range.start, time_range.end);

        // Per-query dataset generator (NAN-1559): retargets the base SQL to
        // `otel_spans`/`otel_metrics` AND resolves the field-access expression
        // against the dataset profile (e.g. spans `attributes['k']` MapKey), so a
        // sidebar field drill-in on a spans/metrics search reads the right table
        // and column. Logs unchanged.
        let generator = self
            .dataset_generator(dataset, &query, scope)
            .await;

        // Generate base SQL for the query
        let base_sql = generator
            .generate(&field_values_query, &tr)
            .map_err(|e| SearchError::SqlGenError(e.to_string()))?;

        // Resolve the value returned to the endpoint through the per-query
        // dataset profile. In addition to normal promoted/tail access
        // (NAN-1241/NAN-1559), NAN-2149 makes this the shared display seam for
        // both field-values endpoints: OCSF class-split concepts group on their
        // indexed unified value, and numeric enums display their human label
        // column/table. UDM has neither feature, so its expression — and thus its
        // complete SQL — stays byte-identical.
        let field_expr = generator.field_values_display_expr(field);

        // Build simple GROUP BY query for this single field
        let field_values_sql = ch_executor.build_field_values_sql(&base_sql, &field_expr, limit);
        info!(field = %field, "Executing field values query");
        debug!(
            "Field values SQL: {}",
            crate::text_bounds::prefix_at_most(&field_values_sql, 200)
        );

        // Execute and return
        let values = ch_executor
            .execute_field_values_query(&field_values_sql)
            .await?;
        info!(field = %field, count = values.len(), "Field values query complete");

        Ok(values)
    }

    /// Fetch a single log event by ID
    ///
    /// Used for table_view mode where initial results are fetched with minimal columns,
    /// and full row data is fetched on demand when user expands a row.
    ///
    /// `scope` (NAN-1799, replaces the old `exclude_audit: bool`): every
    /// source_type in the caller's deny-set is filtered at the SQL layer so a
    /// scoped caller cannot retrieve a denied row by direct id lookup. The
    /// handler unions `audit` into the deny-set for callers without
    /// `audit:view`, preserving the NAN-694 behavior (NAN-5793: as the bound
    /// `lower(source_type) NOT IN {nano_source_deny:Array(String)}`).
    ///
    /// NAN-1032: callers should pass `source_type` whenever known so the query can
    /// use the `(source_type, timestamp, ...)` PK index for a tight range read.
    /// Without it, S3-backed historical lookups scan every source_type's marks within
    /// the time window — measured 12–60s on cold cache vs <1s with the filter.
    /// Skips the parallel `count(*)` companion that `execute_clickhouse_sql` adds:
    /// the response carries no count, the count is bounded to {0,1} by `id` + LIMIT 1,
    /// and on S3 it doubles the I/O.
    #[instrument(skip(self, scope))]
    pub async fn fetch_log_by_id(
        &self,
        id: &str,
        time_range: Option<&TimeRangeInput>,
        source_type: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<Option<serde_json::Value>, SearchError> {
        if let Some(ref external_executor) = self.external_executor {
            return external_executor
                .fetch_log_by_id(id, time_range, source_type, scope)
                .await;
        }

        // Profile-aware (NAN-1241): resolve the active schema's logs table
        // (`ocsf_logs` under OCSF) and re-add that profile's materialized columns,
        // not the UDM set. UDM behavior is unchanged (same key, same columns).
        let table = self
            .table_names
            .read(Self::logs_table_key(self.active_profile.as_ref()));
        // NAN-1443: `unmapped` (the OCSF spill) is a MATERIALIZED column excluded
        // from `SELECT *`, and it is NOT in the manifest-derived materialized
        // re-add list — so the row-expand inspector would miss spill fields. The
        // full OCSF `event` is EPHEMERAL, so the promoted columns + `message` +
        // `unmapped` ARE the complete stored record; append `unmapped` for the
        // OCSF row-expand fetch only. It is intentionally NOT added to
        // `materialized_columns()` (which also drives the search-results CTE
        // re-add — every result row would then carry the spill blob).
        let mut mat_cols: Vec<&str> = self.active_profile.materialized_columns().to_vec();
        if self.active_profile.id() == crate::schema::SchemaId::Ocsf {
            mat_cols.push("unmapped");
        }
        let sql = build_fetch_log_sql(
            &table,
            id,
            time_range,
            source_type,
            scope.deny_set(),
            &mat_cols,
            self.active_profile.default_view_renames(),
        );

        debug!("Fetching log by ID: {}", sql);

        // Execute query
        let results = {
            let ch_executor = self.ch_executor.as_ref().ok_or_else(|| {
                SearchError::DatabaseError(sqlx::Error::Configuration(
                    "ClickHouse client not configured".into(),
                ))
            })?;
            // NAN-5793: `build_fetch_log_sql`'s scope predicate is bound.
            ch_executor
                .with_source_scope(scope.deny_set())
                .execute_sql_to_json(&sql)
                .await?
        };

        Ok(results.into_iter().next())
    }

    /// Dataset-aware row-expand fetch (NAN-6140): `POST /api/search/log` with the
    /// `dataset` the search ran against, so expanding a row of a `signals` /
    /// `spans` / `risk` result resolves instead of always probing `logs`.
    ///
    /// - `logs` / `risk`: the logs table (risk rows aggregate the findings stored
    ///   there).
    /// - `signals`: the scheduled finding in the logs table first (the
    ///   `source_type` hint is the MATCHED log's source there, so it is dropped),
    ///   then the real-time `signals` table by `id`, both under the caller's
    ///   source-scope deny-set.
    /// - `spans`: `otel_spans` by `span_id`, only inside the caller's time range
    ///   (span_id has no index; an unbounded probe would scan the table). OTLP
    ///   tables carry no `source_type`, so the deny-set does not apply (as for
    ///   every other spans read).
    /// - `metrics`: points carry no id; always `None`.
    ///
    /// The external executor (nano_ocsf) has no signals / spans tables: it serves
    /// the logs-table lookup only.
    #[instrument(skip(self, scope))]
    pub async fn fetch_log_by_id_in_dataset(
        &self,
        id: &str,
        time_range: Option<&TimeRangeInput>,
        source_type: Option<&str>,
        dataset: crate::query::Dataset,
        scope: &ScopeSet,
    ) -> Result<Option<serde_json::Value>, SearchError> {
        use crate::query::Dataset;
        match dataset {
            Dataset::Logs | Dataset::Risk | Dataset::Deviations => {
                self.fetch_log_by_id(id, time_range, source_type, scope).await
            }
            Dataset::Metrics => Ok(None),
            Dataset::Signals => {
                if let Some(row) = self.fetch_log_by_id(id, time_range, None, scope).await? {
                    return Ok(Some(row));
                }
                if self.external_executor.is_some() {
                    return Ok(None);
                }
                let Some(ch_executor) = self.ch_executor.as_ref() else {
                    return Ok(None);
                };
                let table = self.table_names.read("signals");
                let sql = build_fetch_signal_sql(&table, id, time_range, scope.deny_set());
                debug!("Fetching signal by ID: {}", sql);
                let rows = ch_executor
                    .with_source_scope(scope.deny_set())
                    .execute_sql_to_json(&sql)
                    .await?;
                Ok(rows.into_iter().next())
            }
            Dataset::Spans => {
                if self.external_executor.is_some() {
                    return Ok(None);
                }
                let (Some(tr), Some(ch_executor)) = (time_range, self.ch_executor.as_ref()) else {
                    return Ok(None);
                };
                let table = if self.table_names.is_clustered() {
                    "nanosiem.otel_spans_distributed".to_string()
                } else {
                    "nanosiem.otel_spans".to_string()
                };
                let sql = build_fetch_span_sql(&table, id, tr);
                debug!("Fetching span by ID: {}", sql);
                let rows = ch_executor.execute_sql_to_json(&sql).await?;
                Ok(rows.into_iter().next())
            }
        }
    }

    /// Query logs by a specific UDM field value
    /// This searches across all log sources that have the field mapped
    ///
    /// NAN-1799: the hand-built SQL ANDs the caller's source-scope deny-set
    /// into the WHERE (see `build_udm_field_query`).
    #[instrument(skip(self, scope))]
    pub async fn query_udm_field(
        &self,
        request: UdmFieldQueryRequest,
        scope: &ScopeSet,
    ) -> Result<SearchResponse, SearchError> {
        let start_time = Instant::now();

        // Validate time range
        request.time_range.validate()?;

        // Build the SQL query for the UDM field
        let sql = self.build_udm_field_query(&request, scope.deny_set())?;

        debug!("Generated UDM field query SQL: {}", sql);

        // Apply limit and offset
        let limit = request
            .limit
            .unwrap_or(self.config.default_limit)
            .min(self.config.max_limit);
        let offset = request.offset.unwrap_or(0);

        // Execute the query
        let (results, total_count) = self
            .execute_clickhouse_sql(&sql, limit, offset, false, scope.deny_set())
            .await?;

        // Calculate field statistics
        let mut stats = FieldStatistics::new();
        for row in &results {
            stats.process_row(row);
        }
        let fields = stats.get_field_info(self.config.top_values_count);

        // Generate histogram for UDM field query.
        // NAN-1429: degrade to histogram:null on failure instead of failing
        // the whole query (matches the piped-query path's behavior).
        //
        // NAN-1799: `generate_histogram_for_time_range` counts EVERY source in
        // the window (no per-source filter), so for a scoped caller it would
        // leak denied sources' event volumes into the timeline. Fail closed to
        // no histogram for restricted callers; unrestricted behavior unchanged.
        let histogram = if scope.is_restricted() {
            None
        } else {
            match self
                .generate_histogram_for_time_range(&request.time_range)
                .await
            {
                Ok(h) => Some(h),
                Err(e) => {
                    tracing::warn!("UDM field query histogram failed: {}", e);
                    None
                }
            }
        };

        let execution_time_ms = start_time.elapsed().as_millis() as u64;

        let truncated = request.offset.unwrap_or(0) == 0
            && request.limit.is_none()
            && (results.len() as u64) < total_count;

        // UDM field queries don't get cost analysis (they're simple field lookups)
        // Display type is always Events for UDM field queries
        Ok(SearchResponse {
            results,
            total_count,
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
            warnings: None,
            cost_score: None,
            display_type: Some(DisplayType::Events),
            column_order: None, // UDM field queries don't have column order
            truncated,
            deep_scan: None,
        })
    }

    /// Discovery window for the context-free ext-key enumeration (NAN-2174).
    /// See the fallback branch in [`Self::get_ext_field_names`] for why this is
    /// the real bound on the scan and why it must stay small.
    pub(crate) const EXT_FIELD_NAMES_DISCOVERY_WINDOW_MINUTES: u32 = 15;

    /// The OCSF Extended scan reads only the LAST N minutes of the search range
    /// (NAN-5265). It re-casts the full `event` object per row and the
    /// per-source slice does not bound the read (NAN-2174), so a 7-day Sysmon
    /// search otherwise hit the 10s cap on every run. Same width as the
    /// discovery fallback above, which returned the identical key set as a 3h
    /// window on Saturn; the executor also caps rows read in `break` mode.
    pub(crate) const EXTENDED_FIELD_NAMES_WINDOW_MINUTES: i64 = 15;

    /// Get ext field names that exist in the data, scoped to the active search.
    ///
    /// NAN-1510: when `query` + `time_range` are given, enumeration is scoped to
    /// the SAME predicate (time bounds + base filter) the per-field value fetch
    /// (`get_field_values`) uses — so every key listed has values an expand can
    /// actually return. Previously enumeration was time-window-only (NAN-1505),
    /// so a filtered search listed ext keys from other source types in the window
    /// that then expanded empty ("Values loaded on demand", no entries).
    /// Fallbacks: time-only when no query (historical window), a short recent
    /// window (NAN-2174) when neither — the context-free syntax-highlighter path.
    /// `scope` (NAN-1799): the deny-set exclusion is ANDed into EVERY branch of
    /// the scan predicate below — including the time-only and `now()-3h`
    /// fallbacks, which previously applied NO source gate at all, leaking
    /// audit/denied sources' ext keys to any caller.
    ///
    /// Returns BARE keys relative to the spill column for every profile (UDM
    /// `ext` → `error_code`; OCSF `unmapped` → `event_data.utc_time`). The
    /// caller adds the display/query namespace (`ext.` / `unmapped.`) exactly
    /// once — see [`DynamicFieldBucket`] (NAN-5265).
    pub async fn get_ext_field_names(
        &self,
        query: Option<&str>,
        time_range: Option<&TimeRangeInput>,
        scope: &ScopeSet,
    ) -> Result<Vec<String>, SearchError> {
        self.get_dynamic_field_names(DynamicFieldBucket::Spill, query, time_range, scope)
            .await
    }

    /// Enumerate the on-demand JSON field names of one [`DynamicFieldBucket`],
    /// scoped exactly like [`Self::get_ext_field_names`] (NAN-5265).
    ///
    /// - `Spill`: bare keys of the profile's spill column (`ext` / `unmapped`).
    /// - `Extended`: full dotted OCSF attribute paths stored in `event` that
    ///   have no promoted column (`module.file.company_name`). Each is kept only
    ///   when the active profile resolves that bare name back into `event`, so
    ///   every listed name is a query that reads the value it was listed for.
    ///   Profiles without an extended column (UDM) return an empty list.
    pub async fn get_dynamic_field_names(
        &self,
        bucket: DynamicFieldBucket,
        query: Option<&str>,
        time_range: Option<&TimeRangeInput>,
        scope: &ScopeSet,
    ) -> Result<Vec<String>, SearchError> {
        Ok(self.get_dynamic_field_inventory(bucket, query, time_range, scope, None).await?.names)
    }

    /// [`Self::get_dynamic_field_inventory`] for the Search page (NAN-5485):
    /// admitted in the auxiliary lane like field stats, with that priority's
    /// ClickHouse settings, under the derived `{request_id}-inv-<bucket>` query
    /// id so the search's cancel kills it.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_dynamic_field_inventory_with_admission(
        &self,
        bucket: DynamicFieldBucket,
        query: Option<&str>,
        time_range: Option<&TimeRangeInput>,
        request_id: Option<&str>,
        user_id: uuid::Uuid,
        priority: super::admission::QueryPriority,
        dataset: Option<&str>,
        scope: &ScopeSet,
    ) -> Result<DynamicFieldInventory, SearchError> {
        // The inventory reads the logs table's JSON columns; spans, metrics and
        // risk searches have no such inventory, and say so rather than list
        // log keys as their complete field set.
        if !matches!(dataset.map(str::trim), None | Some("") | Some("logs")) {
            return Ok(DynamicFieldInventory::partial(Vec::new(), InventoryGap::DatasetNotSupported));
        }
        // In-query `earliest=` / `latest=` set the window exactly as they do
        // for the rows search (`parse_query` drops the tokens).
        let bounded;
        let (query, time_range) = match (query, time_range) {
            (Some(q), Some(tr)) => match super::apply_query_time_bounds_at(q, tr, chrono::Utc::now()) {
                Ok(b) => {
                    bounded = b;
                    (Some(bounded.0.as_str()), Some(&bounded.1))
                }
                Err(_) => {
                    return Ok(DynamicFieldInventory::partial(Vec::new(), InventoryGap::QueryNotScanned))
                }
            },
            other => other,
        };
        let derived_qid = request_id.map(|r| inventory_query_id(r, bucket));
        let Some(controller) = self.admission_controller.clone() else {
            return self
                .get_dynamic_field_inventory(bucket, query, time_range, scope, derived_qid.as_deref())
                .await;
        };
        let job_id = uuid::Uuid::now_v7().to_string();
        let _permit = controller
            .acquire_in_lane(&job_id, user_id, priority, crate::search::admission::AdmissionLane::Auxiliary)
            .await
            .map_err(|e| SearchError::AdmissionDenied(e.to_string()))?;
        let mut service = self.clone();
        service.active_ch_settings = Some(service.ch_settings_for_priority(priority));
        service
            .get_dynamic_field_inventory(bucket, query, time_range, scope, derived_qid.as_deref())
            .await
    }

    /// [`Self::get_dynamic_field_names`] plus whether the list is complete
    /// (NAN-5485). A search's inventory is read from the rows it MATCHES (so a
    /// key only the hunted host emits is listed), bounded by a `LIMIT` on that
    /// matched set; when the bound or the output cap is reached, or a scan
    /// fails, the inventory says so (`partial`) instead of silently listing
    /// fewer keys.
    pub async fn get_dynamic_field_inventory(
        &self,
        bucket: DynamicFieldBucket,
        query: Option<&str>,
        time_range: Option<&TimeRangeInput>,
        scope: &ScopeSet,
        query_id: Option<&str>,
    ) -> Result<DynamicFieldInventory, SearchError> {
        if let Some(ref external_executor) = self.external_executor {
            if let Some(q) = query.map(str::trim).filter(|q| !q.is_empty()) {
                super::check_dataset_access(scope, None, q)?;
            }
            return external_executor
                .get_dynamic_field_inventory(bucket, query, time_range, scope)
                .await;
        }

        if self.backend != SearchBackend::ClickHouse {
            return Ok(DynamicFieldInventory::complete(Vec::new()));
        }

        let ch_executor = self.ch_executor.as_ref().ok_or_else(|| {
            SearchError::DatabaseError(sqlx::Error::Configuration(
                "ClickHouse executor not available".into(),
            ))
        })?;
        // NAN-5793: the scope predicate below is bound; every inventory scan
        // runs on an executor that binds the deny list.
        let scoped_executor = ch_executor.with_source_scope(scope.deny_set());
        let ch_executor = &scoped_executor;

        // NAN-1241/1443: enumerate the active table's dynamic-JSON tail column —
        // `ext` under UDM, the `unmapped` spill under OCSF (was the full `event`,
        // now EPHEMERAL). Promoted/known fields are surfaced from the schema
        // separately; this discovers the spill-only tail leaf paths.
        let profile = self.active_profile.as_ref();
        let table = self.table_names.read(Self::logs_table_key(profile));
        // Profiles without an extended column (UDM) have no Extended bucket.
        if bucket == DynamicFieldBucket::Extended && profile.extended_json_column().is_none() {
            return Ok(DynamicFieldInventory::complete(Vec::new()));
        }

        let time_only = |tr: &TimeRangeInput| {
            format!(
                "timestamp BETWEEN '{}' AND '{}'",
                crate::sql_hygiene::format_ch_bound_micros(&tr.start),
                crate::sql_hygiene::format_ch_bound_micros(&tr.end),
            )
        };
        // Build the scan predicate.
        //
        // The query path builds it STRUCTURALLY — `time_only` + the base search's
        // generated filter (`generate_search_expr`) — i.e. exactly what the data
        // query and the per-field value fetch emit as their WHERE. We deliberately
        // do NOT slice the WHERE out of a fully-generated SQL string: that scan
        // isn't quote/paren aware, so a literal containing `ORDER BY`/`LIMIT` or a
        // subsearch's own inner `LIMIT` would truncate the predicate into malformed
        // SQL (codex review, NAN-1510). A provided-but-unparseable/ungenerable query
        // returns an empty list rather than broadening to the time-only window
        // (which would re-list the cross-source-type keys this fix removes); a query
        // that already ran for the search will parse + generate here too.
        let extended = bucket == DynamicFieldBucket::Extended;
        let query = query.map(str::trim).filter(|q| !q.is_empty());
        // NAN-5485: a search's own inventory reads its matched rows (bounded
        // below); only the context-free fallbacks clamp the Extended window,
        // and say so through `partial`.
        let clamped;
        let time_range = match time_range {
            Some(tr) if extended && query.is_none() => {
                clamped = clamp_extended_scan_range(tr);
                Some(&clamped)
            }
            other => other,
        };
        let matched_rows = query.is_some() && time_range.is_some();
        // Rows a subsearch adds (`append` / `join`) are not the base search's
        // matches: their keys are not scanned, and the list says so.
        let mut subsearch_rows = false;
        // Fields a pipeline creates (`eval`, `rex`, …) live in its output, not
        // in the stored JSON columns this inventory reads.
        let mut derived_fields = false;
        let where_predicate = match (query, time_range) {
            (Some(q), Some(tr)) => {
                // NAN-5793 review: the same viewer gate every nPL path runs
                // (dataset permission + the AST source gate on subsearches).
                let gated = crate::search::query_processing::enforce_viewer_scope(q, None, scope)?;
                let Ok(parsed) = parse_query(&gated) else {
                    return Ok(DynamicFieldInventory::partial(Vec::new(), InventoryGap::QueryNotScanned));
                };
                subsearch_rows = adds_subsearch_rows(&parsed);
                derived_fields = creates_fields(&parsed);
                match extract_base_search(&parsed) {
                    Query::Search(expr) => match self
                        .sql_generator(crate::query::GeneratorScope::viewer(scope))
                        .generate_search_expr(&expr)
                    {
                        Ok(filter) => format!("{} AND ({})", time_only(tr), filter),
                        Err(_) => {
                            return Ok(DynamicFieldInventory::partial(Vec::new(), InventoryGap::QueryNotScanned))
                        }
                    },
                    // extract_base_search always yields Query::Search; defensively
                    // fall back to the window scope rather than erroring.
                    _ => time_only(tr),
                }
            }
            (_, Some(tr)) => time_only(tr),
            // NAN-2174: the context-free highlighter path (no query, no range)
            // is what a bare `/search` mount hits. This window is the ONLY thing
            // bounding the read — the executor's per-source slice caps what gets
            // aggregated, not what gets scanned — so it must stay narrow.
            //
            // Was 3h, which on Saturn is 2.44M rows / 903 MiB of `ext` and 500'd
            // on `max_execution_time`. 15 minutes reads 187k rows / 256 MiB there
            // (1.07s) and returns the IDENTICAL key set — verified by
            // set-differencing the 3h and 15m results both ways, both empty.
            //
            // Trade-off: a source emitting less than ~1 row per 15 minutes may
            // not contribute keys here. That is a soft miss on a best-effort
            // prefetch (the frontend `.catch`es this, and results-driven
            // `availableFields` also feeds highlighting), and strictly better
            // than the hard 500 that returned no keys at all.
            _ => format!(
                "timestamp >= now() - INTERVAL {} MINUTE",
                Self::EXT_FIELD_NAMES_DISCOVERY_WINDOW_MINUTES
            ),
        };

        // NAN-1799: append the caller's source-scope exclusion to whichever
        // branch built the predicate (query-scoped, time-only, or the 3h
        // fallback). Empty deny-set → predicate unchanged (byte-identical).
        let where_predicate =
            match source_scope_bound_predicate("source_type", scope.deny_set()) {
                Some(pred) => format!("{where_predicate} AND {pred}"),
                None => where_predicate,
            };

        if !matched_rows {
            // The context-free fallbacks read a per-source slice
            // (`LIMIT n BY source_type`) of a window, clamped for Extended:
            // never a complete inventory.
            let names =
                enumerate_dynamic_field_names(ch_executor, profile, &table, bucket, &where_predicate).await?;
            return Ok(DynamicFieldInventory::partial(names, InventoryGap::SampledFallback));
        }
        let mut inventory = enumerate_matched_field_names(
            ch_executor,
            profile,
            &table,
            bucket,
            &where_predicate,
            query_id,
            self.active_ch_settings.as_ref(),
        )
        .await?;
        Ok(mark_pipeline_gaps(inventory, subsearch_rows, derived_fields))
    }

    /// Get top values for any field the active search profile can resolve.
    ///
    /// Unlike [`Self::get_udm_field_values`], this accepts native OCSF names
    /// (`class_uid`) and dynamic spill names (`unmapped.vendor.key`) exactly as
    /// the field catalog and nPL search expose them.
    #[instrument(skip(self, scope))]
    pub async fn get_named_field_values(
        &self,
        field: &str,
        time_range: &TimeRangeInput,
        limit: Option<usize>,
        scope: &ScopeSet,
    ) -> Result<Vec<(String, u64)>, SearchError> {
        time_range.validate()?;
        let limit = limit.unwrap_or(self.config.top_values_count);

        let values = self
            .get_field_values(field, "*", time_range, limit, None, scope)
            .await?;

        Ok(values.into_iter().map(|v| (v.value, v.count)).collect())
    }

    /// Get top values for a specific UDM field
    ///
    /// NAN-2146: top-values for a UDM field over the time window.
    ///
    /// Logs live only in ClickHouse; the PG-only log fallback was removed by
    /// NAN-800, so the previous hand-built `FROM logs` PostgreSQL query 500'd
    /// (`relation "logs" does not exist`) for every legitimate caller. Delegate
    /// to the canonical ClickHouse field-values path ([`get_field_values`]) with
    /// a match-all (`*`) query. That path resolves the field to its physical
    /// column via the active schema profile, applies the NAN-1799 source-scope
    /// deny-set, excludes empty ClickHouse defaults, and applies the top-N limit
    /// inside the aggregate — none of which the removed PG query did. UDM is
    /// exact; NAN-2149's shared display expression makes OCSF class-split concepts
    /// and enum labels exact through this same delegation as well.
    #[instrument(skip(self, scope))]
    pub async fn get_udm_field_values(
        &self,
        field: UdmField,
        time_range: &TimeRangeInput,
        limit: Option<usize>,
        scope: &ScopeSet,
    ) -> Result<Vec<(String, u64)>, SearchError> {
        self.get_named_field_values(field.column_name(), time_range, limit, scope)
            .await
    }

    /// Validate a regex pattern for safety and correctness
    /// Returns an error if the pattern is too long or contains syntax errors
    fn validate_regex_pattern(pattern: &str) -> Result<(), SearchError> {
        // Limit regex length to prevent ReDoS attacks
        const MAX_REGEX_LENGTH: usize = 1000;
        if pattern.len() > MAX_REGEX_LENGTH {
            return Err(SearchError::SqlValidationError(format!(
                "Regex pattern too long ({} chars). Maximum allowed is {} characters.",
                pattern.len(),
                MAX_REGEX_LENGTH
            )));
        }

        // Try to compile the regex to catch syntax errors early
        // This provides better error messages than waiting for the database
        if let Err(e) = regex::Regex::new(pattern) {
            return Err(SearchError::SqlValidationError(format!(
                "Invalid regex pattern: {}",
                e
            )));
        }

        Ok(())
    }

    /// Build SQL query for UDM field search
    ///
    /// `deny_set` (NAN-1799): the caller's source-scope deny-set, ANDed into
    /// the WHERE. Empty set emits nothing (byte-identical to the old SQL).
    fn build_udm_field_query(
        &self,
        request: &UdmFieldQueryRequest,
        deny_set: &BTreeSet<String>,
    ) -> Result<String, SearchError> {
        let column = request.field.column_name();

        // Build the WHERE clause based on the operator
        let value_clause = match &request.operator {
            UdmQueryOperator::Equals => {
                format!("\"{}\" = '{}'", column, escape_sql_string(&request.value))
            }
            UdmQueryOperator::NotEquals => {
                format!("\"{}\" != '{}'", column, escape_sql_string(&request.value))
            }
            UdmQueryOperator::Contains => {
                format!(
                    "\"{}\"::text ILIKE '%{}%' ESCAPE '\\'",
                    column,
                    escape_like_pattern(&request.value)
                )
            }
            UdmQueryOperator::StartsWith => {
                format!(
                    "\"{}\"::text ILIKE '{}%' ESCAPE '\\'",
                    column,
                    escape_like_pattern(&request.value)
                )
            }
            UdmQueryOperator::EndsWith => {
                format!(
                    "\"{}\"::text ILIKE '%{}' ESCAPE '\\'",
                    column,
                    escape_like_pattern(&request.value)
                )
            }
            UdmQueryOperator::Regex => {
                Self::validate_regex_pattern(&request.value)?;
                format!(
                    "\"{}\"::text ~ '{}'",
                    column,
                    escape_sql_string(&request.value)
                )
            }
            UdmQueryOperator::GreaterThan => {
                format!("\"{}\" > '{}'", column, escape_sql_string(&request.value))
            }
            UdmQueryOperator::LessThan => {
                format!("\"{}\" < '{}'", column, escape_sql_string(&request.value))
            }
            UdmQueryOperator::IsNull => {
                format!("\"{}\" IS NULL", column)
            }
            UdmQueryOperator::IsNotNull => {
                format!("\"{}\" IS NOT NULL", column)
            }
        };

        // NAN-1799: the caller's source-scope exclusion. Empty → "" (SQL
        // byte-identical to the pre-scoping form).
        // NAN-5793: bound; `query_udm_field` executes it with the deny list.
        let scope_clause = source_scope_bound_predicate("source_type", deny_set)
            .map(|pred| format!("\n              AND {pred}"))
            .unwrap_or_default();

        let sql = format!(
            r#"
            SELECT * FROM logs
            WHERE timestamp BETWEEN '{}' AND '{}'
              AND {}{}
            ORDER BY timestamp DESC
            "#,
            crate::sql_hygiene::format_ch_bound_micros(&request.time_range.start),
            crate::sql_hygiene::format_ch_bound_micros(&request.time_range.end),
            value_clause,
            scope_clause
        );

        Ok(sql)
    }
}

/// Which on-demand JSON field inventory the fields panel asks for (NAN-5265).
///
/// The search fields panel mirrors the event inspector's buckets: the profile's
/// spill (UDM `ext.*` "Extended", OCSF `unmapped.*` "Unmapped") and, under
/// OCSF only, valid attributes stored in `event` without a promoted column
/// ("Extended").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DynamicFieldBucket {
    /// Keys of the spill column (`ext` / `unmapped`), returned bare.
    #[default]
    Spill,
    /// Full dotted paths of valid, non-promoted attributes (OCSF `event`).
    Extended,
}

/// Narrow the Extended scan to its last
/// [`SearchService::EXTENDED_FIELD_NAMES_WINDOW_MINUTES`] (NAN-5265). A range
/// already that short is returned unchanged.
fn clamp_extended_scan_range(tr: &TimeRangeInput) -> TimeRangeInput {
    let floor = tr.end
        - chrono::Duration::minutes(SearchService::EXTENDED_FIELD_NAMES_WINDOW_MINUTES);
    TimeRangeInput::new(tr.start.max(floor), tr.end)
}

/// Matched rows one search's Spill inventory reads (NAN-5485): a plain
/// `LIMIT` on the MATCHED set, so a selective hunt reads every row it matched
/// (a key only the hunted host emits is always listed) and a broad one stops
/// early. Reaching it marks the inventory partial.
pub(crate) const SPILL_INVENTORY_MATCHED_ROWS: u64 = 100_000;

/// The Extended inventory re-casts the whole OCSF `event` per row: a smaller
/// matched-row bound (NAN-5485), same partial flag.
pub(crate) const EXTENDED_INVENTORY_MATCHED_ROWS: u64 = 10_000;

/// Field stats and the rows they were computed over (NAN-5485). The stats
/// aggregate at most `row_cap` matched rows, taken in primary-key order: when
/// `rows_examined` reaches it they are a head sample of the matches (on a
/// multi-source query a whole source can be absent), and the panel says so.
#[derive(Debug, Clone, Default)]
pub struct FieldStatsOutcome {
    pub fields: Vec<FieldInfo>,
    pub rows_examined: Option<u64>,
    pub row_cap: Option<u64>,
    /// Columns ClickHouse could not resolve for this search were left out.
    pub columns_dropped: bool,
}

impl FieldStatsOutcome {
    /// The stats did not see every matched row.
    pub fn sampled(&self) -> bool {
        matches!((self.rows_examined, self.row_cap), (Some(n), Some(cap)) if n >= cap)
    }

    /// Why the stats may be missing fields or values (NAN-5485), if they may.
    pub fn partial_reason(&self) -> Option<&'static str> {
        if self.sampled() {
            Some("row_cap")
        } else if self.columns_dropped {
            Some("columns_dropped")
        } else {
            None
        }
    }
}

/// Rows a sparse predicate may scan to find its matched rows before the
/// inventory gives up (`throw`, reported as [`InventoryGap::ScanFailed`]).
/// `NANO_FIELD_INVENTORY_MAX_ROWS_TO_READ` overrides it.
pub(crate) fn inventory_max_rows_to_read() -> u64 {
    std::env::var("NANO_FIELD_INVENTORY_MAX_ROWS_TO_READ")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(50_000_000)
}

/// The ClickHouse query id of one inventory scan for search `request_id`
/// (a companion id the search's cancel kills, NAN-5485).
pub(crate) fn inventory_query_id(request_id: &str, bucket: DynamicFieldBucket) -> String {
    match bucket {
        DynamicFieldBucket::Spill => CompanionQuery::InvSpill.query_id(request_id),
        DynamicFieldBucket::Extended => CompanionQuery::InvExtended.query_id(request_id),
    }
}

/// Why an on-demand inventory may be missing names (NAN-5485).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InventoryGap {
    /// The matched-row bound was reached; other matched rows were not read.
    RowLimit,
    /// More names than the list holds.
    OutputCap,
    /// The scan failed (timeout, read cap, cancel): nothing could be listed.
    ScanFailed,
    /// The query could not be parsed or generated, so it was not scanned.
    QueryNotScanned,
    /// `append` / `join` rows come from a subsearch the inventory does not read.
    SubsearchRowsNotScanned,
    /// No query: a per-source slice of a recent window, not a full list.
    SampledFallback,
    /// The pipeline creates fields (`eval`, `rex`, `spath`, `lookup`, …) that
    /// are not stored, so they are not in this list.
    DerivedFieldsNotListed,
    /// The search's dataset (spans, metrics, risk) has no such inventory.
    DatasetNotSupported,
}

/// One on-demand field inventory and whether it is complete (NAN-5485).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct DynamicFieldInventory {
    /// Field names (bare spill keys, or dotted Extended paths).
    pub names: Vec<String>,
    /// The list may be missing names; `reason` says why.
    pub partial: bool,
    /// Why the list is partial.
    pub reason: Option<InventoryGap>,
    /// Matched rows the inventory read (when it read the search's matches),
    /// also when those rows carry no keys.
    pub rows_examined: Option<u64>,
    /// The matched-row bound that applied.
    pub row_limit: Option<u64>,
}

impl DynamicFieldInventory {
    fn complete(names: Vec<String>) -> Self {
        Self { names, partial: false, reason: None, rows_examined: None, row_limit: None }
    }

    fn partial(names: Vec<String>, reason: InventoryGap) -> Self {
        Self { names, partial: true, reason: Some(reason), rows_examined: None, row_limit: None }
    }
}

/// A complete inventory of a pipeline that adds subsearch rows or creates
/// fields becomes partial, with the first applicable reason; a list already
/// partial keeps its own (more specific) reason.
fn mark_pipeline_gaps(
    mut inventory: DynamicFieldInventory,
    subsearch_rows: bool,
    derived_fields: bool,
) -> DynamicFieldInventory {
    if inventory.partial {
        return inventory;
    }
    let reason = if subsearch_rows {
        Some(InventoryGap::SubsearchRowsNotScanned)
    } else if derived_fields {
        Some(InventoryGap::DerivedFieldsNotListed)
    } else {
        None
    };
    if reason.is_some() {
        inventory.partial = true;
        inventory.reason = reason;
    }
    inventory
}

/// Whether a parsed search's pipeline creates fields that are not stored
/// columns or JSON keys.
fn creates_fields(query: &Query) -> bool {
    use crate::query::Command as C;
    match query {
        Query::Search(_) => false,
        Query::Piped { source, command } => {
            matches!(
                command,
                C::Eval { .. }
                    | C::Rex { .. }
                    | C::Spath { .. }
                    | C::Lookup { .. }
                    | C::InputLookup { .. }
                    | C::Rename { .. }
            ) || creates_fields(source)
        }
    }
}

/// Whether a parsed search adds rows from a subsearch (`append` / `join`).
fn adds_subsearch_rows(query: &Query) -> bool {
    match query {
        Query::Search(_) => false,
        Query::Piped { source, command } => {
            matches!(command, crate::query::Command::Append { .. } | crate::query::Command::Join { .. })
                || adds_subsearch_rows(source)
        }
    }
}

/// The inventory of a search's matched rows (see [`DynamicFieldInventory`]).
/// A failed scan is a partial (empty) inventory, never an error or a silently
/// complete list: the panel labels the section instead of dropping it.
async fn enumerate_matched_field_names(
    ch_executor: &crate::search::execution::ClickHouseExecutor,
    profile: &dyn crate::schema::SchemaProfile,
    table: &str,
    bucket: DynamicFieldBucket,
    where_predicate: &str,
    query_id: Option<&str>,
    settings: Option<&crate::search::admission::ClickHouseQuerySettings>,
) -> Result<DynamicFieldInventory, SearchError> {
    let is_ocsf = profile.id() == crate::schema::SchemaId::Ocsf;
    let extended = bucket == DynamicFieldBucket::Extended;
    let (json_col, row_limit) = match bucket {
        DynamicFieldBucket::Spill => (profile.json_tail_column(), SPILL_INVENTORY_MATCHED_ROWS),
        DynamicFieldBucket::Extended => match profile.extended_json_column() {
            Some(col) => (col, EXTENDED_INVENTORY_MATCHED_ROWS),
            None => return Ok(DynamicFieldInventory::complete(Vec::new())),
        },
    };
    let scan = ch_executor
        .get_matched_field_names(
            table,
            json_col,
            is_ocsf,
            extended,
            where_predicate,
            row_limit,
            inventory_max_rows_to_read(),
            query_id,
            settings,
        )
        .await;
    let (names, rows_examined, output_capped) = match scan {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!(error = %e, ?bucket, "field inventory scan failed; reporting it partial");
            let mut inventory = DynamicFieldInventory::partial(Vec::new(), InventoryGap::ScanFailed);
            inventory.row_limit = Some(row_limit);
            return Ok(inventory);
        }
    };
    let names = if extended { filter_extended_names(profile, json_col, names) } else { names };
    let output_capped = output_capped
        || names.len() >= crate::search::execution::clickhouse_executor::EXT_FIELD_NAMES_OUTPUT_LIMIT;
    let reason = if rows_examined >= row_limit {
        Some(InventoryGap::RowLimit)
    } else if output_capped {
        Some(InventoryGap::OutputCap)
    } else {
        None
    };
    Ok(DynamicFieldInventory {
        partial: reason.is_some(),
        reason,
        names,
        rows_examined: Some(rows_examined),
        row_limit: Some(row_limit),
    })
}

/// Run one dynamic-field inventory scan (the fields panel's on-demand
/// buckets) over `table` rows matching `where_predicate`.
///
/// Returns spill keys BARE (the caller adds the `ext.` / `unmapped.`
/// namespace once) and Extended names as full dotted paths that resolve back
/// into the extended column. A failed Extended scan degrades to an empty list.
async fn enumerate_dynamic_field_names(
    ch_executor: &crate::search::execution::ClickHouseExecutor,
    profile: &dyn crate::schema::SchemaProfile,
    table: &str,
    bucket: DynamicFieldBucket,
    where_predicate: &str,
) -> Result<Vec<String>, SearchError> {
    // The OCSF spill is still nested, so the enumerator returns full leaf
    // paths rather than collapsing to the top-level segment (which is correct
    // for UDM's effectively-flat `ext`).
    let is_ocsf = profile.id() == crate::schema::SchemaId::Ocsf;
    let extended = bucket == DynamicFieldBucket::Extended;
    let json_col = match bucket {
        DynamicFieldBucket::Spill => profile.json_tail_column(),
        DynamicFieldBucket::Extended => match profile.extended_json_column() {
            Some(col) => col,
            None => return Ok(Vec::new()),
        },
    };
    let names = match ch_executor
        .get_ext_field_names(table, json_col, is_ocsf, extended, where_predicate)
        .await
    {
        Ok(names) => names,
        // NAN-5265: the Extended list is an optional sidebar section; a
        // failed scan degrades to an empty section, never a 500 (the
        // executor's `break` settings make this rare).
        Err(e) if extended => {
            tracing::warn!(error = %e, "extended field names scan failed; returning none");
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    };

    if !extended {
        // NAN-5265: bare keys. Commit 30d3228d1 prefixed OCSF names with
        // `unmapped.` here while the web and desktop field panels already
        // prefix them, so the sidebar listed `unmapped.unmapped.*` — and
        // that spelling resolves to a nested `unmapped` key that does not
        // exist, silently matching nothing.
        return Ok(names);
    }
    Ok(filter_extended_names(profile, json_col, names))
}

/// The fields panel's dynamic-field inventory for callers that hold a
/// ClickHouse client but no [`SearchService`] (NAN-5271: pivt's per-source
/// field context). Same scan and filtering as
/// [`SearchService::get_dynamic_field_names`]; the caller supplies the full
/// predicate, including its time bounds and source scope. `deny_set` is bound
/// for a predicate built with [`source_scope_bound_predicate`] (NAN-5793);
/// pass an empty set when it carries none.
pub async fn dynamic_field_names_for_predicate(
    client: &clickhouse::Client,
    profile: &dyn crate::schema::SchemaProfile,
    table: &str,
    bucket: DynamicFieldBucket,
    where_predicate: &str,
    deny_set: &BTreeSet<String>,
) -> Result<Vec<String>, SearchError> {
    let executor =
        crate::search::execution::ClickHouseExecutor::new(client.clone()).with_source_scope(deny_set);
    enumerate_dynamic_field_names(&executor, profile, table, bucket, where_predicate).await
}

/// The fields panel's promoted-column inventory for `bare_table` (NAN-5271).
/// Same column set the search field stats enumerate: queryable scalar
/// columns, minus internal, ALIAS, and bookkeeping columns.
pub async fn queryable_table_columns(
    client: &clickhouse::Client,
    profile: &dyn crate::schema::SchemaProfile,
    bare_table: &str,
) -> Result<Vec<String>, SearchError> {
    crate::search::execution::ClickHouseExecutor::new(client.clone())
        .get_table_columns(
            bare_table,
            profile.materialized_columns(),
            profile.default_view_renames(),
        )
        .await
}

/// Keep the Extended names that resolve back into `col`, THEN cap the list —
/// the SQL fetches a wider alphabetical list so late-alphabet attributes are
/// not lost to names the filter drops (NAN-5265).
fn filter_extended_names(
    profile: &dyn crate::schema::SchemaProfile,
    col: &str,
    names: Vec<String>,
) -> Vec<String> {
    names
        .into_iter()
        .filter(|name| resolves_into_column(profile, name, col))
        .take(crate::search::execution::clickhouse_executor::EXT_FIELD_NAMES_OUTPUT_LIMIT)
        .collect()
}

/// True when `name`, typed as a bare field, resolves into JSON column `col` —
/// i.e. the name is a working query for the value the inventory found there.
/// A promoted attribute (an explicit column) or an unknown path (which would
/// fall through to the spill) is not (NAN-5265).
fn resolves_into_column(profile: &dyn crate::schema::SchemaProfile, name: &str, col: &str) -> bool {
    use crate::schema::FieldResolution as R;
    match profile.resolve(name) {
        R::JsonPath { col: c, .. } | R::ArrayElement { col: c, .. } => c == col,
        _ => false,
    }
}

#[cfg(test)]
#[path = "field_values_acceptance_tests.rs"]
mod field_values_acceptance_tests;

/// Select the column set for a field-stats query (NAN-1427).
///
/// - `requested = None` → the full table inventory (today's behavior — API
///   callers that don't send `columns` are unchanged).
/// - `requested = Some(set)` → the inventory restricted to the requested
///   names (exact match; inventory order preserved). Unknown names (ext-JSON
///   keys, typos) are dropped — only enumerated table columns ever reach the
///   generated SQL, so a client cannot inject identifiers.
/// - An empty intersection falls back to the FULL inventory: a stale client
///   column list must not silently blank the field panel.
fn select_field_stats_columns(
    inventory: Vec<String>,
    requested: Option<&[String]>,
) -> Vec<String> {
    let Some(requested) = requested else {
        return inventory;
    };
    let requested_set: std::collections::HashSet<&str> =
        requested.iter().map(|s| s.as_str()).collect();
    let reduced: Vec<String> = inventory
        .iter()
        .filter(|c| requested_set.contains(c.as_str()))
        .cloned()
        .collect();
    if reduced.is_empty() {
        warn!(
            "Requested field-stats columns ({}) matched no table columns; \
             falling back to full inventory",
            requested.len()
        );
        inventory
    } else {
        reduced
    }
}

/// Build the SQL for `fetch_log_by_id`.
///
/// Extracted into a free function so the audit-exclusion behavior is unit-testable
/// without a live ClickHouse/Postgres backend (NAN-694).
///
/// `deny_set` (NAN-1799, replaces the old `exclude_audit: bool`): the caller's
/// full source-scope deny-set, rendered via [`source_scope_bound_predicate`] (bound by the caller's scoped executor).
/// A non-empty set emits ` AND lower(source_type) NOT IN {nano_source_deny:Array(String)}`;
/// an empty set emits nothing.
///
/// When `source_type` is provided it is added to the WHERE clause so the
/// `(source_type, timestamp, ...)` PK index can do a tight range read instead
/// of scanning every source_type's marks within the timestamp window (NAN-1032).
///
/// `default_view_renames` is the active profile's `(column, alias)` rewrite list
/// (NAN-2208). ClickHouse's `SELECT *` drops ALIAS columns, so a bare `*` here
/// returned the *physical* `action` while search results — which project
/// `* EXCEPT (action), action AS event_type` — returned the canonical
/// `event_type`. The row-expand inspector merges both payloads, so the same
/// column surfaced under two different names in one view, and the field index
/// only ever showed the legacy one. Applying the same rewrite makes this fetch
/// agree with search. UDM passes `[("action", "event_type")]`; OCSF passes `[]`
/// and keeps a bare `*` (byte-identical to the previous behavior).
fn build_fetch_log_sql(
    table: &str,
    id: &str,
    time_range: Option<&TimeRangeInput>,
    source_type: Option<&str>,
    deny_set: &BTreeSet<String>,
    materialized_cols: &[&str],
    default_view_renames: &[(&str, &str)],
) -> String {
    let escaped_id = escape_sql_string(id);
    let audit_filter = source_scope_bound_predicate("source_type", deny_set)
        .map(|pred| format!(" AND {pred}"))
        .unwrap_or_default();
    let source_type_filter = source_type
        .map(|st| format!(" AND source_type = '{}'", escape_sql_string(st)))
        .unwrap_or_default();
    // ClickHouse's `SELECT *` excludes MATERIALIZED columns (enrichment, IOC,
    // prevalence, process-GUID, resolved-identity dict fills for UDM; the promoted
    // OCSF columns for OCSF). The row-expand UI relies on this fetch as its
    // full-fidelity source — table_view search results are field-pruned — so
    // without re-adding them the inspector shows no enrichment even though it's
    // stored. Mirrors build_select_clause's re-add off the active profile's
    // materialized-column source of truth (NAN-1147; OCSF profile-awareness
    // NAN-1241). UDM names are bare snake_case (escape is a no-op → byte-identical);
    // OCSF names are dotted (`src_endpoint.ip`) and MUST be quoted or ClickHouse
    // parses them as tuple/sub-column access.
    // Wildcard first: `* EXCEPT (action)` when the profile renames columns, so the
    // physical name does not also land in the row alongside its canonical alias
    // (mirrors `build_default_view_base`). Empty renames → bare `*`.
    let mut select_parts: Vec<String> = Vec::with_capacity(1 + materialized_cols.len());
    if default_view_renames.is_empty() {
        select_parts.push("*".to_string());
    } else {
        let except_cols = default_view_renames
            .iter()
            .map(|(col, _)| escape_identifier(col))
            .collect::<Vec<_>>()
            .join(", ");
        select_parts.push(format!("* EXCEPT ({})", except_cols));
        for (col, alias) in default_view_renames {
            select_parts.push(format!(
                "{} AS {}",
                escape_identifier(col),
                escape_identifier(alias)
            ));
        }
    }
    select_parts.extend(materialized_cols.iter().map(|c| escape_identifier(c)));
    let select = select_parts.join(", ");
    if let Some(tr) = time_range {
        format!(
            "SELECT {} FROM {} WHERE id = '{}'{}{} AND timestamp BETWEEN '{}' AND '{}' LIMIT 1",
            select,
            table,
            escaped_id,
            source_type_filter,
            audit_filter,
            crate::sql_hygiene::format_ch_bound_micros(&tr.start),
            crate::sql_hygiene::format_ch_bound_micros(&tr.end),
        )
    } else {
        format!(
            "SELECT {} FROM {} WHERE id = '{}'{}{} LIMIT 1",
            select, table, escaped_id, source_type_filter, audit_filter,
        )
    }
}

/// Real-time `signals` row by `id` (NAN-6140). `id` is a UUID column: the
/// literal goes through `toUUIDOrZero` so a non-UUID id matches nothing instead
/// of failing the query. The deny-set gate is the bound NAN-5793 predicate on
/// the signals table's own `source_type` (the matched log's source).
fn build_fetch_signal_sql(
    table: &str,
    id: &str,
    time_range: Option<&TimeRangeInput>,
    deny_set: &BTreeSet<String>,
) -> String {
    let escaped_id = escape_sql_string(id.trim());
    let scope_filter = source_scope_bound_predicate("source_type", deny_set)
        .map(|pred| format!(" AND {pred}"))
        .unwrap_or_default();
    let window = time_range
        .map(|tr| {
            format!(
                " AND timestamp BETWEEN '{}' AND '{}'",
                crate::sql_hygiene::format_ch_bound_micros(&tr.start),
                crate::sql_hygiene::format_ch_bound_micros(&tr.end),
            )
        })
        .unwrap_or_default();
    format!(
        "SELECT * FROM {table} WHERE id = toUUIDOrZero('{escaped_id}'){window}{scope_filter} LIMIT 1"
    )
}

/// One `otel_spans` row by `span_id` inside the caller's window (NAN-6140).
/// Span ids are stored lowercased hex, so the literal is lowercased.
fn build_fetch_span_sql(table: &str, id: &str, time_range: &TimeRangeInput) -> String {
    let escaped_id = escape_sql_string(&id.trim().to_ascii_lowercase());
    format!(
        "SELECT * FROM {table} WHERE start_time BETWEEN '{}' AND '{}' AND span_id = '{escaped_id}' LIMIT 1",
        crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    #[test]
    fn fetch_signal_sql_is_uuid_safe_scoped_and_windowed() {
        let tr = TimeRangeInput {
            start: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            end: Utc.with_ymd_and_hms(2026, 12, 2, 0, 0, 0).unwrap(),
        };
        let deny: BTreeSet<String> = ["audit".to_string()].into_iter().collect();
        let sql = build_fetch_signal_sql("nanosiem.signals", "x' OR '1'='1", Some(&tr), &deny);
        assert!(sql.starts_with("SELECT * FROM nanosiem.signals WHERE id = toUUIDOrZero('x'' OR ''1''=''1')"), "{sql}");
        assert!(sql.contains("AND timestamp BETWEEN '"), "{sql}");
        assert!(sql.contains("lower(source_type) NOT IN {nano_source_deny:Array(String)}"), "{sql}");
        assert!(!sql.contains("PREWHERE") && sql.ends_with(" LIMIT 1"), "{sql}");
        let open = build_fetch_signal_sql("nanosiem.signals", "abc", None, &BTreeSet::new());
        assert!(!open.contains("source_type") && !open.contains("BETWEEN"), "{open}");
    }

    #[test]
    fn fetch_span_sql_is_windowed_and_lowercases_the_id() {
        let tr = TimeRangeInput {
            start: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            end: Utc.with_ymd_and_hms(2026, 12, 2, 0, 0, 0).unwrap(),
        };
        let sql = build_fetch_span_sql("nanosiem.otel_spans", "ABCDEF0123", &tr);
        assert!(sql.contains("WHERE start_time BETWEEN '"), "{sql}");
        assert!(sql.contains("AND span_id = 'abcdef0123' LIMIT 1"), "{sql}");
    }

    /// The UDM profile's `default_view_renames` (NAN-2208). Kept as a literal
    /// rather than reaching for the profile so these stay pure SQL-shape tests;
    /// `udm_view_renames_match_the_profile` pins it to the real profile value.
    const UDM_VIEW_RENAMES: &[(&str, &str)] = &[("action", "event_type")];

    fn inv(cols: &[&str]) -> Vec<String> {
        cols.iter().map(|s| s.to_string()).collect()
    }

    /// Unrestricted caller — no source gate (the old `exclude_audit: false`).
    fn no_scope() -> BTreeSet<String> {
        BTreeSet::new()
    }

    /// The handler-composed deny-set for a caller without `audit:view`
    /// (the old `exclude_audit: true`).
    fn audit_scope() -> BTreeSet<String> {
        std::iter::once("audit".to_string()).collect()
    }

    fn field_values_sql(
        generator: &ClickHouseSqlGenerator,
        table: &str,
        field: &str,
    ) -> String {
        let executor = ClickHouseExecutor::new(clickhouse::Client::default());
        let base_sql = format!(
            "SELECT * FROM {table} ORDER BY timestamp DESC SETTINGS optimize_read_in_order=1"
        );
        executor.build_field_values_sql(
            &base_sql,
            &generator.field_values_display_expr(field),
            25,
        )
    }

    /// NAN-2149 endpoint-path snapshot: both POST /api/search/field-values and
    /// GET /api/fields/{name}/values reach this shared SQL builder. An OCSF UDM
    /// alias must aggregate the indexed class-spanning value, not `user.name`.
    #[test]
    fn ocsf_field_values_sql_groups_class_split_user_on_unified_value() {
        let generator = ClickHouseSqlGenerator::new().with_profile(std::sync::Arc::new(
            crate::schema::OcsfProfile::new(),
        ));
        assert_eq!(
            field_values_sql(&generator, "ocsf_logs", "user"),
            "SELECT toString(user_unified) as value, count() as cnt FROM \
             (SELECT * FROM ocsf_logs) AS _fv WHERE user_unified IS NOT NULL AND \
             toString(user_unified) != '' GROUP BY value ORDER BY cnt DESC LIMIT 25"
        );
    }

    /// NAN-2149 endpoint-path snapshot: class-scoped activity IDs group on the
    /// human sibling label. The already-native label spelling is identical.
    #[test]
    fn ocsf_field_values_sql_groups_event_type_and_activity_on_label() {
        let generator = ClickHouseSqlGenerator::new().with_profile(std::sync::Arc::new(
            crate::schema::OcsfProfile::new(),
        ));
        let expected = "SELECT toString(activity) as value, count() as cnt FROM \
                        (SELECT * FROM ocsf_logs) AS _fv WHERE activity IS NOT NULL AND \
                        toString(activity) != '' GROUP BY value ORDER BY cnt DESC LIMIT 25";
        assert_eq!(
            field_values_sql(&generator, "ocsf_logs", "event_type"),
            expected
        );
        assert_eq!(
            field_values_sql(&generator, "ocsf_logs", "activity"),
            expected
        );
    }

    /// NAN-2149 endpoint-path snapshot: a fixed numeric enum is decoded before
    /// projection, filtering, and grouping, so callers receive labels and counts
    /// are combined by the returned display value.
    #[test]
    fn ocsf_field_values_sql_groups_severity_ids_on_labels() {
        let generator = ClickHouseSqlGenerator::new().with_profile(std::sync::Arc::new(
            crate::schema::OcsfProfile::new(),
        ));
        let transform = "transform(severity_id, [0, 1, 2, 3, 4, 5, 6, 99], \
                         ['unknown', 'informational', 'low', 'medium', 'high', \
                         'critical', 'fatal', 'other'], toString(severity_id))";
        assert_eq!(
            field_values_sql(&generator, "ocsf_logs", "severity_id"),
            format!(
                "SELECT toString({transform}) as value, count() as cnt FROM \
                 (SELECT * FROM ocsf_logs) AS _fv WHERE {transform} IS NOT NULL AND \
                 toString({transform}) != '' GROUP BY value ORDER BY cnt DESC LIMIT 25"
            )
        );
    }

    /// NAN-2149 UDM parity snapshot: the shared display seam must not alter even
    /// one byte of the complete field-values aggregate under the default profile.
    #[test]
    fn udm_field_values_sql_remains_byte_identical() {
        assert_eq!(
            field_values_sql(&ClickHouseSqlGenerator::new(), "logs", "user"),
            "SELECT toString(\"user\") as value, count() as cnt FROM \
             (SELECT * FROM logs) AS _fv WHERE \"user\" IS NOT NULL AND \
             toString(\"user\") != '' GROUP BY value ORDER BY cnt DESC LIMIT 25"
        );
    }

    /// NAN-1427: requested-columns reduction — exact-match intersection with
    /// the live inventory, inventory order preserved.
    #[test]
    fn field_stats_columns_intersect_requested_with_inventory() {
        let inventory = inv(&["action", "dest_ip", "src_ip", "user"]);
        let requested = inv(&["user", "src_ip", "not_a_column"]);
        assert_eq!(
            select_field_stats_columns(inventory, Some(&requested)),
            inv(&["src_ip", "user"]),
        );
    }

    /// No requested set → full inventory (existing API callers unchanged).
    #[test]
    fn field_stats_columns_default_to_full_inventory() {
        let inventory = inv(&["action", "src_ip"]);
        assert_eq!(
            select_field_stats_columns(inventory.clone(), None),
            inventory
        );
    }

    /// A requested set matching nothing must NOT blank the field panel —
    /// fall back to the full inventory.
    #[test]
    fn field_stats_columns_empty_intersection_falls_back_to_full() {
        let inventory = inv(&["action", "src_ip"]);
        let requested = inv(&["ext_only_key", "typo_column"]);
        assert_eq!(
            select_field_stats_columns(inventory.clone(), Some(&requested)),
            inventory
        );
    }

    /// OCSF dotted column names intersect exactly (no normalization).
    #[test]
    fn field_stats_columns_dotted_ocsf_names_match_exactly() {
        let inventory = inv(&["class_uid", "src_endpoint.ip", "user.name"]);
        let requested = inv(&["src_endpoint.ip", "user.name"]);
        assert_eq!(
            select_field_stats_columns(inventory, Some(&requested)),
            inv(&["src_endpoint.ip", "user.name"]),
        );
    }

    #[test]
    fn fetch_log_sql_without_audit_exclusion_omits_source_type_filter() {
        let sql = build_fetch_log_sql("logs", "abc-123", None, None, &no_scope(), MATERIALIZED_COLUMNS, UDM_VIEW_RENAMES);
        assert!(
            sql.starts_with("SELECT * EXCEPT (action), action AS event_type, "),
            "must rewrite action->event_type and re-add materialized cols: {sql}"
        );
        assert!(
            sql.ends_with("FROM logs WHERE id = 'abc-123' LIMIT 1"),
            "{sql}"
        );
    }

    /// NAN-1620: backslash-bearing values embedded in a CH string literal must
    /// be escaped (`\` → `\\`), otherwise the literal is corrupted/broken. A
    /// Windows-path-style id and the source_type filter both go into `'…'`.
    #[test]
    fn fetch_log_sql_escapes_backslashes_in_string_literals() {
        let sql = build_fetch_log_sql(
            "logs",
            r"C:\Users\admin",
            None,
            Some(r"win\evtx"),
            &no_scope(),
            MATERIALIZED_COLUMNS,
            UDM_VIEW_RENAMES,
        );
        assert!(
            sql.contains(r"WHERE id = 'C:\\Users\\admin'"),
            "id backslashes must be doubled: {sql}"
        );
        assert!(
            sql.contains(r"AND source_type = 'win\\evtx'"),
            "source_type backslashes must be doubled: {sql}"
        );
    }

    #[test]
    fn fetch_log_sql_reads_materialized_enrichment_columns() {
        // NAN-1147 regression: `SELECT *` excludes MATERIALIZED columns, so the
        // row-expand inspector showed no enrichment. The fetch must name them.
        let sql = build_fetch_log_sql("logs", "abc-123", None, None, &no_scope(), MATERIALIZED_COLUMNS, UDM_VIEW_RENAMES);
        for col in [
            "user_identity_department",
            "enriched_src_country",
            "ioc_confidence",
            "prevalence_dest_ip",
        ] {
            assert!(sql.contains(col), "missing materialized column {col}: {sql}");
        }
    }

    #[test]
    fn fetch_log_sql_with_audit_exclusion_filters_audit_rows() {
        let sql = build_fetch_log_sql("logs", "abc-123", None, None, &audit_scope(), MATERIALIZED_COLUMNS, UDM_VIEW_RENAMES);
        assert!(
            sql.starts_with("SELECT * EXCEPT (action), action AS event_type, "),
            "must rewrite action->event_type and re-add materialized cols: {sql}"
        );
        assert!(
            sql.ends_with(
                "FROM logs WHERE id = 'abc-123' AND lower(source_type) NOT IN {nano_source_deny:Array(String)} LIMIT 1"
            ),
            "{sql}"
        );
    }

    /// NAN-1799: a multi-source deny-set renders the negated IN form — a
    /// scoped caller cannot retrieve a denied row by direct id lookup.
    #[test]
    fn fetch_log_sql_with_multi_source_deny_set_renders_not_in() {
        let deny: BTreeSet<String> = ["audit", "windows_sysmon"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let sql =
            build_fetch_log_sql("logs", "abc-123", None, None, &deny, MATERIALIZED_COLUMNS, UDM_VIEW_RENAMES);
        assert!(
            sql.ends_with(
                "FROM logs WHERE id = 'abc-123' AND lower(source_type) NOT IN \
                 {nano_source_deny:Array(String)} LIMIT 1"
            ),
            "{sql}"
        );
    }

    #[test]
    fn fetch_log_sql_with_audit_exclusion_and_time_range() {
        let tr = TimeRangeInput {
            start: Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
            end: Utc.with_ymd_and_hms(2026, 1, 2, 4, 5, 6).unwrap(),
        };
        let sql = build_fetch_log_sql("logs", "abc-123", Some(&tr), None, &audit_scope(), MATERIALIZED_COLUMNS, UDM_VIEW_RENAMES);
        assert!(
            sql.contains("AND lower(source_type) NOT IN {nano_source_deny:Array(String)}"),
            "audit exclusion missing: {sql}"
        );
        assert!(
            sql.contains("AND timestamp BETWEEN '2026-01-02 03:04:05"),
            "time range missing: {sql}"
        );
    }

    #[test]
    fn fetch_log_sql_escapes_single_quotes_in_id() {
        let sql = build_fetch_log_sql("logs", "abc'; DROP--", None, None, &audit_scope(), MATERIALIZED_COLUMNS, UDM_VIEW_RENAMES);
        assert!(
            sql.contains("WHERE id = 'abc''; DROP--'"),
            "id quotes not escaped: {sql}"
        );
    }

    #[test]
    fn fetch_log_sql_quotes_dotted_ocsf_materialized_columns() {
        // OCSF profile-awareness (NAN-1241): the fetch re-adds the active
        // profile's materialized columns, which for OCSF are dotted promoted
        // paths. They MUST be double-quoted or ClickHouse reads `src_endpoint.ip`
        // as tuple sub-column access. `WHERE id =` is unchanged — OCSF now has a
        // real `id` UUID column too.
        let ocsf_cols: &[&str] = &["src_endpoint.ip", "http_response.code", "class_uid"];
        let sql = build_fetch_log_sql("ocsf_logs", "abc-123", None, None, &no_scope(), ocsf_cols, &[]);
        assert!(
            sql.contains("\"src_endpoint.ip\""),
            "dotted col must be quoted: {sql}"
        );
        assert!(
            sql.contains("\"http_response.code\""),
            "dotted col must be quoted: {sql}"
        );
        // Bare names stay bare (no needless quoting).
        assert!(sql.contains(", class_uid"), "bare col stays bare: {sql}");
        assert!(
            sql.ends_with("FROM ocsf_logs WHERE id = 'abc-123' LIMIT 1"),
            "{sql}"
        );
    }

    #[test]
    fn fetch_log_sql_with_empty_materialized_cols_emits_bare_star() {
        // Defensive: a profile with no materialized columns must not produce the
        // dangling `SELECT *, ` (trailing comma → syntax error).
        let sql = build_fetch_log_sql("logs", "abc-123", None, None, &no_scope(), &[], &[]);
        assert!(
            sql.starts_with("SELECT * FROM logs WHERE id = 'abc-123'"),
            "{sql}"
        );
    }

    #[test]
    fn fetch_log_sql_with_source_type_adds_pk_aligned_filter() {
        let tr = TimeRangeInput {
            start: Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
            end: Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 7).unwrap(),
        };
        let sql = build_fetch_log_sql(
            "logs",
            "abc-123",
            Some(&tr),
            Some("windows_sysmon"),
            &no_scope(),
            MATERIALIZED_COLUMNS,
            UDM_VIEW_RENAMES,
        );
        // source_type goes immediately after the id predicate so the PK
        // (source_type, timestamp, ...) can do a tight range read on S3-backed
        // historical partitions instead of scanning every source_type's marks.
        assert!(
            sql.starts_with("SELECT * EXCEPT (action), action AS event_type, "),
            "must rewrite action->event_type and re-add materialized cols: {sql}"
        );
        assert!(
            sql.ends_with(
                "FROM logs WHERE id = 'abc-123' AND source_type = 'windows_sysmon' AND timestamp BETWEEN '2026-01-02 03:04:05.000000' AND '2026-01-02 03:04:07.000000' LIMIT 1"
            ),
            "{sql}"
        );
    }

    /// NAN-2208: the row-expand fetch must project the profile's canonical
    /// alias, not the physical column. Before this, search returned
    /// `event_type` and this fetch returned `action` for the same column — the
    /// inspector merges both payloads, so one column surfaced under two names.
    #[test]
    fn fetch_log_sql_projects_canonical_event_type_and_drops_physical_action() {
        let sql = build_fetch_log_sql(
            "logs",
            "abc-123",
            None,
            None,
            &no_scope(),
            MATERIALIZED_COLUMNS,
            UDM_VIEW_RENAMES,
        );
        assert!(
            sql.starts_with("SELECT * EXCEPT (action), action AS event_type, "),
            "canonical alias must replace the physical column: {sql}"
        );
        // `action` must appear ONLY inside the EXCEPT and the alias expression —
        // never as a bare projected column that would duplicate `event_type`.
        let select_list = sql
            .strip_prefix("SELECT ")
            .and_then(|s| s.split(" FROM ").next())
            .expect("select list");
        assert!(
            !select_list.split(", ").any(|c| c.trim() == "action"),
            "physical `action` must not be projected alongside its alias: {sql}"
        );
    }

    /// The renamed projection must match what a bare search emits, or the two
    /// payloads disagree again the moment either side changes.
    #[test]
    fn fetch_log_sql_rename_shape_matches_default_view_base() {
        let sql = build_fetch_log_sql("logs", "abc-123", None, None, &no_scope(), &[], UDM_VIEW_RENAMES);
        assert_eq!(
            sql,
            "SELECT * EXCEPT (action), action AS event_type FROM logs WHERE id = 'abc-123' LIMIT 1",
            "must mirror build_default_view_base's `* EXCEPT (col), col AS alias`"
        );
    }

    /// OCSF has no `action` column — applying the UDM rewrite would reference a
    /// nonexistent column and fail every row-expand. Empty renames → bare `*`.
    #[test]
    fn fetch_log_sql_ocsf_no_renames_keeps_bare_star() {
        let ocsf_cols: &[&str] = &["src_endpoint.ip", "class_uid"];
        let sql = build_fetch_log_sql("ocsf_logs", "abc-123", None, None, &no_scope(), ocsf_cols, &[]);
        assert!(sql.starts_with("SELECT *, "), "{sql}");
        assert!(!sql.contains("EXCEPT"), "OCSF must not emit EXCEPT: {sql}");
        assert!(!sql.contains("event_type"), "OCSF must not emit UDM names: {sql}");
    }

    /// Pins the literal used above to the real UDM profile, so a profile change
    /// cannot silently drift away from what these tests assert.
    #[test]
    fn udm_view_renames_match_the_profile() {
        use crate::schema::SchemaProfile;
        let udm = crate::schema::UdmProfile::new();
        assert_eq!(udm.default_view_renames(), UDM_VIEW_RENAMES);
    }

    #[test]
    fn fetch_log_sql_escapes_single_quotes_in_source_type() {
        let sql =
            build_fetch_log_sql("logs", "abc-123", None, Some("evil'; DROP--"), &no_scope(), MATERIALIZED_COLUMNS, UDM_VIEW_RENAMES);
        assert!(
            sql.contains("source_type = 'evil''; DROP--'"),
            "source_type quotes not escaped: {sql}"
        );
    }
}
