// SPDX-License-Identifier: AGPL-3.0-or-later

//! Historical Analysis
//!
//! Historical analysis for false positive tuning and query validation.

use chrono::{DateTime, Duration, TimeZone, Utc};
use futures::stream::{FuturesUnordered, StreamExt};
use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;

use nanosiem_core::models::DetectionRule;
use nanosiem_core::query::{
    contains_prevalence_command, has_outer_time_modifiers, is_stateless_single_event_query,
    parse_query, pre_aggregation_subquery, preserves_event_timestamp, PrettyPrint, Query,
};
use nanosiem_core::search::{SearchRequest, TimeRangeInput};

use super::{
    DailyMatchCount, DetectionError, DetectionService, HistoricalAnalysisResult, TimeBucket,
    TuningReplayBudget, TuningWindowEvidence, TuningWindowPlan,
    AUTONOMOUS_TUNING_REPLAY_QUERY_COUNT, MAX_AUTONOMOUS_TUNING_BYTES_PER_WINDOW,
    MAX_AUTONOMOUS_TUNING_ROWS_PER_WINDOW, MAX_AUTONOMOUS_TUNING_TOTAL_SCAN_SECONDS,
    MAX_AUTONOMOUS_TUNING_WINDOWS,
};

/// Hard cap on the user-selected test range. Mirrors Google SecOps' "Run rule
/// against historical data" cap. Anything longer should use a saved search
/// rather than the interactive tester.
pub const MAX_TEST_RANGE_DAYS: i64 = 14;

/// Backtest caveat surfaced in [`HistoricalAnalysisResult::warning`] when a
/// query contains a `| prevalence` stage and runs against `nano/spool` (NAN-6428).
pub const PREVALENCE_BACKTEST_WARNING_NANO_SPOOL: &str = "Query uses | prevalence: inline *_first_seen conditions are anchored to each backtest window's end time against the current rolling prevalence snapshot, while host/event counts, rarity flags, and downstream where/eval now() expressions reflect current snapshot state (including post-window sightings and rolling-window evictions) rather than point-in-time history.";

/// Backtest caveat surfaced in [`HistoricalAnalysisResult::warning`] when a
/// query contains a `| prevalence` stage and runs against ClickHouse (NAN-6428).
pub const PREVALENCE_BACKTEST_WARNING_CLICKHOUSE: &str = "Query uses | prevalence: backtest results evaluate prevalence against current prevalence state as of now, which may under-report past novelty.";

/// Return the backend-appropriate prevalence backtest caveat warning for an
/// already-parsed nPL AST (NAN-6428).
pub fn prevalence_backtest_warning_for_ast(query: &Query, is_nano_spool: bool) -> Option<String> {
    if contains_prevalence_command(query) {
        Some(if is_nano_spool {
            PREVALENCE_BACKTEST_WARNING_NANO_SPOOL.to_string()
        } else {
            PREVALENCE_BACKTEST_WARNING_CLICKHOUSE.to_string()
        })
    } else {
        None
    }
}

/// Detect whether an nPL query string contains a `| prevalence` stage using the
/// real nPL parser/AST (ignoring comments and string literals) and return the
/// backend-appropriate backtest caveat warning (NAN-6428).
pub fn prevalence_backtest_warning_for_query(query: &str, is_nano_spool: bool) -> Option<String> {
    let candidate = nanosiem_core::search::query_processing::resolve_dataset_selector(query, None)
        .map(|(q, _)| q)
        .unwrap_or_else(|_| query.to_string());
    let parsed = parse_query(&candidate).ok()?;
    prevalence_backtest_warning_for_ast(&parsed, is_nano_spool)
}

/// Concurrency cap for stepped per-window evaluation against ClickHouse. Caps
/// the in-flight load a single test click can put on the database, regardless
/// of how many windows the rule's cadence produces over the user's range.
const STEPPED_TESTER_CONCURRENCY: usize = 16;

/// Row cap for the single-pass stateless rule-tester fast path against
/// ClickHouse (NAN-6189). We request `cap + 1` rows so any result with
/// `len() <= cap` is guaranteed untruncated; higher-volume rules fall back
/// cleanly to parallel stepped evaluation with zero silent undercounting.
const CLICKHOUSE_SINGLE_PASS_ROW_CAP: usize = 10_000;

/// Autonomous validation is background work and must leave ClickHouse capacity
/// for live hunting and scheduled detections.
// Only the enterprise AI-tuning / DaC push paths call this.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
const AUTONOMOUS_TUNING_CONCURRENCY: usize = 2;

/// Lookback used when a rule has no `lookback_minutes` set. Matches the
/// scheduler's default in `DetectionServiceConfig`.
const DEFAULT_STEPPED_LOOKBACK_MINUTES: i64 = 15;

/// Defense-in-depth cap on the number of windows a single test can fan out
/// to. The 14-day range cap already bounds typical configurations
/// (`*/5 * * * *` × 14d = 4,032 windows, fits with margin), but a
/// pathological 1-minute cron rule against the full 14-day range would
/// produce 20,160 windows — combined with N concurrent users, that's enough
/// to ride the database into the ground. Reject those upfront with a clear
/// error so the user picks a shorter range.
const MAX_STEPPED_WINDOWS: usize = 5_000;

/// Cron expression assumed when a rule has no `schedule_cron` set. Matches the
/// most common detection schedule, and only kicks in for ad-hoc query tests
/// where there's no rule object yet. 5-field form; normalized to 6-field
/// before passing to the cron crate.
const DEFAULT_STEPPED_CRON: &str = "*/5 * * * *";

/// Bucket sizes the histogram can pick from, in seconds.
/// Sorted ascending; we pick the smallest size that keeps the bucket count below
/// `MAX_BUCKETS` so the API response stays sane regardless of window length.
const BUCKET_SIZES_SECS: &[u32] = &[
    60,      // 1m
    300,     // 5m
    900,     // 15m
    3600,    // 1h
    21_600,  // 6h
    86_400,  // 1d
    604_800, // 7d
];

const MAX_BUCKETS: i64 = 50;

/// Pick a bucket size based on the requested window length.
fn pick_bucket_size_seconds(window: Duration) -> u32 {
    let secs = window.num_seconds().max(1);
    for &size in BUCKET_SIZES_SECS {
        if secs / (size as i64) <= MAX_BUCKETS {
            return size;
        }
    }
    *BUCKET_SIZES_SECS.last().unwrap()
}

impl DetectionService {
    /// NAN-5470: this service with its searches on `client` (the interactive
    /// search identity, `DualPool::clickhouse_search`). For user-controlled
    /// queries run on a user's behalf (the rule tester, backtests), so they
    /// run under that identity's profile limits and hourly quota, not the
    /// scheduler's uncapped `nanosiem`.
    pub fn with_search_client(&self, client: clickhouse::Client) -> Self {
        let mut service = self.clone();
        service.search_service = service.search_service.with_clickhouse_identity(client);
        service
    }

    // ========================================================================
    // Historical Analysis (for false positive tuning)
    // ========================================================================

    /// Run historical analysis on a rule to check for false positives
    ///
    /// This method uses ClickHouse for historical queries when DualPool is configured (Requirement 6.5):
    /// - Queries log data from ClickHouse via SearchService
    /// - Generates timechart data from ClickHouse for trend analysis
    ///
    /// Default: looks back 7 days
    ///
    /// NAN-2054: `scope` is the CALLER's per-source scope. This API's only
    /// consumers are the user-initiated meloD detection wizards (@tune / the
    /// false-positive and impact-preview helpers), which previously ran it
    /// under `ScopeSet::unrestricted()` — so a source-restricted analyst's
    /// generated tuning advice and returned match counts were computed over
    /// data they cannot see, and the sample events surfaced to them came from
    /// it too. Pass `ScopeSet::unrestricted()` ONLY from a genuine
    /// system/scheduler entry point.
    #[instrument(skip(self, scope))]
    pub async fn analyze_historical(
        &self,
        rule_id: Uuid,
        days: Option<i64>,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<HistoricalAnalysisResult, DetectionError> {
        let rule = self.get_rule(rule_id).await?;
        let days = days.unwrap_or(self.config.default_historical_days);

        let end = Utc::now();
        let start = end - Duration::days(days);
        let time_range = TimeRangeInput::new(start, end);

        info!(
            "Running historical analysis for rule {} over {} days",
            rule.name, days
        );

        let start_time = std::time::Instant::now();

        // Get total count and sample events
        let request = SearchRequest {
            query: rule.query.clone(),
            time_range: time_range.clone(),
            limit: Some(self.config.max_events_per_alert),
            offset: None,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            // NAN-1561: thread the rule's dataset so spans/metrics rules analyze
            // the right physical table.
            dataset: rule.dataset.clone(),
            deep_scan: None,
        };

        let response = self
            .search_service
            // NAN-2054: the CALLER's scope, not an unconditional SYSTEM view.
            .search(request, scope)
            .await
            .map_err(super::execution::detection_error_from_search)?;

        let (matches_by_bucket, bucket_size_seconds) = self
            .compute_match_buckets(&rule.query, &time_range, rule.dataset.clone(), scope)
            .await;
        let matches_by_day = derive_daily_counts(&matches_by_bucket);

        let execution_time_ms = start_time.elapsed().as_millis() as u64;

        // NAN-831: normalize sample events through the canonical envelope so
        // the rule-editor test drawer renders aggregate-row labels the same
        // way the matches list does (NAN-830).
        let mut sample_events = response.results;
        crate::detection::normalize_match_events_for_query(&mut sample_events, &rule.query);
        // Audit D35: the sample is capped at `max_events_per_alert` for display.
        // While it isn't capped, its length IS the exact post-processing match
        // count — correct even for `| where count > N` threshold rules that
        // legitimately return few rows (so we must NOT substitute raw
        // pre-aggregation volume here). Only when the sample hits the cap do we
        // fall back to the uncapped SQL `total_count` so a high-volume rule isn't
        // frozen at exactly the cap (`min(len, 100)`); clamp so we never
        // under-report the sample.
        let cap = self.config.max_events_per_alert;
        let total_matches = if sample_events.len() < cap {
            sample_events.len() as u64
        } else {
            response.total_count.max(sample_events.len() as u64)
        };

        Ok(HistoricalAnalysisResult {
            rule_id: rule.id,
            rule_name: rule.name,
            time_range,
            // Uncapped match count (audit D35): exact sample length until the
            // display cap is hit, then the SQL total_count.
            total_matches,
            sample_events,
            matches_by_day,
            matches_by_bucket,
            bucket_size_seconds,
            execution_time_ms,
            // Single-search path: a query failure returns Err directly, so no
            // silent per-window swallowing to report (audit D3b).
            failed_windows: 0,
            error_sample: None,
            warning: prevalence_backtest_warning_for_query(&rule.query, false),
            canary_results: None,
        })
    }

    /// Run historical analysis using a query string (for testing before creating a rule)
    ///
    /// Uses ClickHouse for historical queries when DualPool is configured (Requirement 6.5).
    ///
    /// NAN-2054: `scope` is the CALLER's per-source scope — see
    /// [`Self::analyze_historical`].
    #[instrument(skip(self, scope))]
    pub async fn analyze_query_historical(
        &self,
        query: &str,
        days: Option<i64>,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<HistoricalAnalysisResult, DetectionError> {
        let days = days.unwrap_or(self.config.default_historical_days);
        let end = Utc::now();
        let start = end - Duration::days(days);
        let time_range = TimeRangeInput::new(start, end);

        self.analyze_query_with_time_range(query, time_range, scope)
            .await
    }

    /// Stepped historical analysis for a saved rule (NAN-741).
    ///
    /// Evaluates the rule's query the way the production scheduler would —
    /// once per cron tick within `[start, end]`, against the rule's lookback
    /// window — then aggregates per-window match counts into the
    /// `total_matches` and `matches_by_bucket` returned to the UI. This
    /// replaces the old single-shot aggregation that silently green-lit
    /// thresholds unreachable in any individual scheduled window (e.g.
    /// `where failures > 60` over a 15-min lookback).
    ///
    /// The per-window executor is `evaluate_window`, which is also called by
    /// `execute_rule` in production — so the test path cannot diverge from
    /// the scheduler path in query semantics.
    #[instrument(
        // NAN-2047: never record `scope` — it's the caller's denied-source set
        // (authorization metadata, high-cardinality).
        skip(self, rule, scope),
        fields(rule_id = %rule.id, rule_name = %rule.name)
    )]
    pub async fn analyze_rule_stepped(
        &self,
        rule: &DetectionRule,
        time_range: TimeRangeInput,
        // NAN-2047: caller's effective source scope for the tester's searches.
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<HistoricalAnalysisResult, DetectionError> {
        validate_test_range(&time_range)?;
        self.validate_query(&rule.query)?;

        let lookback_minutes = rule
            .lookback_minutes
            .map(|m| m as i64)
            .unwrap_or(DEFAULT_STEPPED_LOOKBACK_MINUTES);
        let lookback = Duration::minutes(lookback_minutes);
        let cron_expr = rule
            .schedule_cron
            .as_deref()
            .unwrap_or(DEFAULT_STEPPED_CRON);

        let windows = with_trailing_window(
            enumerate_test_windows(&time_range, cron_expr, lookback)?,
            &time_range,
            lookback,
        );
        if windows.len() > MAX_STEPPED_WINDOWS {
            return Err(DetectionError::InvalidQuery(format!(
                "Selected range produces {} evaluation windows for this rule's \
                 cadence, which exceeds the {}-window cap. Pick a shorter range \
                 or use a coarser schedule.",
                windows.len(),
                MAX_STEPPED_WINDOWS,
            )));
        }
        let bucket_size_seconds = step_seconds(cron_expr).unwrap_or(0) as u32;

        info!(
            rule_id = %rule.id,
            rule_name = %rule.name,
            windows = windows.len(),
            cron = cron_expr,
            lookback_minutes = lookback_minutes,
            "Stepped rule test: evaluating {} windows", windows.len()
        );

        let result = self
            .run_stepped_windows(
                &rule.query,
                &windows,
                bucket_size_seconds,
                rule.dataset.clone(),
                scope,
            )
            .await;

        Ok(HistoricalAnalysisResult {
            rule_id: rule.id,
            rule_name: rule.name.clone(),
            time_range,
            ..result
        })
    }

    /// Stepped historical analysis for an ad-hoc query (rule not yet saved).
    ///
    /// Same semantics as `analyze_rule_stepped` but with no `DetectionRule`
    /// to read schedule/lookback from — the caller passes them explicitly.
    /// Used by `POST /api/rules/test` from the rule editor before save.
    #[instrument(skip(self, query, scope))]
    pub async fn analyze_query_stepped(
        &self,
        query: &str,
        time_range: TimeRangeInput,
        schedule_cron: Option<&str>,
        lookback_minutes: Option<i64>,
        dataset: Option<String>,
        // NAN-2047: caller's effective source scope for the tester's searches.
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<HistoricalAnalysisResult, DetectionError> {
        validate_test_range(&time_range)?;
        self.validate_query(query)?;

        let lookback =
            Duration::minutes(lookback_minutes.unwrap_or(DEFAULT_STEPPED_LOOKBACK_MINUTES));
        let cron_expr = schedule_cron.unwrap_or(DEFAULT_STEPPED_CRON);

        let windows = with_trailing_window(
            enumerate_test_windows(&time_range, cron_expr, lookback)?,
            &time_range,
            lookback,
        );
        if windows.len() > MAX_STEPPED_WINDOWS {
            return Err(DetectionError::InvalidQuery(format!(
                "Selected range produces {} evaluation windows for this rule's \
                 cadence, which exceeds the {}-window cap. Pick a shorter range \
                 or use a coarser schedule.",
                windows.len(),
                MAX_STEPPED_WINDOWS,
            )));
        }
        let bucket_size_seconds = step_seconds(cron_expr).unwrap_or(0) as u32;

        info!(
            windows = windows.len(),
            cron = cron_expr,
            "Stepped ad-hoc query test: evaluating {} windows",
            windows.len()
        );

        let result = self
            .run_stepped_windows(query, &windows, bucket_size_seconds, dataset, scope)
            .await;

        Ok(HistoricalAnalysisResult {
            rule_id: Uuid::nil(),
            rule_name: "Ad-hoc Query".to_string(),
            time_range,
            ..result
        })
    }

    /// Fan out across `windows` with bounded concurrency, collecting per-window
    /// match counts and a sample of matched events. Returns a partial
    /// `HistoricalAnalysisResult` with rule_id/rule_name/time_range left as
    /// defaults — callers fill those in.
    async fn run_stepped_windows(
        &self,
        query: &str,
        windows: &[TimeRangeInput],
        bucket_size_seconds: u32,
        dataset: Option<String>,
        // NAN-2047: the caller's effective source scope — each stepped-window
        // search runs under it, so the interactive tester cannot read sources
        // the caller is denied. The test handlers compose it from the caller's
        // deny set (+ audit gate); this method is only reached from those
        // user-triggered paths (analyze_rule_stepped / analyze_query_stepped).
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> HistoricalAnalysisResult {
        let start_time = std::time::Instant::now();
        let max_samples = self.config.max_events_per_alert;

        // NAN-6189: Fast single-pass evaluation for stateless single-event
        // queries over event datasets when there are multiple windows. Runs ONE
        // ClickHouse query over `[min_start, max_end)` with `limit = cap + 1`
        // and attributes each matched row to its exact earliest half-open
        // `[w.start, w.end)` window in O(log W). Falls back seamlessly to the
        // parallel stepped path on cap hit, missing timestamp, or query error.
        if windows.len() > 1 {
            if let Some(fast_result) = self
                .try_run_single_pass_stateless(
                    query,
                    windows,
                    bucket_size_seconds,
                    dataset.clone(),
                    scope,
                    max_samples,
                    start_time,
                )
                .await
            {
                return fast_result;
            }
        }

        let semaphore = Arc::new(Semaphore::new(STEPPED_TESTER_CONCURRENCY));

        // NAN-2047 (codex): share ONE Arc of the caller scope across all queued
        // window futures instead of deep-cloning the deny-set BTreeSet per
        // window (a large deny set near the window cap would be O(windows ×
        // denied) allocations). Each future holds a cheap Arc clone.
        let scope = Arc::new(scope.clone());
        let mut futures = FuturesUnordered::new();
        for window in windows {
            let sem = semaphore.clone();
            let svc = self.clone();
            let q = query.to_string();
            let w = window.clone();
            // NAN-1561: thread the rule's dataset so a spans/metrics backtest
            // queries the right physical table instead of silently scanning logs.
            let ds = dataset.clone();
            let sc = Arc::clone(&scope);
            futures.push(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .expect("stepped tester semaphore should not close");
                let result = svc.evaluate_window(&q, w.clone(), ds, &sc).await;
                (w, result)
            });
        }

        // NAN-5302: consecutive windows overlap whenever lookback > step, so
        // the same event is returned by every window that covers it. Production
        // dedups those via `detection_matched_events` (`matched_event_id`), so
        // the tester does the same in memory: each distinct event counts ONCE,
        // attributed to the earliest tick that would have matched it.
        let mut acc = SteppedMatchAccumulator::new(max_samples);
        // Audit D3b: track window failures so the tester surfaces "N windows
        // errored" instead of silently reporting them as `count: 0` — which made
        // a rule that errors every cycle look like a healthy "0 matches" rule.
        let mut failed_windows: u32 = 0;
        let mut error_sample: Option<String> = None;

        while let Some((window, result)) = futures.next().await {
            // Use the tick time (window end) as bucket_start so the histogram
            // is anchored at the moment the rule "fired" — not the start of
            // its lookback window, which can extend before the user-selected
            // range.
            match result {
                Ok(rows) => acc.add_window(window.end, rows),
                Err(e) => {
                    warn!(
                        "Stepped tester: window {}..{} failed: {}",
                        window.start, window.end, e
                    );
                    failed_windows += 1;
                    if error_sample.is_none() {
                        error_sample = Some(e.to_string());
                    }
                    acc.add_failed_window(window.end);
                }
            }
        }

        let (total_matches, mut sample_events, buckets) = acc.finish();

        // Normalize the capped sample as one batch: parse the risk declaration once.
        crate::detection::normalize_match_events_for_query(&mut sample_events, query);

        let matches_by_day = derive_daily_counts(&buckets);
        let execution_time_ms = start_time.elapsed().as_millis() as u64;

        HistoricalAnalysisResult {
            rule_id: Uuid::nil(),
            rule_name: String::new(),
            time_range: TimeRangeInput::new(Utc::now(), Utc::now()),
            total_matches,
            sample_events,
            matches_by_day,
            matches_by_bucket: buckets,
            bucket_size_seconds,
            execution_time_ms,
            failed_windows,
            error_sample,
            warning: prevalence_backtest_warning_for_query(query, false),
            canary_results: None,
        }
    }

    /// Attempt to evaluate a stateless single-event detection query in a single
    /// ClickHouse scan across the union of `windows` (NAN-6189). Returns `None`
    /// whenever the query is not eligible or the single-pass result hits the
    /// row cap / lacks timestamps / errors, signaling the caller to fall back
    /// to parallel stepped evaluation with zero silent undercounting.
    #[allow(clippy::too_many_arguments)]
    async fn try_run_single_pass_stateless(
        &self,
        query: &str,
        windows: &[TimeRangeInput],
        bucket_size_seconds: u32,
        dataset: Option<String>,
        scope: &nanosiem_core::auth::ScopeSet,
        max_samples: usize,
        start_time: std::time::Instant,
    ) -> Option<HistoricalAnalysisResult> {
        let (resolved_query, resolved_dataset) =
            nanosiem_core::search::query_processing::resolve_dataset_selector(
                query,
                dataset.as_deref(),
            )
            .ok()?;

        // Only raw event datasets carry uniform half-open `timestamp` bounds;
        // derived datasets (`risk`, `metrics`, `signals`, `deviations`, `spans`)
        // stay on the stepped path.
        let is_event_dataset = resolved_dataset
            .as_deref()
            .or(dataset.as_deref())
            .is_none_or(|d| {
                matches!(
                    d.trim().to_ascii_lowercase().as_str(),
                    "" | "logs" | "events"
                )
            });
        if !is_event_dataset {
            return None;
        }
        if has_outer_time_modifiers(&resolved_query) {
            return None;
        }
        let parsed = parse_query(&resolved_query).ok()?;
        if !is_stateless_single_event_query(&parsed) || !preserves_event_timestamp(&parsed) {
            return None;
        }

        let window_index = HalfOpenWindowAttributionIndex::try_from_windows(windows)?;
        let union_range = window_index.union_time_range();

        let resp = match self
            .evaluate_window_response_with_limit(
                query,
                union_range,
                dataset,
                CLICKHOUSE_SINGLE_PASS_ROW_CAP + 1,
                scope,
            )
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                debug!(
                    error = %err,
                    windows = windows.len(),
                    "Single-pass stateless rule test failed; falling back to stepped windows"
                );
                return None;
            }
        };

        if ch_single_pass_response_is_incomplete(&resp, CLICKHOUSE_SINGLE_PASS_ROW_CAP) {
            debug!(
                rows = resp.results.len(),
                truncated = resp.truncated,
                cap = CLICKHOUSE_SINGLE_PASS_ROW_CAP,
                windows = windows.len(),
                "Single-pass stateless rule test incomplete/truncated; falling back to stepped windows"
            );
            return None;
        }

        let mut acc = SteppedMatchAccumulator::new(max_samples);
        acc.register_ticks(windows.iter().map(|w| w.end));
        if !attribute_ch_single_pass_rows(resp.results, &window_index, &mut acc) {
            debug!(
                windows = windows.len(),
                "Single-pass stateless rule test encountered missing/out-of-union row timestamp; falling back to stepped windows"
            );
            return None;
        }

        let (total_matches, mut sample_events, buckets) = acc.finish();
        crate::detection::normalize_match_events_for_query(&mut sample_events, query);
        let matches_by_day = derive_daily_counts(&buckets);
        let execution_time_ms = start_time.elapsed().as_millis() as u64;

        info!(
            windows = windows.len(),
            total_matches,
            execution_time_ms,
            "Single-pass stateless rule test completed in 1 ClickHouse scan"
        );

        Some(HistoricalAnalysisResult {
            rule_id: Uuid::nil(),
            rule_name: String::new(),
            time_range: TimeRangeInput::new(Utc::now(), Utc::now()),
            total_matches,
            sample_events,
            matches_by_day,
            matches_by_bucket: buckets,
            bucket_size_seconds,
            execution_time_ms,
            failed_windows: 0,
            error_sample: None,
            warning: prevalence_backtest_warning_for_ast(&parsed, false),
            canary_results: None,
        })
    }

    /// Replay an identity-preserving query over a fixed set of production
    /// schedule/lookback windows for autonomous tuning validation.
    ///
    /// Counts are exact only when every window succeeds, no autonomous row or
    /// byte budget is reached, and every returned row carries the physical
    /// source `id`. Callers persist those conditions and fail closed otherwise.
    // Only the enterprise AI-tuning / DaC push paths call this.
    #[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
    pub(crate) async fn evaluate_tuning_windows(
        &self,
        query: &str,
        windows: &[TimeRangeInput],
        dataset: Option<String>,
        budget: TuningReplayBudget,
        query_id_prefix: &str,
    ) -> TuningWindowEvidence {
        // NAN-5616: a replay runs unrestricted (system scope), so a query the
        // rule save path refuses (dataset=signals, directly or through a
        // subsearch) is never replayed: fail closed, nothing runs.
        if Self::reject_signals_dataset_rule(dataset.as_deref(), query).is_err() {
            return TuningWindowEvidence {
                failed_windows: u32::try_from(windows.len().max(1)).unwrap_or(u32::MAX),
                ..TuningWindowEvidence::default()
            };
        }
        if budget.rows == 0 || budget.bytes == 0 {
            return TuningWindowEvidence {
                budget_exceeded: true,
                ..TuningWindowEvidence::default()
            };
        }

        let semaphore = Arc::new(Semaphore::new(AUTONOMOUS_TUNING_CONCURRENCY));
        let max_samples = self.config.max_events_per_alert;
        let mut futures = FuturesUnordered::new();
        let result_limit = usize::try_from(
            (MAX_AUTONOMOUS_TUNING_ROWS_PER_WINDOW + 1).min(budget.rows.saturating_add(1)),
        )
        .expect("autonomous tuning row cap fits usize");
        let result_byte_limit = MAX_AUTONOMOUS_TUNING_BYTES_PER_WINDOW.min(budget.bytes);
        let query_ids = tuning_replay_query_ids(query_id_prefix, windows.len());

        for (window, query_id) in windows.iter().zip(query_ids.iter().cloned()) {
            let sem = semaphore.clone();
            let service = self.clone();
            let query = query.to_string();
            let window = window.clone();
            let dataset = dataset.clone();
            futures.push(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .expect("stepped tuning semaphore should not close");
                service
                    .evaluate_tuning_window(
                        &query,
                        window,
                        dataset,
                        result_limit,
                        result_byte_limit,
                        query_id,
                    )
                    .await
            });
        }

        let mut source_ids = HashSet::new();
        let mut sample_events = Vec::new();
        let mut rows_examined = 0_u64;
        let mut bytes_examined = 0_u64;
        let mut failed_windows = 0_u32;
        let mut truncated_windows = 0_u32;
        let mut identity_errors = 0_u64;
        let mut budget_exceeded = false;
        let mut cancel_remaining = false;

        while let Some(result) = futures.next().await {
            match result {
                Ok(rows) => {
                    if autonomous_window_is_truncated(rows.len()) {
                        truncated_windows = truncated_windows.saturating_add(1);
                        cancel_remaining = true;
                        break;
                    }

                    let Some((next_rows_examined, next_bytes_examined)) =
                        replay_batch_usage(&rows, rows_examined, bytes_examined, budget)
                    else {
                        budget_exceeded = true;
                        cancel_remaining = true;
                        break;
                    };

                    rows_examined = next_rows_examined;
                    bytes_examined = next_bytes_examined;

                    for row in rows {
                        if sample_events.len() < max_samples {
                            sample_events.push(row.clone());
                        }

                        let source_id = row
                            .get("id")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|value| Uuid::parse_str(value).ok());
                        match source_id {
                            Some(id) => {
                                source_ids.insert(id);
                            }
                            None => identity_errors = identity_errors.saturating_add(1),
                        }
                    }
                    if identity_errors > 0 {
                        cancel_remaining = true;
                        break;
                    }
                }
                Err(error) => {
                    failed_windows = failed_windows.saturating_add(1);
                    warn!(error = %error, "Stepped tuning validation window failed");
                    cancel_remaining = true;
                    break;
                }
            }
        }

        if cancel_remaining {
            // NAN-5723: each window's companions too, not just its data query.
            let kill_set = tuning_replay_kill_set(&query_ids);
            if let Err(error) = self.search_service.cancel_exact_queries(&kill_set).await {
                warn!(error = %error, "Failed to cancel remaining tuning replay queries");
            }
        }

        TuningWindowEvidence {
            total_matches: u64::try_from(source_ids.len()).unwrap_or(u64::MAX),
            source_ids,
            sample_events,
            rows_examined,
            bytes_examined,
            failed_windows,
            truncated_windows,
            identity_errors,
            budget_exceeded,
        }
    }

    /// Explicitly kill every possible query ID for one or more replay lanes.
    /// Used by the outer timeout, whose cancellation drops the replay future
    /// before its normal error cleanup can run.
    // Only the enterprise AI-tuning / DaC push paths call this.
    #[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
    pub async fn cancel_tuning_replays(
        &self,
        query_id_prefixes: &[&str],
        window_count: usize,
    ) -> Result<bool, nanosiem_core::search::SearchError> {
        let query_ids = query_id_prefixes
            .iter()
            .flat_map(|prefix| tuning_replay_query_ids(prefix, window_count))
            .collect::<Vec<_>>();
        self.search_service
            .cancel_exact_queries(&tuning_replay_kill_set(&query_ids))
            .await
    }

    /// Run historical analysis using a query string with explicit time range
    ///
    /// Uses ClickHouse for historical queries when DualPool is configured (Requirement 6.5).
    /// Generates timechart data from ClickHouse for trend analysis.
    ///
    /// NAN-2054: `scope` is the CALLER's per-source scope — see
    /// [`Self::analyze_historical`].
    #[instrument(skip(self, scope))]
    pub async fn analyze_query_with_time_range(
        &self,
        query: &str,
        time_range: TimeRangeInput,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<HistoricalAnalysisResult, DetectionError> {
        // Validate the query
        self.validate_query(query)?;

        info!(
            "Running historical analysis for query from {} to {}",
            time_range.start, time_range.end
        );

        let start_time = std::time::Instant::now();

        // Get total count and sample events
        let request = SearchRequest {
            query: query.to_string(),
            time_range: time_range.clone(),
            limit: Some(self.config.max_events_per_alert),
            offset: None,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            // KNOWN LIMITATION (NAN-1561): this ad-hoc query-string analysis path
            // has no DetectionRule and therefore no dataset — it always queries
            // logs. The saved-rule paths (analyze_historical / evaluate_window /
            // the stepped tester) thread the rule's dataset correctly. Spans/
            // metrics rules should be tested via the stepped tester, which is
            // dataset-aware.
            dataset: None,
            deep_scan: None,
        };

        let response = self
            .search_service
            // NAN-2054: the CALLER's scope, not an unconditional SYSTEM view.
            .search(request, scope)
            .await
            .map_err(super::execution::detection_error_from_search)?;

        let (matches_by_bucket, bucket_size_seconds) = self
            .compute_match_buckets(query, &time_range, None, scope)
            .await;
        let matches_by_day = derive_daily_counts(&matches_by_bucket);

        let execution_time_ms = start_time.elapsed().as_millis() as u64;

        // NAN-831: canonical envelope (see analyze_rule_historical above).
        let mut sample_events = response.results;
        crate::detection::normalize_match_events_for_query(&mut sample_events, query);
        // Audit D35: the sample is capped at `max_events_per_alert` for display.
        // While it isn't capped, its length IS the exact post-processing match
        // count — correct even for `| where count > N` threshold rules that
        // legitimately return few rows (so we must NOT substitute raw
        // pre-aggregation volume here). Only when the sample hits the cap do we
        // fall back to the uncapped SQL `total_count` so a high-volume rule isn't
        // frozen at exactly the cap (`min(len, 100)`); clamp so we never
        // under-report the sample.
        let cap = self.config.max_events_per_alert;
        let total_matches = if sample_events.len() < cap {
            sample_events.len() as u64
        } else {
            response.total_count.max(sample_events.len() as u64)
        };

        Ok(HistoricalAnalysisResult {
            rule_id: Uuid::nil(), // No rule ID for ad-hoc query
            rule_name: "Ad-hoc Query".to_string(),
            time_range,
            // Uncapped match count (audit D35): exact sample length until the
            // display cap is hit, then the SQL total_count.
            total_matches,
            sample_events,
            matches_by_day,
            matches_by_bucket,
            bucket_size_seconds,
            execution_time_ms,
            // Single-search path: a query failure returns Err directly, so no
            // silent per-window swallowing to report (audit D3b).
            failed_windows: 0,
            error_sample: None,
            warning: prevalence_backtest_warning_for_query(query, false),
            canary_results: None,
        })
    }

    /// Compute match counts bucketed at a granularity that adapts to the window.
    ///
    /// For aggregated rules (`| stats`, `| chart`, `| timechart`, etc.) the
    /// counts come from the pre-aggregation filter, not the (collapsed)
    /// post-aggregation rows — otherwise the histogram would either error
    /// (UNKNOWN_IDENTIFIER from chaining `| timechart` after `| stats count by
    /// src_ip`) or only show a single bar.
    ///
    /// Returns `(buckets, bucket_size_seconds)`. On any failure (parse error,
    /// search error, etc.) returns `(vec![], 0)` so the endpoint still
    /// responds successfully with sample events.
    ///
    /// NAN-2054: `scope` is threaded from the caller so the timechart used for
    /// the noise assessment counts the same rows the caller may read.
    async fn compute_match_buckets(
        &self,
        query: &str,
        time_range: &TimeRangeInput,
        dataset: Option<String>,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> (Vec<TimeBucket>, u32) {
        let bucket_size = pick_bucket_size_seconds(time_range.end - time_range.start);

        // Parse the query so we can split off the pre-aggregation filter.
        let parsed = match parse_query(query) {
            Ok(q) => q,
            Err(e) => {
                debug!(
                    "Skipping match histogram: query failed to parse for bucketing: {}",
                    e
                );
                return (Vec::new(), 0);
            }
        };

        // For aggregated rules, base the histogram on the row stream feeding
        // the first aggregation. For raw-event rules, use the whole query.
        let base_filter = pre_aggregation_subquery(&parsed)
            .unwrap_or(&parsed)
            .pretty_print();

        let timechart_query = format!("{} | timechart span={}s count()", base_filter, bucket_size);
        // Cap at MAX_BUCKETS + a small slack for boundary buckets.
        let limit = (MAX_BUCKETS as usize) + 5;
        let buckets = self
            .fetch_bucket_counts(&timechart_query, time_range, limit, dataset, scope)
            .await;
        (buckets, bucket_size)
    }

    /// Fetch bucket counts using a timechart query.
    async fn fetch_bucket_counts(
        &self,
        timechart_query: &str,
        time_range: &TimeRangeInput,
        limit: usize,
        dataset: Option<String>,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Vec<TimeBucket> {
        let request = SearchRequest {
            query: timechart_query.to_string(),
            time_range: time_range.clone(),
            limit: Some(limit),
            offset: None,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            // NAN-1561: threaded from the caller's rule dataset (None for the
            // ad-hoc query path, which has no rule and therefore queries logs).
            dataset,
            deep_scan: None,
        };

        // NAN-2054: the CALLER's scope, threaded from the analysis entry point.
        match self.search_service.search(request, scope).await {
            Ok(response) => response
                .results
                .iter()
                .filter_map(|row| {
                    let bucket_start = row
                        .get("time_bucket")
                        .or_else(|| row.get("timestamp"))
                        .and_then(parse_bucket_timestamp)?;
                    let count = row
                        .get("count")
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_i64().map(|n| n.max(0) as u64))
                                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                        })
                        .unwrap_or(0);
                    Some(TimeBucket {
                        bucket_start,
                        count,
                    })
                })
                .collect(),
            Err(e) => {
                warn!("Histogram query failed: {}", e);
                Vec::new()
            }
        }
    }
}

#[derive(Default)]
// Only the enterprise AI-tuning / DaC push paths call this.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
struct JsonByteCounter(u64);

impl Write for JsonByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(u64::try_from(buf.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| io::Error::other("serialized event size overflow"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Only the enterprise AI-tuning / DaC push paths call this.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
fn serialized_json_size(value: &serde_json::Value) -> Option<u64> {
    let mut counter = JsonByteCounter::default();
    serde_json::to_writer(&mut counter, value).ok()?;
    Some(counter.0)
}

// Only the enterprise AI-tuning / DaC push paths call this.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
fn replay_batch_usage(
    rows: &[serde_json::Value],
    rows_examined: u64,
    bytes_examined: u64,
    budget: TuningReplayBudget,
) -> Option<(u64, u64)> {
    let next_rows = rows_examined.checked_add(u64::try_from(rows.len()).ok()?)?;
    if next_rows > budget.rows {
        return None;
    }

    let batch_bytes = rows.iter().try_fold(0_u64, |total, row| {
        serialized_json_size(row)
            .and_then(|size| size.checked_add(1))
            .and_then(|size| total.checked_add(size))
    })?;
    if autonomous_window_bytes_exceeded(batch_bytes) {
        return None;
    }
    let next_bytes = bytes_examined.checked_add(batch_bytes)?;
    (next_bytes <= budget.bytes).then_some((next_rows, next_bytes))
}

// Only the enterprise AI-tuning / DaC push paths call this.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
fn autonomous_window_is_truncated(row_count: usize) -> bool {
    u64::try_from(row_count).unwrap_or(u64::MAX) > MAX_AUTONOMOUS_TUNING_ROWS_PER_WINDOW
}

// Only the enterprise AI-tuning / DaC push paths call this.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
fn autonomous_window_bytes_exceeded(byte_count: u64) -> bool {
    byte_count > MAX_AUTONOMOUS_TUNING_BYTES_PER_WINDOW
}

// Only the enterprise AI-tuning / DaC push paths call this.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
fn tuning_replay_query_ids(prefix: &str, window_count: usize) -> Vec<String> {
    (0..window_count)
        .map(|index| format!("{prefix}-{index}"))
        .collect()
}

/// NAN-5723: every replay window runs a full search, which can spawn
/// companion queries (`-count`, `-guard`, `-base-count`, ...); the kill set
/// is each window's data id plus its derived ids.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
fn tuning_replay_kill_set(window_query_ids: &[String]) -> Vec<String> {
    window_query_ids
        .iter()
        .flat_map(|id| nanosiem_core::search::companion_query_id::all_query_ids(id))
        .collect()
}

/// Enumerate the cron-tick times in `[range.start, range.end]` and return one
/// `TimeRangeInput` per tick covering `[tick - lookback, tick]`. Mirrors what
/// the production scheduler would have evaluated at each tick within the
/// user-selected range.
///
/// Errors if the cron expression doesn't parse. Empty result is valid (e.g.
/// daily-cron rule tested against a 1-hour range that doesn't contain a tick).
pub fn enumerate_test_windows(
    range: &TimeRangeInput,
    schedule_cron: &str,
    lookback: Duration,
) -> Result<Vec<TimeRangeInput>, DetectionError> {
    let normalized = crate::detection::scheduler::normalize_cron_expression(schedule_cron);
    let schedule = cron::Schedule::from_str(&normalized)
        .map_err(|e| DetectionError::InvalidCronExpression(format!("{}: {}", schedule_cron, e)))?;

    // Audit D36: `Schedule::after` yields ticks strictly greater than its
    // argument, so a tick landing exactly on `range.start` — which the
    // production scheduler WOULD evaluate — was excluded. Probe from one second
    // earlier (cron ticks are second-granular) and drop anything before
    // `range.start`, so an on-boundary tick is included.
    // `checked_sub` guards a chrono-min underflow — unreachable in practice
    // (`validate_test_range` bounds live ranges to a 14-day window near now),
    // but falling back to `range.start` degrades gracefully to the old
    // strictly-after behavior rather than panicking.
    let probe = range
        .start
        .checked_sub_signed(Duration::seconds(1))
        .unwrap_or(range.start);
    let mut windows = Vec::new();
    for tick in schedule.after(&probe) {
        if tick < range.start {
            continue;
        }
        if tick > range.end {
            break;
        }
        // When `lookback > step` consecutive windows overlap; the interactive
        // tester de-duplicates events across them in `SteppedMatchAccumulator`
        // (NAN-5302), the same way production dedups across cycles.
        windows.push(TimeRangeInput::new(tick - lookback, tick));
    }
    Ok(windows)
}

/// Distinct-event accumulator for the stepped rule tester (NAN-5302).
///
/// Overlapping lookback windows return the same event once per window that
/// covers it. Production suppresses those repeats through
/// `detection_matched_events`, keyed by [`super::helpers::matched_event_id`];
/// this mirrors that in memory so `total_matches` is the number of DISTINCT
/// events the rule would have matched, each bucket counts the events first
/// matched at that tick, and the sample holds no duplicates. Windows complete
/// in arbitrary order, so attribution keeps the EARLIEST tick per event,
/// which makes the result independent of query completion order.
pub(crate) struct SteppedMatchAccumulator {
    max_samples: usize,
    /// event-id digest → earliest tick (window end) whose window returned it.
    /// Keyed by a 64-bit digest of the id, not the id string: a broad rule
    /// over the full 14-day range can return millions of distinct events, and
    /// the digest keeps each entry at ~24 bytes instead of ~100 (a collision
    /// would merely under-count by one in a tester estimate).
    first_seen: std::collections::HashMap<u64, DateTime<Utc>>,
    /// Every evaluated tick, so empty and failed windows still get a bucket.
    ticks: Vec<DateTime<Utc>>,
    /// Up to `max_samples` distinct events, keyed by event-id digest.
    samples: std::collections::HashMap<u64, serde_json::Value>,
}

/// Stable 64-bit digest of a matched-event id (same input as production's
/// `detection_matched_events.event_id`).
fn event_id_digest(row: &serde_json::Value) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    super::helpers::matched_event_id(row).hash(&mut h);
    h.finish()
}

impl SteppedMatchAccumulator {
    pub(crate) fn new(max_samples: usize) -> Self {
        Self {
            max_samples,
            first_seen: std::collections::HashMap::new(),
            ticks: Vec::new(),
            samples: std::collections::HashMap::new(),
        }
    }

    pub(crate) fn add_window(&mut self, tick: DateTime<Utc>, rows: Vec<serde_json::Value>) {
        self.ticks.push(tick);
        for row in rows {
            self.add_matched_event(tick, row);
        }
    }

    pub(crate) fn register_ticks(&mut self, ticks: impl IntoIterator<Item = DateTime<Utc>>) {
        self.ticks.extend(ticks);
    }

    pub(crate) fn add_matched_event(&mut self, tick: DateTime<Utc>, row: serde_json::Value) {
        let id = event_id_digest(&row);
        let first = self.first_seen.entry(id).or_insert(tick);
        if tick < *first {
            *first = tick;
        }
        if self.samples.len() < self.max_samples {
            self.samples.entry(id).or_insert(row);
        }
    }

    pub(crate) fn add_failed_window(&mut self, tick: DateTime<Utc>) {
        self.ticks.push(tick);
    }

    /// Returns `(distinct_total, samples, chronological buckets)`. Samples are
    /// ordered by first-matching tick so the drawer reads oldest-first.
    pub(crate) fn finish(self) -> (u64, Vec<serde_json::Value>, Vec<TimeBucket>) {
        let mut per_tick: BTreeMap<DateTime<Utc>, u64> = BTreeMap::new();
        for tick in &self.ticks {
            per_tick.entry(*tick).or_insert(0);
        }
        for tick in self.first_seen.values() {
            *per_tick.entry(*tick).or_insert(0) += 1;
        }
        let buckets = per_tick
            .into_iter()
            .map(|(bucket_start, count)| TimeBucket {
                bucket_start,
                count,
            })
            .collect();

        let mut samples: Vec<(DateTime<Utc>, u64, serde_json::Value)> = self
            .samples
            .into_iter()
            .map(|(id, row)| {
                let tick = self.first_seen.get(&id).copied().unwrap_or_else(Utc::now);
                (tick, id, row)
            })
            .collect();
        samples.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        (
            self.first_seen.len() as u64,
            samples.into_iter().map(|(_, _, row)| row).collect(),
            buckets,
        )
    }
}

/// Append a final window ending at `range.end` when the last cron tick falls
/// short of it (NAN-5302). Without it, an event younger than one tick was
/// invisible to the tester (test said 0 while search said 1), because the
/// production scheduler would only see it at the NEXT tick, after the range.
/// Interactive tester only — autonomous tuning keeps exact production ticks.
pub(crate) fn with_trailing_window(
    mut windows: Vec<TimeRangeInput>,
    range: &TimeRangeInput,
    lookback: Duration,
) -> Vec<TimeRangeInput> {
    let needs_tail = match windows.last() {
        Some(last) => last.end < range.end,
        None => range.end > range.start,
    };
    if needs_tail {
        windows.push(TimeRangeInput::new(range.end - lookback, range.end));
    }
    windows
}

/// Build the exact production cadence/lookback windows used by autonomous
/// tuning validation while enforcing its tighter unattended-workload limits.
// Only the enterprise AI-tuning / DaC push paths call this.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
pub(crate) fn tuning_test_windows(
    range: &TimeRangeInput,
    schedule_cron: Option<&str>,
    lookback_minutes: Option<i64>,
) -> Result<TuningWindowPlan, DetectionError> {
    validate_test_range(range)?;
    let schedule_cron = schedule_cron.ok_or_else(|| {
        DetectionError::InvalidQuery(
            "Autonomous tuning validation requires the rule's production schedule".to_string(),
        )
    })?;
    let lookback_minutes = lookback_minutes.ok_or_else(|| {
        DetectionError::InvalidQuery(
            "Autonomous tuning validation requires the rule's explicit production lookback"
                .to_string(),
        )
    })?;
    if !(1..=10_080).contains(&lookback_minutes) {
        return Err(DetectionError::InvalidQuery(format!(
            "Autonomous tuning lookback must be between 1 and 10080 minutes (got {lookback_minutes})"
        )));
    }
    let windows =
        enumerate_test_windows(range, schedule_cron, Duration::minutes(lookback_minutes))?;
    if windows.len() > MAX_AUTONOMOUS_TUNING_WINDOWS {
        return Err(DetectionError::InvalidQuery(format!(
            "Autonomous tuning produces {} evaluation windows, exceeding the {}-window cap",
            windows.len(),
            MAX_AUTONOMOUS_TUNING_WINDOWS
        )));
    }
    let total_scan_seconds = windows
        .iter()
        .try_fold(0_i64, |total, window| {
            total.checked_add((window.end - window.start).num_seconds())
        })
        .and_then(|seconds| seconds.checked_mul(AUTONOMOUS_TUNING_REPLAY_QUERY_COUNT));
    if total_scan_seconds.is_none_or(|seconds| seconds > MAX_AUTONOMOUS_TUNING_TOTAL_SCAN_SECONDS) {
        return Err(DetectionError::InvalidQuery(format!(
            "Autonomous tuning scan exceeds the {}-second aggregate budget",
            MAX_AUTONOMOUS_TUNING_TOTAL_SCAN_SECONDS
        )));
    }
    Ok(TuningWindowPlan {
        schedule_cron: schedule_cron.to_string(),
        lookback_minutes,
        windows,
    })
}

/// Compute the step interval (in seconds) implied by a cron expression by
/// measuring the gap between two consecutive upcoming ticks. Approximate for
/// non-uniform schedules (`0 9-17 * * *`) but accurate for the typical
/// detection-rule shapes (`*/N * * * *`, `0 * * * *`, etc.). Used purely as
/// a histogram-granularity hint for the UI; correctness of the per-window
/// evaluation does not depend on it.
pub fn step_seconds(cron_expr: &str) -> Option<u64> {
    let normalized = crate::detection::scheduler::normalize_cron_expression(cron_expr);
    let schedule = cron::Schedule::from_str(&normalized).ok()?;
    let mut iter = schedule.upcoming(Utc).take(2);
    let a = iter.next()?;
    let b = iter.next()?;
    Some((b - a).num_seconds().max(0) as u64)
}

/// Validate that a test time range is well-formed and within the 14-day cap.
/// Returns `InvalidQuery` (which surfaces as a 400 to the caller) on
/// violation rather than `SearchError` so the UI can show it inline.
pub fn validate_test_range(range: &TimeRangeInput) -> Result<(), DetectionError> {
    if range.end <= range.start {
        return Err(DetectionError::InvalidQuery(
            "Test time range must have end > start".to_string(),
        ));
    }
    let span = range.end - range.start;
    if span > Duration::days(MAX_TEST_RANGE_DAYS) {
        return Err(DetectionError::InvalidQuery(format!(
            "Test range cannot exceed {} days (got {:.1} days)",
            MAX_TEST_RANGE_DAYS,
            span.num_seconds() as f64 / 86_400.0,
        )));
    }
    Ok(())
}

/// Parse a JSON value into a UTC timestamp. Accepts ISO-8601 strings and
/// Unix epoch seconds (numeric).
fn parse_bucket_timestamp(value: &serde_json::Value) -> Option<DateTime<Utc>> {
    if let Some(s) = value.as_str() {
        if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
            return Some(dt.with_timezone(&Utc));
        }
        // Try date-only fallback (existing daily-timechart shape).
        if let Ok(date) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d") {
            if let Some(dt) = date.and_hms_opt(0, 0, 0) {
                return Some(Utc.from_utc_datetime(&dt));
            }
        }
        // Last-ditch: try "YYYY-MM-DD HH:MM:SS"
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
            return Some(Utc.from_utc_datetime(&dt));
        }
    }
    if let Some(secs) = value.as_i64() {
        return Utc.timestamp_opt(secs, 0).single();
    }
    None
}

/// Roll bucketed counts up to per-day totals for back-compat consumers.
fn derive_daily_counts(buckets: &[TimeBucket]) -> Vec<DailyMatchCount> {
    let mut by_day: BTreeMap<String, u64> = BTreeMap::new();
    for b in buckets {
        let date = b.bucket_start.format("%Y-%m-%d").to_string();
        *by_day.entry(date).or_default() += b.count;
    }
    by_day
        .into_iter()
        .map(|(date, count)| DailyMatchCount { date, count })
        .collect()
}

#[derive(Debug, Clone, Copy)]
struct HalfOpenWindowEntry {
    start_us: i64,
    end_us: i64,
    tick: DateTime<Utc>,
}

/// O(log W) earliest-tick attribution index matching ClickHouse's half-open
/// `[start_us, end_us)` microsecond time predicate (`half_open_time_bound` +
/// `format_ch_bound_micros`).
struct HalfOpenWindowAttributionIndex {
    entries: Vec<HalfOpenWindowEntry>,
    suffix_min_start: Vec<i64>,
    monotonic_starts: bool,
    union_start: DateTime<Utc>,
    union_end: DateTime<Utc>,
}

impl HalfOpenWindowAttributionIndex {
    fn try_from_windows(windows: &[TimeRangeInput]) -> Option<Self> {
        if windows.is_empty() {
            return None;
        }
        let mut entries = Vec::with_capacity(windows.len());
        let mut union_start = windows[0].start;
        let mut union_end = windows[0].end;
        for w in windows {
            let start_us = w.start.timestamp_micros();
            let end_us = w.end.timestamp_micros();
            if start_us >= end_us {
                return None;
            }
            if w.start < union_start {
                union_start = w.start;
            }
            if w.end > union_end {
                union_end = w.end;
            }
            entries.push(HalfOpenWindowEntry {
                start_us,
                end_us,
                tick: w.end,
            });
        }
        entries.sort_by_key(|e| (e.end_us, e.start_us));

        let monotonic_starts = entries
            .windows(2)
            .all(|pair| pair[0].start_us <= pair[1].start_us);
        let mut suffix_min_start = vec![0i64; entries.len()];
        let mut cur_min = i64::MAX;
        for (i, e) in entries.iter().enumerate().rev() {
            cur_min = cur_min.min(e.start_us);
            suffix_min_start[i] = cur_min;
        }

        Some(Self {
            entries,
            suffix_min_start,
            monotonic_starts,
            union_start,
            union_end,
        })
    }

    fn union_time_range(&self) -> TimeRangeInput {
        TimeRangeInput::new(self.union_start, self.union_end)
    }

    fn union_bounds_us(&self) -> (i64, i64) {
        (
            self.union_start.timestamp_micros(),
            self.union_end.timestamp_micros(),
        )
    }

    /// Return the earliest window tick covering `ts_us` under half-open
    /// `[start_us, end_us)` bounds, or `None` if `ts_us` falls outside every
    /// window (including inside a gap when `lookback < step`).
    fn earliest_tick_us(&self, ts_us: i64) -> Option<DateTime<Utc>> {
        let lo = self.entries.partition_point(|w| w.end_us <= ts_us);
        if lo >= self.entries.len() {
            return None;
        }
        if self.monotonic_starts {
            let w = &self.entries[lo];
            return (w.start_us <= ts_us).then_some(w.tick);
        }
        if self.suffix_min_start[lo] > ts_us {
            return None;
        }
        for w in &self.entries[lo..] {
            if w.start_us <= ts_us {
                return Some(w.tick);
            }
        }
        None
    }
}

/// Returns `true` if a ClickHouse single-pass `SearchResponse` may be incomplete:
/// - `resp.truncated` (set by `core_search.rs` when `total_count > SearchConfig.max_limit`
///   on raw event queries or when truncation/degradation warnings are emitted),
/// - `resp.results.len() > row_cap` (the `cap + 1` sentinel limit was reached),
/// - `(resp.results.len() as u64) < resp.total_count` (fewer rows returned than reported), or
/// - any truncation/degradation warning in `resp.warnings`.
fn ch_single_pass_response_is_incomplete(
    resp: &nanosiem_core::search::SearchResponse,
    row_cap: usize,
) -> bool {
    resp.truncated
        || resp.results.len() > row_cap
        || (resp.results.len() as u64) < resp.total_count
        || nanosiem_core::search::compute_truncated_from_warnings(resp.warnings.as_deref())
}

/// Attribute ClickHouse single-pass rows to their earliest covering half-open
/// window. Returns `false` (signaling stepped fallback) if any row lacks a
/// parseable timestamp OR carries a timestamp outside `[union_start_us, union_end_us)`
/// (indicating a missing/synthesized/mutated timestamp rather than an in-union gap).
fn attribute_ch_single_pass_rows(
    rows: Vec<serde_json::Value>,
    window_index: &HalfOpenWindowAttributionIndex,
    acc: &mut SteppedMatchAccumulator,
) -> bool {
    let (union_start_us, union_end_us) = window_index.union_bounds_us();
    for row in rows {
        let Some(ts_us) = extract_ch_row_timestamp_us(&row) else {
            return false;
        };
        if ts_us < union_start_us || ts_us >= union_end_us {
            return false;
        }
        let Some(tick) = window_index.earliest_tick_us(ts_us) else {
            // Genuine gap between windows (lookback < step) inside the union range.
            continue;
        };
        acc.add_matched_event(tick, row);
    }
    true
}

/// Extract an event's UTC timestamp in integer microseconds from a ClickHouse
/// search result row (`timestamp`, `time`, `event_time_ms`, or `_time`).
fn extract_ch_row_timestamp_us(row: &serde_json::Value) -> Option<i64> {
    let obj = row.as_object()?;
    for key in ["timestamp", "time", "event_time_ms", "_time"] {
        let Some(v) = obj.get(key) else {
            continue;
        };
        if let Some(s) = v.as_str() {
            let trimmed = s.trim();
            if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
                return Some(dt.with_timezone(&Utc).timestamp_micros());
            }
            if let Ok(naive) =
                chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f")
                    .or_else(|_| chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S"))
                    .or_else(|_| {
                        chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f")
                    })
                    .or_else(|_| {
                        chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S")
                    })
            {
                return Some(naive.and_utc().timestamp_micros());
            }
            if let Ok(n) = trimmed.parse::<i64>() {
                return Some(normalize_numeric_epoch_to_us(n));
            }
        } else if let Some(n) = v.as_i64() {
            return Some(normalize_numeric_epoch_to_us(n));
        }
    }
    None
}

fn normalize_numeric_epoch_to_us(n: i64) -> i64 {
    let abs = n.abs();
    if abs < 10_000_000_000 {
        n.saturating_mul(1_000_000)
    } else if abs < 10_000_000_000_000 {
        n.saturating_mul(1_000)
    } else {
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_minute_buckets_for_short_window() {
        // 30 min window → 1m buckets (30 ≤ 50).
        assert_eq!(pick_bucket_size_seconds(Duration::minutes(30)), 60);
    }

    #[test]
    fn picks_five_minute_buckets_for_one_to_four_hour_window() {
        // 1h would be 60 buckets at 1m → step up to 5m (12 buckets).
        assert_eq!(pick_bucket_size_seconds(Duration::hours(1)), 300);
        assert_eq!(pick_bucket_size_seconds(Duration::hours(4)), 300);
    }

    #[test]
    fn picks_fifteen_minute_buckets_for_quarter_day() {
        assert_eq!(pick_bucket_size_seconds(Duration::hours(12)), 900);
    }

    #[test]
    fn picks_hourly_buckets_for_one_day_window() {
        // 24h at 15m = 96 → step up to 1h (24 buckets).
        assert_eq!(pick_bucket_size_seconds(Duration::days(1)), 3600);
    }

    #[test]
    fn picks_six_hour_buckets_for_seven_day_window() {
        // 7d at 1h = 168 → step up to 6h (28 buckets).
        assert_eq!(pick_bucket_size_seconds(Duration::days(7)), 21_600);
    }

    #[test]
    fn picks_daily_buckets_for_thirty_day_window() {
        // 30d at 6h = 120 → step up to 1d (30 buckets).
        assert_eq!(pick_bucket_size_seconds(Duration::days(30)), 86_400);
    }

    #[test]
    fn parse_bucket_timestamp_rfc3339() {
        let v = serde_json::Value::String("2026-05-04T12:30:00Z".to_string());
        let dt = parse_bucket_timestamp(&v).unwrap();
        assert_eq!(
            dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "2026-05-04T12:30:00Z"
        );
    }

    #[test]
    fn parse_bucket_timestamp_date_only() {
        let v = serde_json::Value::String("2026-05-04".to_string());
        let dt = parse_bucket_timestamp(&v).unwrap();
        assert_eq!(
            dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "2026-05-04T00:00:00Z"
        );
    }

    #[test]
    fn step_seconds_for_every_5_minutes_5field() {
        // saturn's `windows_failed_login_threshold` cron — 5-field, normalized
        // by prepending "0 ". Step = 300s.
        assert_eq!(step_seconds("*/5 * * * *"), Some(300));
    }

    #[test]
    fn step_seconds_for_hourly() {
        assert_eq!(step_seconds("0 * * * *"), Some(3600));
    }

    #[test]
    fn step_seconds_for_every_5_minutes_6field() {
        // 6-field: explicit "0" seconds prefix.
        assert_eq!(step_seconds("0 */5 * * * *"), Some(300));
    }

    #[test]
    fn step_seconds_for_invalid_cron_returns_none() {
        assert_eq!(step_seconds("not a cron"), None);
        assert_eq!(step_seconds(""), None);
    }

    #[test]
    fn enumerate_test_windows_5min_step_15min_lookback() {
        // 1-hour range, every 5 min, 15-min lookback. Both the `12:00:00`
        // boundary tick (audit D36) and the `13:00:00` end tick are inclusive →
        // 13 windows. Each window ends at a tick and starts 15 min before. This
        // is what the saturn bug case (`windows_failed_login_threshold`) would
        // have evaluated.
        let start = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();
        let end = Utc.with_ymd_and_hms(2026, 5, 5, 13, 0, 0).unwrap();
        let range = TimeRangeInput::new(start, end);
        let windows = enumerate_test_windows(&range, "*/5 * * * *", Duration::minutes(15))
            .expect("valid cron");

        assert_eq!(
            windows.len(),
            13,
            "13 ticks in an inclusive 1h window at 5min cadence (12:00..=13:00)"
        );
        // First window ends exactly on the range start (the D36 boundary tick).
        assert_eq!(windows[0].end, start);
        // Window ends advance by 5 min each.
        for pair in windows.windows(2) {
            let delta = pair[1].end - pair[0].end;
            assert_eq!(delta, Duration::minutes(5));
        }
        // Each window's lookback span is 15 min.
        for w in &windows {
            assert_eq!(w.end - w.start, Duration::minutes(15));
        }
    }

    #[test]
    fn autonomous_tuning_windows_bind_production_schedule_and_lookback() {
        let start = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();
        let end = start + Duration::hours(1);
        let range = TimeRangeInput::new(start, end);
        let plan = tuning_test_windows(&range, Some("*/15 * * * *"), Some(7)).unwrap();

        assert_eq!(plan.schedule_cron, "*/15 * * * *");
        assert_eq!(plan.lookback_minutes, 7);
        assert_eq!(plan.windows.len(), 5);
        assert!(plan
            .windows
            .iter()
            .all(|window| window.end - window.start == Duration::minutes(7)));
    }

    #[test]
    fn autonomous_tuning_windows_require_a_schedule_and_valid_lookback() {
        let start = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();
        let range = TimeRangeInput::new(start, start + Duration::hours(1));

        assert!(tuning_test_windows(&range, None, Some(5)).is_err());
        assert!(tuning_test_windows(&range, Some("*/5 * * * *"), None).is_err());
        assert!(tuning_test_windows(&range, Some("*/5 * * * *"), Some(0)).is_err());
        assert!(tuning_test_windows(&range, Some("*/5 * * * *"), Some(10_081)).is_err());
    }

    #[test]
    fn autonomous_tuning_windows_enforce_fanout_and_scan_budgets() {
        let start = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();
        let range = TimeRangeInput::new(start, start + Duration::hours(24));

        assert!(tuning_test_windows(&range, Some("* * * * *"), Some(15)).is_err());
        assert!(tuning_test_windows(&range, Some("0 * * * *"), Some(10_080)).is_err());
        assert!(tuning_test_windows(&range, Some("*/5 * * * *"), Some(20)).is_err());

        let admitted = tuning_test_windows(&range, Some("*/5 * * * *"), Some(15))
            .expect("bounded autonomous replay should be admitted");
        assert_eq!(admitted.windows.len(), 289);
    }

    #[test]
    fn autonomous_replay_batch_enforces_cumulative_row_and_byte_budgets() {
        let rows = vec![
            serde_json::json!({"id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}),
            serde_json::json!({"id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}),
        ];
        let exact_bytes = rows
            .iter()
            .map(|row| serialized_json_size(row).unwrap() + 1)
            .sum::<u64>();

        assert_eq!(
            replay_batch_usage(
                &rows,
                0,
                0,
                TuningReplayBudget {
                    rows: 2,
                    bytes: exact_bytes,
                },
            ),
            Some((2, exact_bytes))
        );
        assert!(replay_batch_usage(
            &rows,
            1,
            0,
            TuningReplayBudget {
                rows: 2,
                bytes: u64::MAX,
            },
        )
        .is_none());
        assert!(replay_batch_usage(
            &rows,
            0,
            0,
            TuningReplayBudget {
                rows: u64::MAX,
                bytes: exact_bytes - 1,
            },
        )
        .is_none());
    }

    #[test]
    fn autonomous_replay_kill_set_covers_window_companions() {
        let ids = tuning_replay_query_ids("tuning-proof-original", 2);
        let kill = tuning_replay_kill_set(&ids);
        for id in &ids {
            for derived in nanosiem_core::search::companion_query_id::all_query_ids(id) {
                assert!(kill.contains(&derived), "{derived} missing from the replay kill set");
            }
        }
        assert!(kill.contains(&"tuning-proof-original-1-base-count".to_string()));
    }

    #[test]
    fn autonomous_replay_query_ids_are_owned_stable_and_unique() {
        let ids = tuning_replay_query_ids("tuning-proof-original", 3);
        assert_eq!(
            ids,
            vec![
                "tuning-proof-original-0",
                "tuning-proof-original-1",
                "tuning-proof-original-2",
            ]
        );
        assert_eq!(
            ids.iter().collect::<std::collections::HashSet<_>>().len(),
            3
        );
        assert_eq!(
            AUTONOMOUS_TUNING_REPLAY_QUERY_COUNT, 2,
            "only original and proposed data lanes are admitted; bounded search suppresses count companions"
        );
    }

    #[test]
    fn autonomous_window_cap_plus_one_preserves_exact_boundary_counts() {
        let cap = usize::try_from(MAX_AUTONOMOUS_TUNING_ROWS_PER_WINDOW).unwrap();
        assert!(!autonomous_window_is_truncated(cap));
        assert!(autonomous_window_is_truncated(cap + 1));
        assert!(!autonomous_window_bytes_exceeded(
            MAX_AUTONOMOUS_TUNING_BYTES_PER_WINDOW
        ));
        assert!(autonomous_window_bytes_exceeded(
            MAX_AUTONOMOUS_TUNING_BYTES_PER_WINDOW + 1
        ));
    }

    #[test]
    fn enumerate_test_windows_includes_boundary_start_tick() {
        // Audit D36: a tick landing exactly on `range.start` must be included —
        // `Schedule::after` alone (strictly-greater) dropped it. Here 12:00:00 is
        // both the range start and an hourly tick.
        let start = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();
        let end = Utc.with_ymd_and_hms(2026, 5, 5, 14, 0, 0).unwrap();
        let range = TimeRangeInput::new(start, end);
        let windows =
            enumerate_test_windows(&range, "0 * * * *", Duration::minutes(30)).expect("valid cron");
        // Inclusive on both ends: 12:00, 13:00, 14:00.
        assert_eq!(windows.len(), 3);
        assert_eq!(windows[0].end, start, "boundary start tick included");
        assert_eq!(windows[2].end, end);
    }

    #[test]
    fn enumerate_test_windows_offset_start_excludes_pre_start_tick() {
        // When the range start is NOT on a tick, the 1-second probe must not
        // pull in a tick before `range.start`.
        let start = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 30).unwrap();
        let end = Utc.with_ymd_and_hms(2026, 5, 5, 12, 2, 0).unwrap();
        let range = TimeRangeInput::new(start, end);
        let windows =
            enumerate_test_windows(&range, "* * * * *", Duration::minutes(1)).expect("valid cron");
        // Only 12:01:00 and 12:02:00 fall in [12:00:30, 12:02:00]; 12:00:00 is
        // before the start and must be excluded.
        assert_eq!(windows.len(), 2);
        assert!(windows.iter().all(|w| w.end >= start && w.end <= end));
    }

    #[test]
    fn enumerate_test_windows_invalid_cron_errors() {
        let range = TimeRangeInput::new(
            Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap(),
            Utc.with_ymd_and_hms(2026, 5, 5, 13, 0, 0).unwrap(),
        );
        let err = enumerate_test_windows(&range, "not a cron", Duration::minutes(15)).unwrap_err();
        assert!(matches!(err, DetectionError::InvalidCronExpression(_)));
    }

    #[test]
    fn enumerate_test_windows_one_minute_cron_full_range_overflows_cap() {
        // 1-min cron × 14 days = 20,160 windows — should produce more than the
        // MAX_STEPPED_WINDOWS cap. Verifies the enumerator itself produces the
        // expected count; the cap check lives in `analyze_rule_stepped`.
        let start = Utc.with_ymd_and_hms(2026, 5, 5, 0, 0, 0).unwrap();
        let end = start + Duration::days(14);
        let range = TimeRangeInput::new(start, end);
        let windows =
            enumerate_test_windows(&range, "* * * * *", Duration::minutes(1)).expect("valid cron");
        assert!(
            windows.len() > MAX_STEPPED_WINDOWS,
            "1-min cron × 14d = {} windows; cap is {}",
            windows.len(),
            MAX_STEPPED_WINDOWS,
        );
    }

    #[test]
    fn enumerate_test_windows_empty_range_returns_zero_windows() {
        // Daily-cron rule tested against a 1-hour range with no tick inside it.
        let start = Utc.with_ymd_and_hms(2026, 5, 5, 12, 5, 0).unwrap();
        let end = Utc.with_ymd_and_hms(2026, 5, 5, 12, 35, 0).unwrap();
        let range = TimeRangeInput::new(start, end);
        let windows =
            enumerate_test_windows(&range, "0 0 * * *", Duration::hours(24)).expect("valid cron");
        assert!(
            windows.is_empty(),
            "no daily-midnight tick falls in 12:05–12:35"
        );
    }

    #[test]
    fn validate_test_range_accepts_within_cap() {
        let now = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();
        // Exactly 14 days: allowed.
        let r = TimeRangeInput::new(now - Duration::days(14), now);
        assert!(validate_test_range(&r).is_ok());
        // 1 hour: trivially allowed.
        let r = TimeRangeInput::new(now - Duration::hours(1), now);
        assert!(validate_test_range(&r).is_ok());
    }

    #[test]
    fn validate_test_range_rejects_over_cap() {
        let now = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();
        // 14 days + 1 minute: over cap.
        let r = TimeRangeInput::new(now - Duration::days(14) - Duration::minutes(1), now);
        let err = validate_test_range(&r).unwrap_err();
        match err {
            DetectionError::InvalidQuery(msg) => {
                assert!(msg.contains("14 days"), "error mentions cap: {}", msg);
            }
            other => panic!("expected InvalidQuery, got {:?}", other),
        }
    }

    #[test]
    fn validate_test_range_rejects_inverted_range() {
        let now = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();
        let r = TimeRangeInput::new(now, now - Duration::hours(1));
        assert!(matches!(
            validate_test_range(&r),
            Err(DetectionError::InvalidQuery(_))
        ));
    }

    #[test]
    fn validate_test_range_rejects_zero_width() {
        let now = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();
        let r = TimeRangeInput::new(now, now);
        assert!(matches!(
            validate_test_range(&r),
            Err(DetectionError::InvalidQuery(_))
        ));
    }

    #[test]
    fn derive_daily_rolls_up_buckets() {
        let buckets = vec![
            TimeBucket {
                bucket_start: Utc.with_ymd_and_hms(2026, 5, 4, 0, 0, 0).unwrap(),
                count: 3,
            },
            TimeBucket {
                bucket_start: Utc.with_ymd_and_hms(2026, 5, 4, 6, 0, 0).unwrap(),
                count: 5,
            },
            TimeBucket {
                bucket_start: Utc.with_ymd_and_hms(2026, 5, 5, 0, 0, 0).unwrap(),
                count: 2,
            },
        ];
        let daily = derive_daily_counts(&buckets);
        assert_eq!(daily.len(), 2);
        assert_eq!(daily[0].date, "2026-05-04");
        assert_eq!(daily[0].count, 8);
        assert_eq!(daily[1].date, "2026-05-05");
        assert_eq!(daily[1].count, 2);
    }

    #[test]
    fn half_open_window_attribution_matches_stepped_exact_parity() {
        let base = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();

        // Overlapping 15m lookback every 5m:
        // W0 = [11:45, 12:00), W1 = [11:50, 12:05), W2 = [11:55, 12:10)
        let overlapping = vec![
            TimeRangeInput::new(base - Duration::minutes(15), base),
            TimeRangeInput::new(base - Duration::minutes(10), base + Duration::minutes(5)),
            TimeRangeInput::new(base - Duration::minutes(5), base + Duration::minutes(10)),
        ];
        let idx = HalfOpenWindowAttributionIndex::try_from_windows(&overlapping).unwrap();

        // Exact half-open boundary checks:
        // 11:45:00.000000 -> inside W0 (inclusive start)
        assert_eq!(
            idx.earliest_tick_us((base - Duration::minutes(15)).timestamp_micros()),
            Some(base)
        );
        // 11:59:59.999999 -> inside W0 (1us before exclusive end)
        assert_eq!(
            idx.earliest_tick_us(base.timestamp_micros() - 1),
            Some(base)
        );
        // 12:00:00.000000 -> EXCLUDED from W0, falls into W1 (12:05)!
        assert_eq!(
            idx.earliest_tick_us(base.timestamp_micros()),
            Some(base + Duration::minutes(5))
        );
        // 12:10:00.000000 -> EXCLUDED from W2 (exclusive end)
        assert_eq!(
            idx.earliest_tick_us((base + Duration::minutes(10)).timestamp_micros()),
            None
        );

        // Gapped windows (5m lookback, 10m step -> gap [12:00, 12:05)):
        let gapped = vec![
            TimeRangeInput::new(base - Duration::minutes(5), base),
            TimeRangeInput::new(base + Duration::minutes(5), base + Duration::minutes(10)),
        ];
        let gap_idx = HalfOpenWindowAttributionIndex::try_from_windows(&gapped).unwrap();
        assert_eq!(
            gap_idx.earliest_tick_us(base.timestamp_micros()),
            None,
            "exact exclusive end of W0 falls in the gap"
        );
        assert_eq!(
            gap_idx.earliest_tick_us((base + Duration::minutes(3)).timestamp_micros()),
            None,
            "interior of gap must not be attributed"
        );
        assert_eq!(
            gap_idx.earliest_tick_us((base + Duration::minutes(5)).timestamp_micros()),
            Some(base + Duration::minutes(10)),
            "inclusive start of W1 is attributed to W1"
        );

        // Simulated parity between stepped per-window filtering and single-pass attribution.
        let events = vec![
            serde_json::json!({ "id": "e1", "timestamp": "2026-05-05 11:57:00.000000" }),
            serde_json::json!({ "id": "e2", "timestamp": "2026-05-05 12:00:00.000000" }),
            serde_json::json!({ "id": "e3", "timestamp": "2026-05-05 12:03:00.500000" }),
            serde_json::json!({ "id": "e4", "timestamp": "2026-05-05T12:05:00.000000Z" }),
            serde_json::json!({ "id": "e5", "timestamp": "2026-05-05 12:09:59.999999" }),
        ];

        // Stepped simulation on gapped windows:
        let mut stepped_acc = SteppedMatchAccumulator::new(100);
        for w in &gapped {
            let s_us = w.start.timestamp_micros();
            let e_us = w.end.timestamp_micros();
            let win_rows: Vec<_> = events
                .iter()
                .filter(|ev| {
                    let ts = extract_ch_row_timestamp_us(ev).unwrap();
                    ts >= s_us && ts < e_us
                })
                .cloned()
                .collect();
            stepped_acc.add_window(w.end, win_rows);
        }
        let (s_total, s_samples, s_buckets) = stepped_acc.finish();

        // Single-pass simulation on gapped windows:
        let mut fast_acc = SteppedMatchAccumulator::new(100);
        fast_acc.register_ticks(gapped.iter().map(|w| w.end));
        for ev in &events {
            let ts = extract_ch_row_timestamp_us(ev).unwrap();
            if let Some(tick) = gap_idx.earliest_tick_us(ts) {
                fast_acc.add_matched_event(tick, ev.clone());
            }
        }
        let (f_total, f_samples, f_buckets) = fast_acc.finish();

        assert_eq!(f_total, 3, "e1, e4, e5 covered; e2 and e3 fall in gap");
        assert_eq!(f_total, s_total);
        assert_eq!(f_buckets, s_buckets);
        assert_eq!(f_samples, s_samples);
    }

    #[test]
    fn extract_ch_row_timestamp_us_handles_rfc3339_clickhouse_and_numeric_epochs() {
        let rfc = serde_json::json!({ "timestamp": "2026-05-05T12:00:00.123456Z" });
        let ch = serde_json::json!({ "timestamp": "2026-05-05 12:00:00.123456" });
        let ms = serde_json::json!({ "time": 1_777_982_400_123i64 });
        let event_ms = serde_json::json!({ "event_time_ms": 1_777_982_400_123i64 });
        let expected_us = Utc
            .with_ymd_and_hms(2026, 5, 5, 12, 0, 0)
            .unwrap()
            .timestamp_micros()
            + 123_456;
        assert_eq!(extract_ch_row_timestamp_us(&rfc), Some(expected_us));
        assert_eq!(extract_ch_row_timestamp_us(&ch), Some(expected_us));
        assert_eq!(
            extract_ch_row_timestamp_us(&ms),
            Some(1_777_982_400_123_000i64)
        );
        assert_eq!(
            extract_ch_row_timestamp_us(&event_ms),
            Some(1_777_982_400_123_000i64)
        );
        assert_eq!(
            extract_ch_row_timestamp_us(&serde_json::json!({ "actor.user.name": "alice" })),
            None
        );
    }

    #[test]
    fn ch_single_pass_bails_out_on_out_of_union_timestamps_and_truncated_responses() {
        let base = Utc.with_ymd_and_hms(2026, 5, 5, 12, 0, 0).unwrap();
        let gapped = vec![
            TimeRangeInput::new(base - Duration::minutes(5), base),
            TimeRangeInput::new(base + Duration::minutes(5), base + Duration::minutes(10)),
        ];
        let idx = HalfOpenWindowAttributionIndex::try_from_windows(&gapped).unwrap();

        // 1. In-union gap event returns `true` and skips the gap event cleanly.
        let mut gap_acc = SteppedMatchAccumulator::new(100);
        gap_acc.register_ticks(gapped.iter().map(|w| w.end));
        assert!(attribute_ch_single_pass_rows(
            vec![
                serde_json::json!({ "id": "in_w0", "timestamp": "2026-05-05 11:57:00.000000" }),
                serde_json::json!({ "id": "in_gap", "timestamp": "2026-05-05 12:02:00.000000" }),
            ],
            &idx,
            &mut gap_acc,
        ));
        let (total, _, _) = gap_acc.finish();
        assert_eq!(total, 1);

        // 2. Out-of-union timestamp (e.g. synthesized epoch 0) returns `false` -> stepped fallback!
        let mut oob_acc = SteppedMatchAccumulator::new(100);
        assert!(!attribute_ch_single_pass_rows(
            vec![serde_json::json!({ "id": "epoch0", "timestamp": "1970-01-01T00:00:00.000Z" })],
            &idx,
            &mut oob_acc,
        ));

        // 3. `SearchResponse.truncated == true` forces fallback even when `results.len() <= cap`!
        let mut resp = nanosiem_core::search::SearchResponse::empty();
        resp.truncated = true;
        resp.results = vec![serde_json::json!({ "id": "e1" })];
        assert!(ch_single_pass_response_is_incomplete(&resp, 10_000));
    }

    #[test]
    fn prevalence_backtest_warning_uses_ast_and_distinguishes_backends() {
        let prev_query = "class_uid=4003 | prevalence registered_domain_first_seen > now()-65m";
        assert_eq!(
            prevalence_backtest_warning_for_query(prev_query, true).as_deref(),
            Some(PREVALENCE_BACKTEST_WARNING_NANO_SPOOL)
        );
        assert_eq!(
            prevalence_backtest_warning_for_query(prev_query, false).as_deref(),
            Some(PREVALENCE_BACKTEST_WARNING_CLICKHOUSE)
        );

        // Dataset prefix + prevalence enrich / positional / bare / host-count forms all trigger.
        for q in [
            "dataset=logs class_uid=4003 | prevalence hash_prevalence < 5 window=24h",
            "class_uid=4003 | prevalence enrich=true",
            "class_uid=4003 | prevalence src_endpoint.ip",
            "class_uid=4003 | prevalence",
            "class_uid=4003 | prevalence | where is_rare=true",
            "src_endpoint.ip IN [class_uid=4003 | prevalence domain_first_seen > now()-24h | table src_endpoint.ip]",
            "class_uid=1007 | join device.hostname [class_uid=4003 | prevalence registered_domain_prevalence < 3]",
        ] {
            assert_eq!(
                prevalence_backtest_warning_for_query(q, true).as_deref(),
                Some(PREVALENCE_BACKTEST_WARNING_NANO_SPOOL),
                "expected nano/spool prevalence warning for: {q}"
            );
            assert_eq!(
                prevalence_backtest_warning_for_query(q, false).as_deref(),
                Some(PREVALENCE_BACKTEST_WARNING_CLICKHOUSE),
                "expected ClickHouse prevalence warning for: {q}"
            );
        }

        // Comments, string literals, and field names containing "prevalence" MUST NOT false-positive.
        for non_prev in [
            "class_uid=4003 | where query.hostname=\"prevalence.example.com\"",
            "class_uid=4003 | where message=\"| prevalence hash_prevalence < 5\"",
            "// | prevalence registered_domain_first_seen > now()-65m\nclass_uid=4003",
            "/* | prevalence hash_prevalence < 5 */ class_uid=4003 | stats count by device.hostname",
            "class_uid=1007 | eval note=\"prevalence check\" | table device.hostname, note",
        ] {
            assert_eq!(
                prevalence_backtest_warning_for_query(non_prev, true),
                None,
                "must NOT warn for non-prevalence query (nano/spool): {non_prev}"
            );
            assert_eq!(
                prevalence_backtest_warning_for_query(non_prev, false),
                None,
                "must NOT warn for non-prevalence query (ClickHouse): {non_prev}"
            );
        }

        // Backward-compatible serde: `warning: None` is omitted; legacy JSON without `warning` deserializes.
        let now = Utc::now();
        let mut res = HistoricalAnalysisResult {
            rule_id: Uuid::nil(),
            rule_name: "Test".to_string(),
            time_range: TimeRangeInput::new(now - Duration::hours(1), now),
            total_matches: 0,
            sample_events: vec![],
            matches_by_day: vec![],
            matches_by_bucket: vec![],
            bucket_size_seconds: 300,
            execution_time_ms: 1,
            failed_windows: 0,
            error_sample: None,
            warning: None,
            canary_results: None,
        };
        let serialized_none = serde_json::to_value(&res).unwrap();
        assert!(serialized_none.get("warning").is_none());
        let roundtrip: HistoricalAnalysisResult = serde_json::from_value(serialized_none).unwrap();
        assert_eq!(roundtrip.warning, None);

        res.warning = Some(PREVALENCE_BACKTEST_WARNING_NANO_SPOOL.to_string());
        let serialized_some = serde_json::to_value(&res).unwrap();
        assert_eq!(
            serialized_some.get("warning").and_then(|v| v.as_str()),
            Some(PREVALENCE_BACKTEST_WARNING_NANO_SPOOL)
        );
    }
}
